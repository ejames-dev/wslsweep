from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time

SKIP_MOUNT_PATHS = {"/proc", "/sys", "/dev", "/mnt", "/run"}
DISALLOWED_FSTYPES = {
    "9p",
    "drvfs",
    "proc",
    "sysfs",
    "devtmpfs",
    "tmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "pstore",
    "securityfs",
    "debugfs",
    "tracefs",
    "configfs",
    "fusectl",
    "mqueue",
    "hugetlbfs",
    "binfmt_misc",
    "autofs",
    "efivarfs",
    "bpf",
    "ramfs",
    "virtiofs",
    "rpc_pipefs",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
}
SKIP_GIT_SEARCH_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
MAX_HANDLES = 50
MAX_GIT_REPOS = 40
MAX_UNPUSHED_SUBJECTS = 10
SYSTEMD_PROPERTIES = [
    "Id",
    "ActiveState",
    "SubState",
    "FragmentPath",
    "WorkingDirectory",
    "RootDirectory",
    "ExecStart",
    "ExecStartPre",
    "Environment",
    "EnvironmentFiles",
    "ReadWritePaths",
    "StateDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "Where",
]


def safe_text(value: str) -> str:
    return value.encode("utf-8", errors="replace").decode("utf-8")


def unescape_mountinfo(raw: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def parse_mountinfo() -> list[tuple[str, str]]:
    mounts: list[tuple[str, str]] = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split(" ")
                try:
                    sep = parts.index("-")
                except ValueError:
                    continue
                if len(parts) <= sep + 1 or len(parts) < 5:
                    continue
                mp = unescape_mountinfo(parts[4]).rstrip("/") or "/"
                fstype = parts[sep + 1]
                mounts.append((mp, fstype))
    except OSError:
        pass
    return mounts


def controlling_mount(path: str, mounts: list[tuple[str, str]]) -> tuple[str, str] | None:
    norm = path.rstrip("/") or "/"
    best: tuple[str, str] | None = None
    best_len = -1
    for mp, fstype in mounts:
        if mp == "/" or norm == mp or norm.startswith(mp + "/"):
            if len(mp) > best_len:
                best = (mp, fstype)
                best_len = len(mp)
    return best


def canonicalize_no_final_deref(target: str) -> str:
    t = target.rstrip("/") or "/"
    if t == "/":
        return "/"
    parent = os.path.dirname(t) or "/"
    base = os.path.basename(t)
    real_parent = os.path.realpath(parent).rstrip("/") or "/"
    if real_parent == "/":
        return "/" + base
    return real_parent + "/" + base


def join_norm(base: str, name: str) -> str:
    if base == "/":
        return "/" + name
    return base + "/" + name


def is_excluded_systemd_unit(unit: str) -> bool:
    low = unit.strip().lower()
    return (
        low == "init.scope"
        or low == "-.mount"
        or low.startswith("user@")
        or low.startswith("session-")
        or low.startswith("systemd-")
        or low.startswith("dbus")
        or low.startswith("wsl")
    )


def run_cmd(
    args: list[str],
    timeout: float = 8.0,
    env: dict[str, str] | None = None,
    user: int | None = None,
    group: int | None = None,
) -> tuple[int, str, str, bool]:
    kwargs: dict = {
        "capture_output": True,
        "text": True,
        "errors": "replace",
        "timeout": timeout,
        "check": False,
    }
    if env is not None:
        kwargs["env"] = env
    if user is not None:
        if sys.version_info >= (3, 9):
            kwargs["user"] = user
            if group is not None:
                kwargs["group"] = group
        else:
            drop_uid = user
            drop_gid = group

            def _drop_privs() -> None:
                if drop_gid is not None:
                    os.setgid(drop_gid)
                try:
                    os.setgroups([])
                except OSError:
                    pass
                os.setuid(drop_uid)

            kwargs["preexec_fn"] = _drop_privs
    try:
        proc = subprocess.run(args, **kwargs)
        return proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired:
        return 124, "", "command timed out", True
    except OSError as exc:
        return 1, "", str(exc), False


def path_matches_target(candidate: str, target: str) -> bool:
    if not candidate:
        return False
    cleaned = candidate.rstrip("/") or "/"
    if target == "/":
        return cleaned.startswith("/")
    return cleaned == target or cleaned.startswith(target + "/")


def text_contains_target_path(text: str, target: str) -> bool:
    if not text or target not in text:
        return False
    # Match target path on boundary characters so /home/evanj/app doesn't match /home/evanj/app-2.
    pattern = re.escape(target) + r'(?=$|/|[\s"\':;,=)\]}])'
    return re.search(pattern, text) is not None


def detect_default_user(uid_cache: dict[int, str]) -> tuple[str | None, int | None]:
    current_uid = os.getuid()
    if current_uid != 0:
        try:
            name = safe_text(pwd.getpwuid(current_uid).pw_name)
        except KeyError:
            name = str(current_uid)
        uid_cache[current_uid] = name
        return name, current_uid

    try:
        pw = pwd.getpwuid(1000)
        name = safe_text(pw.pw_name)
        uid_cache[pw.pw_uid] = name
        return name, pw.pw_uid
    except KeyError:
        for entry in pwd.getpwall():
            if 1000 <= entry.pw_uid < 65534 and entry.pw_dir.startswith("/home/"):
                name = safe_text(entry.pw_name)
                uid_cache[entry.pw_uid] = name
                return name, entry.pw_uid
    return None, None


def collect_regular_user_homes() -> list[str]:
    homes: list[str] = []
    seen: set[str] = set()
    try:
        for entry in pwd.getpwall():
            if 1000 <= entry.pw_uid < 65534:
                raw_dir = (entry.pw_dir or "").rstrip("/") or "/"
                if raw_dir.startswith("/") and raw_dir != "/" and raw_dir != "/nonexistent":
                    if raw_dir not in seen:
                        seen.add(raw_dir)
                        homes.append(safe_text(raw_dir))
                    real_dir = os.path.realpath(raw_dir).rstrip("/") or "/"
                    if real_dir.startswith("/") and real_dir != "/" and real_dir not in seen:
                        seen.add(real_dir)
                        homes.append(safe_text(real_dir))
    except OSError:
        pass
    return homes


def get_user_gids(uid: int) -> set[int]:
    gids: set[int] = set()
    try:
        pw = pwd.getpwuid(uid)
        gids.add(pw.pw_gid)
        try:
            gids.update(os.getgrouplist(pw.pw_name, pw.pw_gid))
        except (OSError, AttributeError):
            pass
    except KeyError:
        pass
    return gids


def uid_can_wx(st_obj: os.stat_result, uid: int, gids: set[int]) -> bool:
    mode = st_obj.st_mode
    if st_obj.st_uid == uid:
        return bool(mode & stat.S_IWUSR) and bool(mode & stat.S_IXUSR)
    if st_obj.st_gid in gids:
        return bool(mode & stat.S_IWGRP) and bool(mode & stat.S_IXGRP)
    return bool(mode & stat.S_IWOTH) and bool(mode & stat.S_IXOTH)


def main() -> int:
    t0 = time.monotonic()
    if len(sys.argv) < 2:
        print(json.dumps({"error": "usage: preflight.py <path>"}))
        return 2

    target = sys.argv[1].rstrip("/") or "/"
    uid_cache: dict[int, str] = {}

    def owner_name(uid: int) -> str:
        cached = uid_cache.get(uid)
        if cached is not None:
            return cached
        try:
            name = safe_text(pwd.getpwuid(uid).pw_name)
        except KeyError:
            name = str(uid)
        uid_cache[uid] = name
        return name

    scanned_as_root = os.getuid() == 0
    default_user, default_uid = detect_default_user(uid_cache)
    default_gids = get_user_gids(default_uid) if default_uid is not None else set()
    user_homes = collect_regular_user_homes()
    warnings: list[str] = []
    inspection_incomplete = False

    mounts = parse_mountinfo()
    mount_points: set[str] = {mp for mp, _ in mounts if mp != "/"}
    canonical = canonicalize_no_final_deref(target)

    try:
        st = os.lstat(target)
    except FileNotFoundError:
        payload = {
            "path": safe_text(canonical),
            "exists": False,
            "kind": None,
            "sizeBytes": 0,
            "defaultUser": default_user,
            "userHomes": user_homes,
            "scannedAsRoot": scanned_as_root,
            "uid": None,
            "owner": None,
            "parentOwner": None,
            "requiresRoot": False,
            "rootReason": None,
            "nestedOtherOwners": [],
            "unreadableCount": 0,
            "openHandles": [],
            "systemdUnits": [],
            "gitRepos": [],
            "warnings": [f"Path `{safe_text(target)}` does not exist."],
            "inspectionIncomplete": False,
            "durationMs": int((time.monotonic() - t0) * 1000),
        }
        print(json.dumps(payload, separators=(",", ":")))
        return 0
    except OSError as exc:
        print(json.dumps({"error": f"cannot stat '{safe_text(target)}': {exc.strerror or exc}"}))
        return 1

    mode = st.st_mode
    if stat.S_ISDIR(mode):
        kind = "directory"
    elif stat.S_ISREG(mode):
        kind = "file"
    elif stat.S_ISLNK(mode):
        kind = "symlink"
    else:
        kind = "other"

    # Reject targets whose resolved canonical path (or real directory target) lives on 9p/drvfs/virtual mounts.
    ctrl = controlling_mount(canonical, mounts)
    if ctrl is not None and ctrl[1].lower() in DISALLOWED_FSTYPES:
        mp, fstype = ctrl
        print(
            json.dumps(
                {
                    "error": (
                        f"Cannot inspect or delete '{safe_text(target)}' — resolves to '{safe_text(canonical)}' "
                        f"on '{fstype}' mount '{safe_text(mp)}' (not stored in ext4.vhdx)."
                    )
                }
            )
        )
        return 1

    if kind == "directory":
        real_dir = os.path.realpath(target).rstrip("/") or "/"
        real_ctrl = controlling_mount(real_dir, mounts)
        if real_ctrl is not None and real_ctrl[1].lower() in DISALLOWED_FSTYPES:
            mp, fstype = real_ctrl
            print(
                json.dumps(
                    {
                        "error": (
                            f"Cannot inspect or delete '{safe_text(target)}' — resolves to '{safe_text(real_dir)}' "
                            f"on '{fstype}' mount '{safe_text(mp)}' (not stored in ext4.vhdx)."
                        )
                    }
                )
            )
            return 1
    else:
        real_dir = canonical

    if canonical != target:
        warnings.append(
            f"Path `{safe_text(target)}` traverses a symlink and resolves to `{safe_text(canonical)}`."
        )

    if kind != "symlink":
        if canonical in mount_points:
            warnings.append(
                f"`{safe_text(canonical)}` is an active mount point and cannot be deleted via WSLSweep."
            )
            inspection_incomplete = True
        nested_mounts = sorted(
            mp
            for mp, _ in mounts
            if mp != "/" and (canonical == "/" or mp.startswith(canonical + "/"))
        )
        if nested_mounts:
            sample = ", ".join(safe_text(m) for m in nested_mounts[:4])
            if len(nested_mounts) > 4:
                sample += f" (+{len(nested_mounts) - 4} more)"
            warnings.append(
                f"Target contains nested mount point(s) ({sample}); deletion will be blocked until unmounted."
            )
            inspection_incomplete = True

    target_uid = st.st_uid
    target_owner = owner_name(target_uid)

    # Check parent directory permissions using os.stat (follows symlinked parents) for write+exec and sticky bit.
    parent_path = os.path.dirname(canonical) or "/"
    parent_owner: str | None = None
    parent_requires_root = False
    try:
        parent_st = os.stat(parent_path)
        parent_owner = owner_name(parent_st.st_uid)
        if default_uid is not None:
            if not scanned_as_root:
                if not os.access(parent_path, os.W_OK | os.X_OK):
                    parent_requires_root = True
                elif (parent_st.st_mode & stat.S_ISVTX) and target_uid != default_uid and parent_st.st_uid != default_uid:
                    parent_requires_root = True
            else:
                if not uid_can_wx(parent_st, default_uid, default_gids):
                    parent_requires_root = True
                elif (parent_st.st_mode & stat.S_ISVTX) and target_uid != default_uid and parent_st.st_uid != default_uid:
                    parent_requires_root = True
    except OSError:
        parent_requires_root = True

    # Check write+exec permission on the target directory itself (required to unlink children).
    target_dir_non_writable = False
    if kind == "directory" and default_uid is not None:
        if not scanned_as_root:
            if not os.access(canonical, os.W_OK | os.X_OK):
                target_dir_non_writable = True
        else:
            if not uid_can_wx(st, default_uid, default_gids):
                target_dir_non_writable = True

    # Walk target once to calculate size, nested non-default owners, unreadable entries, and git repos.
    root_dev = st.st_dev
    seen_inodes: set[tuple[int, int]] = set()
    visited_dirs: set[tuple[int, int]] = {(st.st_dev, st.st_ino)}

    def alloc_bytes(item_st: os.stat_result) -> int:
        if item_st.st_nlink > 1 and not stat.S_ISDIR(item_st.st_mode):
            key = (item_st.st_dev, item_st.st_ino)
            if key in seen_inodes:
                return 0
            seen_inodes.add(key)
        return item_st.st_blocks * 512

    size_bytes = alloc_bytes(st)
    other_owner_uids: set[int] = set()
    unreadable_count = 0
    non_writable_nested_dirs = 0
    git_repo_paths: list[str] = []
    git_repos_truncated = 0

    if kind == "directory":
        # Iterative stack: (dir_path, real_dir_path, search_git)
        stack: list[tuple[str, str, bool]] = [(canonical, real_dir, True)]
        while stack:
            cur_dir, cur_real, search_git = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    entries = list(it)
            except OSError:
                unreadable_count += 1
                continue

            has_dot_git = False
            for item in entries:
                if search_git and item.name == ".git":
                    has_dot_git = True
                    break

            if has_dot_git:
                if len(git_repo_paths) < MAX_GIT_REPOS:
                    git_repo_paths.append(safe_text(cur_dir))
                else:
                    git_repos_truncated += 1

            for item in entries:
                item_path = item.path
                item_real = join_norm(cur_real, item.name)
                if (
                    item_path in SKIP_MOUNT_PATHS
                    or item_real in SKIP_MOUNT_PATHS
                    or item_path in mount_points
                    or item_real in mount_points
                ):
                    continue
                try:
                    ist = item.stat(follow_symlinks=False)
                except OSError:
                    unreadable_count += 1
                    continue
                if ist.st_dev != root_dev:
                    continue
                if stat.S_ISDIR(ist.st_mode):
                    dir_key = (ist.st_dev, ist.st_ino)
                    if dir_key in visited_dirs:
                        continue
                    visited_dirs.add(dir_key)
                size_bytes += alloc_bytes(ist)
                if default_uid is not None and ist.st_uid != default_uid:
                    other_owner_uids.add(ist.st_uid)
                if stat.S_ISDIR(ist.st_mode):
                    if default_uid is not None:
                        if not scanned_as_root:
                            if not os.access(item_path, os.W_OK | os.X_OK):
                                non_writable_nested_dirs += 1
                        else:
                            if not uid_can_wx(ist, default_uid, default_gids):
                                non_writable_nested_dirs += 1
                    next_search_git = search_git and (item.name not in SKIP_GIT_SEARCH_DIRS)
                    stack.append((item_path, item_real, next_search_git))

    if git_repos_truncated > 0:
        inspection_incomplete = True
        warnings.append(
            f"Found more than {MAX_GIT_REPOS} git repositories under target ({git_repos_truncated} not inspected); unpushed commits may exist in uninspected repositories."
        )

    nested_other_owners = sorted({owner_name(u) for u in other_owner_uids})

    # Determine whether deletion requires root privileges (`wsl -u root`).
    root_reasons: list[str] = []
    if default_uid is not None and target_uid != default_uid:
        root_reasons.append(f"target is owned by `{target_owner}` (uid {target_uid})")
    if parent_requires_root:
        p_label = parent_owner or "root"
        root_reasons.append(
            f"parent directory `{safe_text(parent_path)}` is owned by `{p_label}` and not writable by `{default_user or 'current user'}`"
        )
    if target_dir_non_writable:
        root_reasons.append(
            f"target directory `{safe_text(canonical)}` is not writable/searchable by `{default_user or 'current user'}`"
        )
    if nested_other_owners:
        owners_str = ", ".join(nested_other_owners[:4])
        if len(nested_other_owners) > 4:
            owners_str += f" (+{len(nested_other_owners) - 4} more)"
        root_reasons.append(f"contains nested entries owned by {owners_str}")
    if unreadable_count > 0:
        root_reasons.append(f"{unreadable_count} nested entries could not be read with current permissions")
    elif non_writable_nested_dirs > 0:
        root_reasons.append(f"{non_writable_nested_dirs} nested directories are not writable")

    requires_root = len(root_reasons) > 0
    root_reason = "; ".join(root_reasons) if root_reasons else None

    # 3a. Open handles via fast /proc scan (cwd, exe, fd/*, maps) + exact-target fuser fallback.
    open_handles: list[dict] = []
    seen_handles: set[tuple[int, str, str]] = set()
    handle_pids: set[int] = set()
    my_pid = os.getpid()

    def pid_metadata(pid: int) -> tuple[str, str]:
        user = "unknown"
        cmd = f"pid:{pid}"
        try:
            pst = os.stat(f"/proc/{pid}")
            user = owner_name(pst.st_uid)
        except OSError:
            pass
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
                comm = fh.read().strip()
                if comm:
                    cmd = comm
        except OSError:
            pass
        return user, cmd

    def add_handle(pid: int, h_path: str, access: str) -> None:
        if len(open_handles) >= MAX_HANDLES or pid == my_pid:
            return
        clean_path = safe_text(h_path)
        key = (pid, clean_path, access)
        if key in seen_handles:
            return
        seen_handles.add(key)
        handle_pids.add(pid)
        user, cmd = pid_metadata(pid)
        open_handles.append(
            {
                "pid": pid,
                "user": user,
                "command": cmd,
                "path": clean_path,
                "access": access,
            }
        )

    proc_denied_count = 0
    try:
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == my_pid:
                continue
            p_base = entry.path

            for label in ("cwd", "exe"):
                try:
                    link = os.readlink(f"{p_base}/{label}")
                    if path_matches_target(link, canonical):
                        add_handle(pid, link, label)
                except PermissionError:
                    proc_denied_count += 1
                except OSError:
                    pass

            try:
                with os.scandir(f"{p_base}/fd") as fd_it:
                    for fd_item in fd_it:
                        if len(open_handles) >= MAX_HANDLES:
                            break
                        try:
                            link = os.readlink(fd_item.path)
                            if path_matches_target(link, canonical):
                                add_handle(pid, link, "fd")
                        except OSError:
                            pass
            except PermissionError:
                proc_denied_count += 1
            except OSError:
                pass

            # Check memory-mapped files (shared libraries / models mapped into process memory).
            if len(open_handles) < MAX_HANDLES:
                try:
                    with open(f"{p_base}/maps", "r", encoding="utf-8", errors="replace") as mf:
                        for line in mf:
                            if canonical not in line:
                                continue
                            parts = line.strip().split(None, 5)
                            if len(parts) == 6:
                                raw_mapped = parts[5]
                                if raw_mapped.endswith(" (deleted)"):
                                    raw_mapped = raw_mapped[: -len(" (deleted)")]
                                mapped = raw_mapped.strip()
                                if path_matches_target(mapped, canonical):
                                    add_handle(pid, mapped, "mmap")
                                    break
                except OSError:
                    pass
    except OSError:
        pass

    # Exact-target fuser check (without -m!) to catch any additional refs on the target itself.
    if shutil.which("fuser") and len(open_handles) < MAX_HANDLES:
        rc, out, _err, timed_out = run_cmd(["fuser", canonical], timeout=4.0)
        if timed_out:
            inspection_incomplete = True
            warnings.append("Timed out checking open handles with `fuser`; open files may exist.")
        elif rc == 0 and out.strip():
            for tok in out.strip().split():
                digits = "".join(ch for ch in tok if ch.isdigit())
                if digits:
                    add_handle(int(digits), canonical, "fuser")

    if not scanned_as_root and proc_denied_count > 0 and requires_root:
        warnings.append(
            "Some root/service processes could not be inspected in /proc without root; re-run preflight as root for full open-handle coverage."
        )

    # 3b. Active systemd units referencing target path (or owning a PID with an open handle).
    systemd_units: list[dict] = []
    seen_units: set[str] = set()

    if os.path.isdir("/run/systemd/system") and shutil.which("systemctl"):
        # Map open-handle PIDs to their leaf (rightmost) systemd unit via /proc/<pid>/cgroup,
        # excluding session and core system units.
        pid_units: dict[str, int] = {}
        for pid in handle_pids:
            try:
                with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as cf:
                    cg = cf.read()
                matches = re.findall(r"/([^/\s]+\.(?:service|socket|timer|scope))\b", cg)
                if matches:
                    leaf_unit = matches[-1]
                    if not is_excluded_systemd_unit(leaf_unit):
                        pid_units[leaf_unit] = pid
            except OSError:
                pass

        rc, list_out, list_err, list_timed_out = run_cmd(
            [
                "systemctl",
                "list-units",
                "--type=service,socket,timer,mount",
                "--state=active,activating,reloading",
                "--no-legend",
                "--no-pager",
                "--plain",
            ],
            timeout=5.0,
        )
        active_unit_names: list[str] = []
        if list_timed_out:
            inspection_incomplete = True
            warnings.append("Timed out listing active systemd units (`systemctl list-units`).")
        elif rc == 0:
            for line in list_out.splitlines():
                parts = line.strip().split()
                if parts and not is_excluded_systemd_unit(parts[0]):
                    active_unit_names.append(parts[0])
        elif list_err.strip():
            inspection_incomplete = True
            warnings.append(
                f"Failed to query systemd units (`systemctl list-units`): {safe_text(list_err.strip())[:160]}"
            )

        for u in pid_units:
            if (
                u not in active_unit_names
                and not is_excluded_systemd_unit(u)
                and u.endswith((".service", ".socket", ".timer"))
            ):
                active_unit_names.append(u)

        if active_unit_names:
            prop_args = [f"--property={p}" for p in SYSTEMD_PROPERTIES]
            rc2, show_out, show_err, show_timed_out = run_cmd(
                ["systemctl", "show", "--no-pager", *prop_args, "--", *active_unit_names],
                timeout=8.0,
            )
            if show_timed_out:
                inspection_incomplete = True
                warnings.append("Timed out inspecting systemd unit properties (`systemctl show`).")
            elif rc2 != 0:
                inspection_incomplete = True
                warnings.append(
                    f"Failed to inspect systemd unit properties: {safe_text(show_err.strip())[:160]}"
                )
            elif show_out.strip():
                blocks = show_out.strip().split("\n\n")
                for block in blocks:
                    props: dict[str, str] = {}
                    for line in block.splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            props[k.strip()] = v.strip()
                    unit_id = props.get("Id", "")
                    if not unit_id or unit_id in seen_units or is_excluded_systemd_unit(unit_id):
                        continue
                    active_state = props.get("ActiveState", "unknown")
                    sub_state = props.get("SubState", "")
                    is_active = active_state in ("active", "activating", "reloading")

                    matched_prop = None
                    matched_val = None
                    for key in SYSTEMD_PROPERTIES:
                        if key in ("Id", "ActiveState", "SubState"):
                            continue
                        val = props.get(key, "")
                        if val and text_contains_target_path(val, canonical):
                            matched_prop = key
                            matched_val = val
                            break

                    if matched_prop is None and unit_id in pid_units:
                        matched_prop = "OpenHandlePID"
                        matched_val = (
                            f"PID {pid_units[unit_id]} holds an open handle inside {safe_text(canonical)}"
                        )

                    if matched_prop is not None:
                        seen_units.add(unit_id)
                        systemd_units.append(
                            {
                                "unit": unit_id,
                                "activeState": active_state,
                                "subState": sub_state,
                                "isActive": is_active,
                                "matchedProperty": matched_prop,
                                "matchedValue": safe_text(matched_val or "")[:240],
                            }
                        )

    # 4. Safe, read-only Git repo inspection inside target (never mutate .git/index or run hooks/fsmonitor).
    git_repos: list[dict] = []
    if git_repo_paths:
        if not shutil.which("git"):
            inspection_incomplete = True
            warnings.append(
                f"Found {len(git_repo_paths)} git repository(ies) under target, but `git` is not installed to inspect uncommitted or unpushed work."
            )
        else:
            for repo in git_repo_paths:
                drop_uid: int | None = None
                drop_gid: int | None = None
                git_env = os.environ.copy()
                git_env["GIT_OPTIONAL_LOCKS"] = "0"
                git_env["GIT_CONFIG_NOSYSTEM"] = "1"
                git_env["GIT_TERMINAL_PROMPT"] = "0"

                if scanned_as_root:
                    try:
                        repo_st = os.stat(repo)
                        if repo_st.st_uid != 0:
                            drop_uid = repo_st.st_uid
                            drop_gid = repo_st.st_gid
                            try:
                                git_env["HOME"] = pwd.getpwuid(drop_uid).pw_dir
                            except KeyError:
                                git_env["HOME"] = "/nonexistent"
                    except OSError:
                        pass

                git_prefix = [
                    "git",
                    "--no-optional-locks",
                    "-c",
                    "core.fsmonitor=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.attributesFile=/dev/null",
                    "-C",
                    repo,
                ]

                rc_st, st_out, st_err, st_timed_out = run_cmd(
                    [*git_prefix, "status", "--porcelain=v1", "--branch"],
                    timeout=6.0,
                    env=git_env,
                    user=drop_uid,
                    group=drop_gid,
                )
                if st_timed_out or rc_st != 0:
                    inspection_incomplete = True
                    reason = "timed out" if st_timed_out else (safe_text(st_err.strip())[:160] or f"exit {rc_st}")
                    warnings.append(
                        f"Git status check failed for `{safe_text(repo)}` ({reason}); cannot guarantee no uncommitted or unpushed work exists."
                    )
                    continue

                branch = "HEAD"
                dirty_files = 0
                untracked_files = 0
                for idx, line in enumerate(st_out.splitlines()):
                    if idx == 0 and line.startswith("## "):
                        raw_branch = line[3:].strip()
                        if "..." in raw_branch:
                            branch = raw_branch.split("...", 1)[0].strip()
                        else:
                            branch = raw_branch.split(" ", 1)[0].strip()
                        continue
                    if line.startswith("?? "):
                        untracked_files += 1
                    elif line.strip():
                        dirty_files += 1

                rc_rem, rem_out, _rem_err, rem_timed_out = run_cmd(
                    [*git_prefix, "remote"],
                    timeout=4.0,
                    env=git_env,
                    user=drop_uid,
                    group=drop_gid,
                )
                if rem_timed_out:
                    inspection_incomplete = True
                    warnings.append(f"Git remote check timed out for `{safe_text(repo)}`.")
                has_remote = rc_rem == 0 and bool(rem_out.strip())

                rc_cnt, cnt_out, cnt_err, cnt_timed_out = run_cmd(
                    [
                        *git_prefix,
                        "rev-list",
                        "--count",
                        "--branches",
                        "--not",
                        "--remotes",
                    ],
                    timeout=6.0,
                    env=git_env,
                    user=drop_uid,
                    group=drop_gid,
                )
                if cnt_timed_out or rc_cnt != 0:
                    inspection_incomplete = True
                    reason = "timed out" if cnt_timed_out else (safe_text(cnt_err.strip())[:160] or f"exit {rc_cnt}")
                    warnings.append(
                        f"Git unpushed-commit check failed for `{safe_text(repo)}` ({reason}); unpushed commits may exist."
                    )
                    unpushed_commits = 0
                else:
                    try:
                        unpushed_commits = int(cnt_out.strip()) if cnt_out.strip() else 0
                    except ValueError:
                        inspection_incomplete = True
                        warnings.append(
                            f"Could not parse unpushed commit count for `{safe_text(repo)}`."
                        )
                        unpushed_commits = 0

                unpushed_subjects: list[str] = []
                if unpushed_commits > 0:
                    _rc_log, log_out, _log_err, log_timed_out = run_cmd(
                        [
                            *git_prefix,
                            "log",
                            "--branches",
                            "--not",
                            "--remotes",
                            "--oneline",
                            f"-n{MAX_UNPUSHED_SUBJECTS}",
                        ],
                        timeout=6.0,
                        env=git_env,
                        user=drop_uid,
                        group=drop_gid,
                    )
                    if log_timed_out:
                        inspection_incomplete = True
                        warnings.append(f"Git log timed out for `{safe_text(repo)}`.")
                    unpushed_subjects = [
                        safe_text(l.strip()) for l in log_out.splitlines() if l.strip()
                    ]

                _rc_stash, stash_out, _stash_err, stash_timed_out = run_cmd(
                    [*git_prefix, "stash", "list"],
                    timeout=4.0,
                    env=git_env,
                    user=drop_uid,
                    group=drop_gid,
                )
                if stash_timed_out:
                    inspection_incomplete = True
                    warnings.append(f"Git stash check timed out for `{safe_text(repo)}`.")
                stash_count = len([l for l in stash_out.splitlines() if l.strip()])

                git_repos.append(
                    {
                        "repoPath": repo,
                        "branch": safe_text(branch),
                        "dirtyFiles": dirty_files,
                        "untrackedFiles": untracked_files,
                        "unpushedCommits": unpushed_commits,
                        "unpushedSubjects": unpushed_subjects,
                        "hasRemote": has_remote,
                        "stashCount": stash_count,
                    }
                )

            # Sort riskiest git repos first.
            git_repos.sort(
                key=lambda r: (
                    -(r["unpushedCommits"] > 0),
                    -(r["dirtyFiles"] + r["untrackedFiles"] + r["stashCount"]),
                    r["repoPath"].lower(),
                )
            )

    duration_ms = int((time.monotonic() - t0) * 1000)
    payload = {
        "path": safe_text(canonical),
        "exists": True,
        "kind": kind,
        "sizeBytes": size_bytes,
        "defaultUser": default_user,
        "userHomes": user_homes,
        "scannedAsRoot": scanned_as_root,
        "uid": target_uid,
        "owner": target_owner,
        "parentOwner": parent_owner,
        "requiresRoot": requires_root,
        "rootReason": root_reason,
        "nestedOtherOwners": nested_other_owners,
        "unreadableCount": unreadable_count,
        "openHandles": open_handles,
        "systemdUnits": systemd_units,
        "gitRepos": git_repos,
        "warnings": warnings,
        "inspectionIncomplete": inspection_incomplete,
        "durationMs": duration_ms,
    }
    print(json.dumps(payload, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
