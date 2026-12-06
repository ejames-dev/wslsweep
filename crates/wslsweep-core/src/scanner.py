from __future__ import annotations

import json
import os
import pwd
import re
import stat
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
MAX_TOP_ENTRIES = 500
MAX_NESTED_ENTRIES = 40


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


def join_norm(base: str, name: str) -> str:
    if base == "/":
        return "/" + name
    return base + "/" + name


def main() -> int:
    t0 = time.monotonic()
    if len(sys.argv) < 3:
        print(json.dumps({"error": "usage: scanner.py <path> <max_depth> [max_entries]"}))
        return 2

    target = sys.argv[1]
    try:
        max_depth = max(1, min(4, int(sys.argv[2])))
    except ValueError:
        max_depth = 1

    try:
        max_entries = max(10, min(2000, int(sys.argv[3]))) if len(sys.argv) > 3 else MAX_TOP_ENTRIES
    except ValueError:
        max_entries = MAX_TOP_ENTRIES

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

    current_uid = os.getuid()
    scanned_as_root = current_uid == 0
    if not scanned_as_root:
        default_user = owner_name(current_uid)
    else:
        default_user = None
        try:
            default_user = safe_text(pwd.getpwuid(1000).pw_name)
        except KeyError:
            for entry in pwd.getpwall():
                if 1000 <= entry.pw_uid < 65534 and entry.pw_dir.startswith("/home/"):
                    default_user = safe_text(entry.pw_name)
                    break

    try:
        root_st = os.lstat(target)
    except OSError as exc:
        print(json.dumps({"error": f"cannot access '{safe_text(target)}': {exc.strerror or exc}"}))
        return 1

    if not stat.S_ISDIR(root_st.st_mode):
        print(json.dumps({"error": f"'{safe_text(target)}' is not a directory"}))
        return 1

    mounts = parse_mountinfo()
    mount_points: set[str] = {mp for mp, _ in mounts if mp != "/"}
    real_target = os.path.realpath(target).rstrip("/") or "/"

    ctrl = controlling_mount(real_target, mounts)
    if ctrl is not None and ctrl[1].lower() in DISALLOWED_FSTYPES:
        mp, fstype = ctrl
        print(
            json.dumps(
                {
                    "error": (
                        f"Cannot scan '{safe_text(target)}' — resolves to '{safe_text(real_target)}' "
                        f"on '{fstype}' mount '{safe_text(mp)}' (not stored in ext4.vhdx)."
                    )
                }
            )
        )
        return 1

    root_dev = root_st.st_dev
    seen_inodes: set[tuple[int, int]] = set()
    visited_dirs: set[tuple[int, int]] = {(root_st.st_dev, root_st.st_ino)}
    warnings: list[str] = []

    def alloc_bytes(st: os.stat_result) -> int:
        if st.st_nlink > 1 and not stat.S_ISDIR(st.st_mode):
            key = (st.st_dev, st.st_ino)
            if key in seen_inodes:
                return 0
            seen_inodes.add(key)
        return st.st_blocks * 512

    def kind_of(mode: int) -> str:
        if stat.S_ISDIR(mode):
            return "directory"
        if stat.S_ISREG(mode):
            return "file"
        if stat.S_ISLNK(mode):
            return "symlink"
        return "other"

    def is_mount_point(item_path: str, real_item_path: str, st_dev: int) -> bool:
        if st_dev != root_dev:
            return True
        norm_item = item_path.rstrip("/") or "/"
        if norm_item in SKIP_MOUNT_PATHS or real_item_path in SKIP_MOUNT_PATHS:
            return True
        if norm_item != real_target and norm_item in mount_points:
            return True
        if real_item_path != real_target and real_item_path in mount_points:
            return True
        return False

    def sum_subtree(dir_path: str, real_dir_path: str) -> tuple[int, int]:
        """Iterative fast disk-usage sum staying on root_dev and skipping mounts/bind cycles."""
        total = 0
        unreadable = 0
        stack: list[tuple[str, str]] = [(dir_path, real_dir_path)]
        while stack:
            cur, real_cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for item in it:
                        item_path = item.path
                        real_item = join_norm(real_cur, item.name)
                        if item_path in SKIP_MOUNT_PATHS or real_item in SKIP_MOUNT_PATHS:
                            continue
                        try:
                            st = item.stat(follow_symlinks=False)
                        except OSError:
                            unreadable += 1
                            continue
                        if is_mount_point(item_path, real_item, st.st_dev):
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            dir_key = (st.st_dev, st.st_ino)
                            if dir_key in visited_dirs:
                                continue
                            visited_dirs.add(dir_key)
                            total += alloc_bytes(st)
                            stack.append((item_path, real_item))
                        else:
                            total += alloc_bytes(st)
            except OSError:
                unreadable += 1
        return total, unreadable

    def scan_level(
        dir_path: str, real_dir_path: str, depth: int, entry_limit: int
    ) -> tuple[list[dict], int, int, int, int, bool]:
        entries: list[dict] = []
        total_size = 0
        entry_count = 0
        hidden_count = 0
        unreadable_total = 0

        try:
            with os.scandir(dir_path) as it:
                raw_items = list(it)
        except PermissionError:
            if depth == 1:
                raise
            return [], 0, 0, 0, 1, False
        except OSError:
            if depth == 1:
                raise
            return [], 0, 0, 0, 1, False

        for item in raw_items:
            name = safe_text(item.name)
            item_path = safe_text(item.path)
            real_item = join_norm(real_dir_path, item.name)
            is_hidden = name.startswith(".")
            entry_count += 1
            if is_hidden:
                hidden_count += 1

            try:
                st = item.stat(follow_symlinks=False)
            except OSError:
                unreadable_total += 1
                continue

            mode = st.st_mode
            kind = kind_of(mode)
            uid = st.st_uid
            owner = owner_name(uid)
            is_mount_boundary = is_mount_point(item.path, real_item, st.st_dev)

            children: list[dict] = []
            entry_unreadable = 0

            if kind == "directory":
                dir_key = (st.st_dev, st.st_ino)
                if is_mount_boundary or dir_key in visited_dirs:
                    is_mount_boundary = True
                    entry_size = 0
                else:
                    visited_dirs.add(dir_key)
                    own_size = alloc_bytes(st)
                    if depth < max_depth:
                        sub_entries, sub_total, _sub_count, _sub_hidden, sub_unreadable, _sub_trunc = scan_level(
                            item.path, real_item, depth + 1, MAX_NESTED_ENTRIES
                        )
                        children = sub_entries
                        entry_size = own_size + sub_total
                        entry_unreadable = sub_unreadable
                    else:
                        sub_total, sub_unreadable = sum_subtree(item.path, real_item)
                        entry_size = own_size + sub_total
                        entry_unreadable = sub_unreadable
            else:
                entry_size = 0 if is_mount_boundary else alloc_bytes(st)

            total_size += entry_size
            unreadable_total += entry_unreadable

            entries.append(
                {
                    "name": name,
                    "path": item_path,
                    "kind": kind,
                    "sizeBytes": entry_size,
                    "uid": uid,
                    "owner": owner,
                    "isRootOwned": uid == 0,
                    "isHidden": is_hidden,
                    "isMountBoundary": is_mount_boundary,
                    "unreadableCount": entry_unreadable,
                    "children": children,
                }
            )

        entries.sort(key=lambda e: (-e["sizeBytes"], e["name"].lower()))
        truncated = len(entries) > entry_limit
        if truncated:
            entries = entries[:entry_limit]

        return entries, total_size, entry_count, hidden_count, unreadable_total, truncated

    try:
        entries, children_bytes, entry_count, hidden_count, unreadable_count, truncated = scan_level(
            target, real_target, 1, max_entries
        )
    except PermissionError:
        print(
            json.dumps(
                {
                    "error": f"Permission denied reading '{safe_text(target)}' — enable 'Scan as root' to inspect it."
                }
            )
        )
        return 1
    except OSError as exc:
        print(json.dumps({"error": f"cannot read '{safe_text(target)}': {exc.strerror or exc}"}))
        return 1

    total_bytes = alloc_bytes(root_st) + children_bytes
    duration_ms = int((time.monotonic() - t0) * 1000)

    if truncated:
        warnings.append(
            f"Showing top {len(entries)} of {entry_count} items sorted by size."
        )

    payload = {
        "path": safe_text(target),
        "defaultUser": default_user,
        "scannedAsRoot": scanned_as_root,
        "totalBytes": total_bytes,
        "entryCount": entry_count,
        "hiddenCount": hidden_count,
        "unreadableCount": unreadable_count,
        "durationMs": duration_ms,
        "truncated": truncated,
        "warnings": warnings,
        "entries": entries,
    }
    print(json.dumps(payload, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
