from __future__ import annotations

import json
import os
import pwd
import re
import sys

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


def safe_text(value: str) -> str:
    return value.encode("utf-8", errors="replace").decode("utf-8")


def unescape_mountinfo(raw: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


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


def parse_mountinfo() -> list[tuple[str, str]]:
    mounts: list[tuple[str, str]] = []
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


def collect_regular_users_and_homes() -> tuple[list[str], list[str]]:
    users: list[str] = []
    homes: list[str] = []
    seen_users: set[str] = set()
    seen_homes: set[str] = set()
    try:
        for entry in pwd.getpwall():
            if 1000 <= entry.pw_uid < 65534:
                uname = safe_text(entry.pw_name)
                if uname and uname not in seen_users:
                    seen_users.add(uname)
                    users.append(uname)
                raw_dir = (entry.pw_dir or "").rstrip("/") or "/"
                if raw_dir.startswith("/") and raw_dir != "/" and raw_dir != "/nonexistent":
                    if raw_dir not in seen_homes:
                        seen_homes.add(raw_dir)
                        homes.append(safe_text(raw_dir))
                    real_dir = os.path.realpath(raw_dir).rstrip("/") or "/"
                    if real_dir.startswith("/") and real_dir != "/" and real_dir not in seen_homes:
                        seen_homes.add(real_dir)
                        homes.append(safe_text(real_dir))
    except OSError:
        pass
    return users, homes


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"error": "usage: delete_guard.py <path>"}))
        return 2

    target = sys.argv[1]
    canonical = canonicalize_no_final_deref(target)
    users, homes = collect_regular_users_and_homes()

    try:
        mounts = parse_mountinfo()
    except OSError as exc:
        print(
            json.dumps(
                {
                    "canonical": safe_text(canonical),
                    "blocked": f"Cannot read /proc/self/mountinfo to verify mount safety: {exc}",
                    "regularUsers": users,
                    "userHomes": homes,
                }
            )
        )
        return 0

    ctrl = controlling_mount(canonical, mounts)
    if ctrl is not None and ctrl[1].lower() in DISALLOWED_FSTYPES:
        mp, fstype = ctrl
        print(
            json.dumps(
                {
                    "canonical": safe_text(canonical),
                    "blocked": (
                        f"Refusing to delete `{safe_text(canonical)}`: resides on `{fstype}` "
                        f"filesystem mounted at `{safe_text(mp)}`."
                    ),
                    "regularUsers": users,
                    "userHomes": homes,
                }
            )
        )
        return 0

    if any(mp == canonical for mp, _ in mounts):
        print(
            json.dumps(
                {
                    "canonical": safe_text(canonical),
                    "blocked": f"Refusing to delete `{safe_text(canonical)}`: path is an active mount point.",
                    "regularUsers": users,
                    "userHomes": homes,
                }
            )
        )
        return 0

    is_symlink = os.path.islink(canonical)
    if not is_symlink:
        nested = sorted(
            mp
            for mp, _ in mounts
            if mp != "/" and (canonical == "/" or mp.startswith(canonical + "/"))
        )
        if nested:
            sample = ", ".join(safe_text(m) for m in nested[:5])
            if len(nested) > 5:
                sample += f" (+{len(nested) - 5} more)"
            print(
                json.dumps(
                    {
                        "canonical": safe_text(canonical),
                        "blocked": (
                            f"Refusing to delete `{safe_text(canonical)}`: contains nested mount point(s) ({sample})."
                        ),
                        "regularUsers": users,
                        "userHomes": homes,
                    }
                )
            )
            return 0

    print(
        json.dumps(
            {
                "canonical": safe_text(canonical),
                "blocked": None,
                "regularUsers": users,
                "userHomes": homes,
            },
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
