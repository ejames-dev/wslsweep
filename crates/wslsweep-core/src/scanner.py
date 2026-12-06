import json
import os
import pwd
import stat
import sys
import time

SKIP_MOUNT_PATHS = {"/proc", "/sys", "/dev", "/mnt", "/run"}
MAX_TOP_ENTRIES = 500
MAX_NESTED_ENTRIES = 40


def safe_text(value: str) -> str:
    return value.encode("utf-8", errors="replace").decode("utf-8")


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

    root_dev = root_st.st_dev
    seen_inodes: set[tuple[int, int]] = set()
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

    def sum_subtree(dir_path: str) -> tuple[int, int]:
        """Iterative fast disk-usage sum staying on root_dev and skipping virtual mounts."""
        total = 0
        unreadable = 0
        stack = [dir_path]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for item in it:
                        item_path = item.path
                        if item_path in SKIP_MOUNT_PATHS:
                            continue
                        try:
                            st = item.stat(follow_symlinks=False)
                        except OSError:
                            unreadable += 1
                            continue
                        if st.st_dev != root_dev:
                            continue
                        total += alloc_bytes(st)
                        if stat.S_ISDIR(st.st_mode):
                            stack.append(item_path)
            except OSError:
                unreadable += 1
        return total, unreadable

    def scan_level(dir_path: str, depth: int, entry_limit: int) -> tuple[list[dict], int, int, int, int, bool]:
        entries: list[dict] = []
        total_size = 0
        entry_count = 0
        hidden_count = 0
        unreadable_total = 0

        try:
            with os.scandir(dir_path) as it:
                raw_items = list(it)
        except OSError:
            return [], 0, 0, 0, 1, False

        for item in raw_items:
            name = safe_text(item.name)
            item_path = safe_text(item.path)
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
            is_mount_boundary = (item.path in SKIP_MOUNT_PATHS) or (st.st_dev != root_dev)

            children: list[dict] = []
            entry_unreadable = 0

            if kind == "directory":
                if is_mount_boundary:
                    entry_size = 0
                else:
                    own_size = alloc_bytes(st)
                    if depth < max_depth:
                        sub_entries, sub_total, _sub_count, _sub_hidden, sub_unreadable, _sub_trunc = scan_level(
                            item.path, depth + 1, MAX_NESTED_ENTRIES
                        )
                        children = sub_entries
                        entry_size = own_size + sub_total
                        entry_unreadable = sub_unreadable
                    else:
                        sub_total, sub_unreadable = sum_subtree(item.path)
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

    entries, children_bytes, entry_count, hidden_count, unreadable_count, truncated = scan_level(
        target, 1, max_entries
    )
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
