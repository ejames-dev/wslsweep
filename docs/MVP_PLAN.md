# WSLSweep — MVP Plan & Context Handoff

## Project Overview
**WSLSweep** (`dev.ejames.wslsweep`) is a native Windows desktop app (**Tauri v2 + Rust + React/TypeScript/Vite**) and disk-cleanup companion to **[WSLPlane](https://github.com/ejames-dev/wslplane)**.

It solves four core WSL2 pain points:
1. Windows File Explorer (`\\wsl.localhost\...`) fails on root/service-owned folders, systemd locks, and large `node_modules`/git trees.
2. Deleting files inside WSL does not automatically free Windows `C:` drive space on `ext4.vhdx`.
3. Manual `sudo rm -rf` risks deleting system paths or git repos with uncommitted/unpushed local commits.
4. `diskpart compact vdisk` conflicts with `--set-sparse true` on some Windows builds unless sparse mode is toggled off around manual compaction.

## Design Conventions (Aligned with WSLPlane)
- **Naming & ID:** `WSLSweep`, `dev.ejames.wslsweep`, `v0.1.0`.
- **Visual Theme:** Matches WSLPlane's dark palette (`#0b0f14` bg, `#111822` surface, `#223042` borders, `#38bdf8` cyan, `#10b981` emerald, `#f59e0b` amber, `#f43f5e` rose, tabular `.mono` numbers).
- **Passive First:** Never wake a stopped WSL2 distro unless the user explicitly clicks to inspect/act.
- **Windowless WSL Calls:** Always pass `CREATE_NO_WINDOW` (`0x08000000`) to `wsl.exe`.
- **Privilege Model:** From Windows, `wsl.exe -d <distro> -u root` handles root deletions, `systemctl stop`, and `fstrim` without interactive `sudo` passwords—strictly gated behind explicit UI confirmation modals. UAC elevation is used only for offline `ext4.vhdx` compaction.

## Current Status (M1 Scaffold Complete)
- `crates/wslsweep-core`:
  - `model.rs`: `DistroSummary`, `VhdxMetrics`, `LinuxDiskUsage`, `HostDriveUsage`, `SpaceSnapshot`, `ProtectedPathVerdict`.
  - `parsers.rs`: UTF-16LE/UTF-8 `wsl.exe` decoder, `wsl --list --verbose`, `df -B1 /`, `findmnt` `discard`, Lxss `\\?\` normalization, reclaimable gap math (9 unit tests passing).
  - `safety.rs`: Protected system-path denylist + `..` traversal normalization (tested).
  - `wsl_bridge.rs`: Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` VHDX discovery, Win32 `GetCompressedFileSizeW` (*Size on disk*), `FILE_ATTRIBUTE_SPARSE_FILE`, `GetDiskFreeSpaceExW`, and `wsl.exe` probes (passes `cargo check --target x86_64-pc-windows-msvc`).
- `src-tauri`: Tauri v2 shell exposing `list_distros`, `get_space_snapshot`, `check_delete_safety`.
- `src/`: React + TypeScript M1 Space Dashboard (passes `npm run build`).

## Next Steps (Windows PowerShell)
1. **Verify M1 Live on Windows:** Run `npm install && npx tauri dev`, confirm distro list, `ext4.vhdx` on-disk vs logical size, sparse badge, `C:\` free space, and safety checker work live.
2. **M2 — Visual Space Explorer:**
   - Add Rust command `scan_directory(distro, path, max_depth)` running a fast Linux size probe over `wsl.exe` (`du`/stat or embedded zero-dep collector staged like WSLPlane's `collector.py`), returning sorted children with size, owner (`uid`/`user`), and type.
   - Build interactive drill-down tree/bar UI with breadcrumb navigation, dotfile toggle, and root-owned badge.
3. **M3 — Preflight Safety Engine & Smart Delete:**
   - Add `preflight_delete(distro, path)` checking:
     - `safety::check_protected_path` hard denylist
     - Ownership (`evanj` vs `root`/service user -> whether `wsl -u root` is required)
     - Open handles (`fuser`/`lsof`) & active `systemd` units referencing the path
     - Git repos inside target with uncommitted changes or **unpushed commits** (`git log --branches --not --remotes`)
   - Add `execute_delete(distro, path, stop_services, use_root)` gated behind confirmation drawer + live result refresh.
4. **M4 — One-Click Reclaim Windows Space Stepper:**
   - Pre-check Docker Desktop / active WSL processes that could re-wake WSL.
   - Run `fstrim -v /` inside WSL (`wsl -d <distro> -u root -- fstrim -v /`).
   - Run `wsl --shutdown` and poll `wsl --list --verbose` until `Stopped`.
   - UAC-elevated compaction helper: if sparse is on, toggle `wsl --manage <distro> --set-sparse false`, run `diskpart` (`select vdisk`, `attach vdisk readonly`, `compact vdisk`, `detach vdisk`), then optionally restore `--set-sparse true`.
   - Re-query `GetCompressedFileSizeW` + `C:\` free space and report reclaimed GiB.

## Deferred to v0.2
- App/Tool Trace Sweeper (keyword search across paths, systemd units, caches, and shell rc files).
- Built-in Cache Presets (`apt`, `pnpm`, `npm`, `cargo`, `pip`/`uv`, Docker, Ollama).
- Soft trash/quarantine before permanent delete & tray bloat alerts.
