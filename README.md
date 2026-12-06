# WSLSweep

**WSLSweep v0.1.0** is a companion Tauri v2 Windows desktop utility to [WSLPlane](https://github.com/ejames-dev/wslplane) for visually exploring WSL2 disk usage, safely deleting root/service/git-protected Linux folders, and reclaiming freed `ext4.vhdx` space back to Windows—without waking stopped distros unless you ask it to.

## Architecture

- **`crates/wslsweep-core`** — Pure Rust core library (WSL output parsers, path-safety denylist, Windows Registry Lxss discovery, Win32 VHDX compressed size & sparse detection, `wsl.exe` command bridge). Cross-platform unit tests run on both WSL/Linux and Windows.
- **`src-tauri`** — Tauri v2 Windows desktop shell exposing typed IPC commands to the frontend.
- **`src/`** — React + TypeScript + Vite UI (M1: Space Dashboard, M2: Visual Space Explorer, M3: Preflight Safety Drawer & Smart Delete, M4: Reclaim Windows Space Stepper).

## Running on Windows (Recommended for `cargo tauri dev`)

Copy or clone this repo to a native Windows folder (e.g. `C:\Users\evanj\projects\wslsweep`) so MSVC compilation and WebView2 run without WSL `/mnt/c` filesystem overhead:

```powershell
cd C:\Users\evanj\projects\wslsweep
npm install
npx tauri dev
```

## Running Tests & Checks from WSL / Linux

```bash
# Core unit tests (parsers, VHDX space math, protected-path safety)
cargo test -p wslsweep-core

# Type-check Windows Win32 + Tauri v2 code from WSL
cargo check --workspace --target x86_64-pc-windows-msvc

# Frontend type-check & production bundle
npm install
npm run build
```

## Milestones

- [x] **M1 — Scaffold & Space Dashboard:** Distro discovery, Win32 compressed VHDX size vs Linux `df` gap, sparse status, host drive free space.
- [x] **M2 — Visual Space Explorer:** Fast drill-down folder size tree over `wsl.exe` with breadcrumbs, dotfile toggle, and root/protected badges.
- [x] **M3 — Preflight Safety Engine & Smart Delete:** Root ownership, active systemd/process locks, git uncommitted/unpushed warnings, confirmed `wsl -u root` removal.
- [x] **M4 — One-Click Reclaim Pipeline:** `fstrim` → Docker/WSL shutdown verification → UAC-elevated VHDX compaction (with sparse conflict handling) → before/after verification.
