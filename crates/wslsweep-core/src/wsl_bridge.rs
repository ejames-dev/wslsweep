use crate::error::CoreError;
use crate::model::{
    CompactResult, DeleteResult, DirectoryScan, DistroSummary, FstrimResult, PreflightReport,
    ReclaimPreflight, ShutdownResult, SpaceSnapshot,
};

#[cfg(windows)]
mod platform {
    use std::collections::{HashMap, HashSet};
    use std::ffi::OsStr;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR};
    use windows_sys::Win32::Storage::FileSystem::{
        GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetFileAttributesW,
        FILE_ATTRIBUTE_SPARSE_FILE, INVALID_FILE_ATTRIBUTES, INVALID_FILE_SIZE,
    };
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    use crate::error::CoreError;
    use crate::model::{
        CompactResult, DeleteResult, DirectoryScan, DistroState, DistroSummary, FstrimResult,
        HostDriveUsage, LinuxDiskUsage, PreflightReport, ReclaimPreflight, ShutdownResult,
        SpaceSnapshot, VhdxMetrics,
    };
    use crate::parsers::{
        compute_reclaimable_bytes, decode_wsl_output, extract_drive_root, normalize_lxss_base_path,
        parse_df_bytes, parse_mount_discard, parse_user_probe, parse_wsl_list_quiet,
        parse_wsl_list_verbose,
    };
    use crate::preflight::{
        blocked_preflight_report, parse_delete_guard_json, parse_preflight_json,
        validate_systemd_unit_name, DELETE_GUARD_PY, PREFLIGHT_PY,
    };
    use crate::reclaim::{
        build_diskpart_script, compute_host_gain, compute_reclaimed_bytes, detect_reclaim_blockers,
        parse_fstrim_output, parse_tasklist_csv,
    };
    use crate::safety::{
        check_protected_path, check_protected_path_with_homes, normalize_linux_path,
    };
    use crate::scanner::{parse_directory_scan_json, validate_scan_path, SCANNER_PY};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const LXSS_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Lxss";
    const MOUNT_MARKER: &str = "---WSLSWEEP_MOUNT---";
    const USER_MARKER: &str = "---WSLSWEEP_USER---";

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn to_win32_extended_path(path: &str) -> String {
        if path.starts_with(r"\\?\") {
            path.to_string()
        } else if let Some(unc_rest) = path.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{unc_rest}")
        } else if path.len() >= 2 && path.as_bytes()[1] == b':' {
            format!(r"\\?\{path}")
        } else {
            path.to_string()
        }
    }

    fn run_wsl(args: &[&str]) -> Result<String, CoreError> {
        let output = Command::new("wsl.exe")
            .args(args)
            .env("WSL_UTF8", "1")
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;

        let stdout = decode_wsl_output(&output.stdout);
        let stderr = decode_wsl_output(&output.stderr);

        if !output.status.success() {
            return Err(CoreError::CommandFailed {
                command: format!("wsl.exe {}", args.join(" ")),
                message: if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else {
                    stderr.trim().to_string()
                },
            });
        }

        Ok(stdout)
    }

    fn run_wsl_with_stdin(
        args: &[&str],
        stdin_bytes: &[u8],
    ) -> Result<(bool, String, String), CoreError> {
        let mut child = Command::new("wsl.exe")
            .args(args)
            .env("WSL_UTF8", "1")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let stdin_handle = child.stdin.take();
        let (write_res, output_res) = std::thread::scope(|s| {
            let writer = s.spawn(move || -> std::io::Result<()> {
                if let Some(mut stdin) = stdin_handle {
                    if let Err(err) = stdin.write_all(stdin_bytes) {
                        if err.kind() != std::io::ErrorKind::BrokenPipe {
                            return Err(err);
                        }
                    }
                }
                Ok(())
            });

            let output = child.wait_with_output();
            let write_result = writer.join().unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    "stdin writer thread panicked",
                ))
            });
            (write_result, output)
        });

        let output = output_res?;
        let stdout = decode_wsl_output(&output.stdout);
        let stderr = decode_wsl_output(&output.stderr);

        if !output.status.success() {
            let combined_lower = format!("{stderr}\n{stdout}").to_ascii_lowercase();
            let missing_python = args.contains(&"python3")
                && (output.status.code() == Some(127)
                    || combined_lower.contains("python3: not found")
                    || combined_lower.contains("execvpe(python3) failed")
                    || (combined_lower.contains("no such file or directory")
                        && combined_lower.contains("python3")));
            if missing_python {
                return Err(CoreError::CommandFailed {
                    command: format!("wsl.exe {}", args.join(" ")),
                    message: "python3 is not installed in this WSL distribution. Install Python 3 (e.g. `sudo apt install python3`) to enable directory scanning and safe-delete inspection.".to_string(),
                });
            }
        }

        write_res?;
        Ok((output.status.success(), stdout, stderr))
    }

    struct LxssEntry {
        base_path: String,
        vhd_file_name: String,
    }

    fn read_lxss_entries() -> HashMap<String, LxssEntry> {
        let mut map = HashMap::new();
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(lxss) = hkcu.open_subkey(LXSS_KEY) else {
            return map;
        };

        for subkey_name in lxss.enum_keys().flatten() {
            let Ok(subkey) = lxss.open_subkey(&subkey_name) else {
                continue;
            };
            let Ok(distro_name) = subkey.get_value::<String, _>("DistributionName") else {
                continue;
            };
            let Ok(raw_base) = subkey.get_value::<String, _>("BasePath") else {
                continue;
            };
            let vhd_file_name = subkey
                .get_value::<String, _>("VhdFileName")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "ext4.vhdx".to_string());

            map.insert(
                distro_name.to_ascii_lowercase(),
                LxssEntry {
                    base_path: normalize_lxss_base_path(&raw_base),
                    vhd_file_name,
                },
            );
        }

        map
    }

    fn read_vhdx_metrics(vhdx_path: &str) -> Result<VhdxMetrics, CoreError> {
        let extended = to_win32_extended_path(vhdx_path);
        let path = Path::new(&extended);
        if !path.exists() {
            return Err(CoreError::VhdxNotFound(vhdx_path.to_string()));
        }

        let logical_bytes = std::fs::metadata(path)?.len();
        let wide = to_wide_null(&extended);

        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string; `high` is a valid out pointer.
        let (on_disk_bytes, is_sparse) = unsafe {
            let mut high: u32 = 0;
            let low = GetCompressedFileSizeW(wide.as_ptr(), &mut high);
            if low == INVALID_FILE_SIZE {
                let err = GetLastError();
                if err != NO_ERROR {
                    return Err(CoreError::Win32 {
                        api: "GetCompressedFileSizeW",
                        code: err,
                    });
                }
            }
            let compressed = ((high as u64) << 32) | (low as u64);

            let attrs = GetFileAttributesW(wide.as_ptr());
            if attrs == INVALID_FILE_ATTRIBUTES {
                return Err(CoreError::Win32 {
                    api: "GetFileAttributesW",
                    code: GetLastError(),
                });
            }
            let sparse = (attrs & FILE_ATTRIBUTE_SPARSE_FILE) != 0;
            (compressed, sparse)
        };

        Ok(VhdxMetrics {
            path: vhdx_path.to_string(),
            logical_bytes,
            on_disk_bytes,
            is_sparse,
        })
    }

    fn read_host_drive_usage(drive_root: &str) -> Result<HostDriveUsage, CoreError> {
        let wide = to_wide_null(drive_root);
        let mut free_available: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;

        // SAFETY: `wide` is NUL-terminated UTF-16; all three output pointers are valid stack locals.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_available,
                &mut total_bytes,
                &mut total_free,
            )
        };

        if ok == 0 {
            return Err(CoreError::Win32 {
                api: "GetDiskFreeSpaceExW",
                code: unsafe { GetLastError() },
            });
        }

        Ok(HostDriveUsage {
            root: drive_root.to_string(),
            total_bytes,
            free_bytes: free_available,
        })
    }

    fn probe_linux_disk(distro_name: &str) -> Result<LinuxDiskUsage, CoreError> {
        let script = format!(
            "df -PB1 / || exit $?; printf '\\n{MOUNT_MARKER}\\n'; findmnt -no OPTIONS / 2>/dev/null || true; printf '\\n{USER_MARKER}\\n'; id -un 2>/dev/null || true; printf '\\n%s\\n' \"$HOME\""
        );
        let output = run_wsl(&["-d", distro_name, "--", "sh", "-c", &script])?;

        let (df_part, after_mount) = output
            .split_once(MOUNT_MARKER)
            .unwrap_or((output.as_str(), ""));
        let (mount_part, user_part) = after_mount
            .split_once(USER_MARKER)
            .unwrap_or((after_mount, ""));

        let discard_enabled = parse_mount_discard(mount_part);
        let mut usage = parse_df_bytes(df_part, discard_enabled)?;
        let (default_user, home_dir) = parse_user_probe(user_part);
        usage.default_user = default_user;
        usage.home_dir = home_dir;
        Ok(usage)
    }

    pub fn list_distros() -> Result<Vec<DistroSummary>, CoreError> {
        let raw = run_wsl(&["--list", "--verbose"])?;
        let mut distros = parse_wsl_list_verbose(&raw);

        // Unlocalized running check so non-English Windows locales still detect Running state reliably.
        let (running_probe_ok, running_lower): (bool, HashSet<String>) =
            match run_wsl(&["--list", "--running", "--quiet"]) {
                Ok(running_raw) => (
                    true,
                    parse_wsl_list_quiet(&running_raw)
                        .into_iter()
                        .map(|name| name.to_ascii_lowercase())
                        .collect(),
                ),
                Err(_) => (false, HashSet::new()),
            };

        let lxss_entries = read_lxss_entries();

        for distro in &mut distros {
            let key = distro.name.to_ascii_lowercase();
            if running_lower.contains(&key) {
                distro.state = DistroState::Running;
            } else if running_probe_ok && matches!(distro.state, DistroState::Unknown(_)) {
                distro.state = DistroState::Stopped;
            }

            if let Some(entry) = lxss_entries.get(&key) {
                distro.base_path = Some(entry.base_path.clone());
                if distro.wsl_version == 2 {
                    let vhdx = Path::new(&entry.base_path)
                        .join(&entry.vhd_file_name)
                        .to_string_lossy()
                        .to_string();
                    distro.vhdx_path = Some(vhdx);
                }
            }
        }

        Ok(distros)
    }

    pub fn get_space_snapshot(
        distro_name: &str,
        wake_if_stopped: bool,
    ) -> Result<SpaceSnapshot, CoreError> {
        let distros = list_distros()?;
        let mut distro = distros
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro_name))
            .ok_or_else(|| CoreError::DistroNotFound(distro_name.to_string()))?;

        let mut warnings = Vec::new();

        let vhdx = match distro.vhdx_path.as_deref() {
            Some(path) => match read_vhdx_metrics(path) {
                Ok(metrics) => {
                    if !metrics.is_sparse {
                        warnings.push(
                            "Sparse VHD mode is OFF — deleting Linux files will not automatically free Windows drive space."
                                .to_string(),
                        );
                    }
                    Some(metrics)
                }
                Err(err) => {
                    warnings.push(format!("Could not read VHDX metrics: {err}"));
                    None
                }
            },
            None => {
                if distro.wsl_version != 2 {
                    warnings.push(format!(
                        "`{}` is WSL version {} — only WSL 2 distributions use an ext4.vhdx virtual disk.",
                        distro.name, distro.wsl_version
                    ));
                } else {
                    warnings.push("Could not locate ext4.vhdx in the Windows Lxss registry.".into());
                }
                None
            }
        };

        let host_drive = distro
            .vhdx_path
            .as_deref()
            .and_then(extract_drive_root)
            .and_then(|root| read_host_drive_usage(&root).ok());

        if let Some(drive) = &host_drive {
            let ten_gib = 10 * 1024 * 1024 * 1024;
            if drive.free_bytes < ten_gib {
                warnings.push(format!(
                    "Host drive {} is critically low on free space (< 10 GiB).",
                    drive.root
                ));
            }
        }

        let linux = if distro.state == DistroState::Running || wake_if_stopped {
            match probe_linux_disk(&distro.name) {
                Ok(usage) => {
                    distro.state = DistroState::Running;
                    Some(usage)
                }
                Err(err) => {
                    warnings.push(format!("Could not query Linux disk usage: {err}"));
                    None
                }
            }
        } else {
            warnings.push(
                "Distro is stopped — click \"Inspect Linux Usage\" to query df without guessing."
                    .to_string(),
            );
            None
        };

        let reclaimable_bytes = match (&vhdx, &linux) {
            (Some(v), Some(l)) => compute_reclaimable_bytes(v.on_disk_bytes, l.used_bytes),
            _ => 0,
        };

        Ok(SpaceSnapshot {
            distro,
            vhdx,
            linux,
            host_drive,
            reclaimable_bytes,
            warnings,
        })
    }

    pub fn scan_directory(
        distro_name: &str,
        path: &str,
        max_depth: u8,
        as_root: bool,
        wake_if_stopped: bool,
    ) -> Result<DirectoryScan, CoreError> {
        let normalized_path = validate_scan_path(path)?;
        let clamped_depth = max_depth.clamp(1, 4);
        let depth_str = clamped_depth.to_string();

        let distros = list_distros()?;
        let distro = distros
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro_name))
            .ok_or_else(|| CoreError::DistroNotFound(distro_name.to_string()))?;

        if distro.state != DistroState::Running && !wake_if_stopped {
            return Err(CoreError::DistroStopped(distro.name));
        }

        let mut args: Vec<&str> = vec!["-d", &distro.name];
        if as_root {
            args.push("-u");
            args.push("root");
        }
        args.extend(["--", "python3", "-", &normalized_path, &depth_str]);

        let (ok, stdout, stderr) = run_wsl_with_stdin(&args, SCANNER_PY.as_bytes())?;

        if !stdout.trim().is_empty() {
            match parse_directory_scan_json(&distro.name, &stdout) {
                Ok(scan) => return Ok(scan),
                Err(err) if !ok => {
                    // Prefer structured scanner error over raw stderr if present.
                    if matches!(err, CoreError::CommandFailed { .. }) {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }

        if !ok {
            let msg = if stderr.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                stderr.trim().to_string()
            };
            return Err(CoreError::CommandFailed {
                command: format!("wsl.exe {}", args.join(" ")),
                message: msg,
            });
        }

        parse_directory_scan_json(&distro.name, &stdout)
    }

    fn detect_distro_default_user(distro_name: &str) -> Option<String> {
        let out = run_wsl(&["-d", distro_name, "--", "id", "-un"]).ok()?;
        let user = out.lines().next()?.trim();
        if user.is_empty() || user == "root" {
            None
        } else {
            Some(user.to_string())
        }
    }

    pub fn preflight_delete(
        distro_name: &str,
        path: &str,
        as_root: bool,
    ) -> Result<PreflightReport, CoreError> {
        let normalized = normalize_linux_path(path)?;

        // Fast fail on universal protected system roots before even spawning WSL.
        let initial_verdict = check_protected_path(&normalized, None)?;
        if !initial_verdict.allowed {
            return Ok(blocked_preflight_report(
                distro_name,
                path,
                initial_verdict,
                None,
            ));
        }

        let distros = list_distros()?;
        let distro = distros
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro_name))
            .ok_or_else(|| CoreError::DistroNotFound(distro_name.to_string()))?;

        if distro.state != DistroState::Running {
            return Err(CoreError::DistroStopped(distro.name));
        }

        let mut args: Vec<&str> = vec!["-d", &distro.name];
        if as_root {
            args.push("-u");
            args.push("root");
        }
        args.extend(["--", "python3", "-", &normalized]);

        let (ok, stdout, stderr) = run_wsl_with_stdin(&args, PREFLIGHT_PY.as_bytes())?;

        if !stdout.trim().is_empty() {
            match parse_preflight_json(&distro.name, path, &stdout) {
                Ok(report) => return Ok(report),
                Err(err) if !ok => {
                    if matches!(err, CoreError::CommandFailed { .. }) {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }

        if !ok {
            let msg = if stderr.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                stderr.trim().to_string()
            };
            return Err(CoreError::CommandFailed {
                command: format!("wsl.exe {}", args.join(" ")),
                message: msg,
            });
        }

        parse_preflight_json(&distro.name, path, &stdout)
    }

    pub fn execute_delete(
        distro_name: &str,
        path: &str,
        stop_services: &[String],
        use_root: bool,
    ) -> Result<DeleteResult, CoreError> {
        let started = Instant::now();
        let normalized = normalize_linux_path(path)?;

        // Defense-in-depth #1: hard denylist before touching WSL.
        let pre_verdict = check_protected_path(&normalized, None)?;
        if !pre_verdict.allowed {
            return Err(CoreError::DeleteBlocked(
                normalized,
                pre_verdict
                    .reason
                    .unwrap_or_else(|| "path is protected".to_string()),
            ));
        }

        // Validate every requested systemd unit name strictly before any invocation.
        let mut validated_units = Vec::with_capacity(stop_services.len());
        for raw_unit in stop_services {
            let clean = validate_systemd_unit_name(raw_unit)?;
            if !validated_units.contains(&clean) {
                validated_units.push(clean);
            }
        }

        let distros = list_distros()?;
        let distro = distros
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro_name))
            .ok_or_else(|| CoreError::DistroNotFound(distro_name.to_string()))?;

        if distro.state != DistroState::Running {
            return Err(CoreError::DistroStopped(distro.name));
        }

        // Defense-in-depth #2: resolve intermediate symlinks (without dereferencing a final symlink),
        // reject 9p/drvfs/virtual mounts, active mount points, and nested submounts, and collect
        // all regular user home directories from /etc/passwd BEFORE stopping any services or calling rm.
        let mut guard_args: Vec<&str> = vec!["-d", &distro.name];
        if use_root {
            guard_args.push("-u");
            guard_args.push("root");
        }
        guard_args.extend(["--", "python3", "-", &normalized]);

        let (guard_ok, guard_stdout, guard_stderr) =
            run_wsl_with_stdin(&guard_args, DELETE_GUARD_PY.as_bytes())?;
        if !guard_ok && guard_stdout.trim().is_empty() {
            return Err(CoreError::CommandFailed {
                command: format!("wsl.exe {}", guard_args.join(" ")),
                message: guard_stderr.trim().to_string(),
            });
        }
        let guard = parse_delete_guard_json(&distro.name, &guard_stdout)?;
        if let Some(reason) = guard.blocked {
            return Err(CoreError::DeleteBlocked(guard.canonical, reason));
        }
        let canonical = guard.canonical;

        // Defense-in-depth #3: re-check hard denylist on canonical path against default user and
        // every regular user / home directory collected from /etc/passwd.
        let default_user = detect_distro_default_user(&distro.name);
        let canonical_verdict =
            check_protected_path_with_homes(&canonical, default_user.as_deref(), &guard.user_homes)?;
        if !canonical_verdict.allowed {
            return Err(CoreError::DeleteBlocked(
                canonical,
                canonical_verdict
                    .reason
                    .unwrap_or_else(|| "path is protected".to_string()),
            ));
        }
        for user in &guard.regular_users {
            let user_verdict = check_protected_path(&canonical, Some(user.as_str()))?;
            if !user_verdict.allowed {
                return Err(CoreError::DeleteBlocked(
                    canonical,
                    user_verdict
                        .reason
                        .unwrap_or_else(|| "path is protected".to_string()),
                ));
            }
        }

        let mut warnings = Vec::new();
        let mut stopped_services = Vec::new();

        // Step 1: Stop requested systemd units via root `systemctl stop -- <units>`.
        if !validated_units.is_empty() {
            let mut stop_args: Vec<&str> = vec![
                "-d",
                &distro.name,
                "-u",
                "root",
                "--",
                "systemctl",
                "stop",
                "--",
            ];
            for u in &validated_units {
                stop_args.push(u.as_str());
            }
            run_wsl(&stop_args)?;
            stopped_services = validated_units;
        }

        // Step 2: Capture fast `df -PB1 /` baseline before deletion to measure actual freed ext4 bytes.
        let used_before = probe_linux_disk(&distro.name).ok().map(|u| u.used_bytes);

        // Step 3: Execute deletion via direct argv `rm -rf --one-file-system -- <canonical>`
        // (NO shell interpolation, never crosses filesystem mount boundaries).
        let mut rm_args: Vec<&str> = vec!["-d", &distro.name];
        if use_root {
            rm_args.push("-u");
            rm_args.push("root");
        }
        rm_args.extend(["--", "rm", "-rf", "--one-file-system", "--", &canonical]);

        if let Err(err) = run_wsl(&rm_args) {
            let stopped_note = if stopped_services.is_empty() {
                String::new()
            } else {
                format!(
                    " Note: these systemd units were already stopped before deletion failed: {}.",
                    stopped_services.join(", ")
                )
            };
            if !use_root && err.to_string().to_ascii_lowercase().contains("permission denied") {
                return Err(CoreError::CommandFailed {
                    command: format!("rm -rf --one-file-system -- {canonical}"),
                    message: format!(
                        "{err}. Enable \"Delete as root (wsl -u root)\" to remove root/service-owned files.{stopped_note}"
                    ),
                });
            }
            if !stopped_note.is_empty() {
                return Err(CoreError::CommandFailed {
                    command: format!("rm -rf --one-file-system -- {canonical}"),
                    message: format!("{err}.{stopped_note}"),
                });
            }
            return Err(err);
        }

        // Step 4: Verify the target path no longer exists (`os.path.exists` / `os.path.islink`).
        let mut verify_args: Vec<&str> = vec!["-d", &distro.name];
        if use_root {
            verify_args.push("-u");
            verify_args.push("root");
        }
        verify_args.extend([
            "--",
            "python3",
            "-c",
            "import os, sys; p = sys.argv[1]; sys.exit(1 if (os.path.exists(p) or os.path.islink(p)) else 0)",
            &canonical,
        ]);
        let deleted = run_wsl(&verify_args).is_ok();
        if !deleted {
            warnings.push(format!(
                "`{canonical}` still appears present after rm — an active process or mount may have recreated it."
            ));
        }

        let used_after = probe_linux_disk(&distro.name).ok().map(|u| u.used_bytes);
        let freed_estimate_bytes = match (used_before, used_after) {
            (Some(before), Some(after)) => before.saturating_sub(after),
            _ => 0,
        };

        Ok(DeleteResult {
            distro: distro.name,
            path: path.to_string(),
            normalized_path: canonical,
            deleted,
            used_root: use_root,
            stopped_services,
            freed_estimate_bytes,
            duration_ms: started.elapsed().as_millis() as u64,
            warnings,
        })
    }

    struct TempFilesGuard {
        paths: Vec<PathBuf>,
    }

    impl Drop for TempFilesGuard {
        fn drop(&mut self) {
            for path in &self.paths {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn escape_batch_path(path: &Path) -> String {
        path.to_string_lossy().replace('%', "%%")
    }

    fn try_restore_sparse(distro_name: &str) -> Result<(), String> {
        match run_wsl(&["--manage", distro_name, "--set-sparse", "true"]) {
            Ok(_) => Ok(()),
            Err(first_err) => {
                let msg = first_err.to_string();
                if msg.to_ascii_lowercase().contains("allow-unsafe") {
                    run_wsl(&[
                        "--manage",
                        distro_name,
                        "--set-sparse",
                        "true",
                        "--allow-unsafe",
                    ])
                    .map(|_| ())
                    .map_err(|retry_err| retry_err.to_string())
                } else {
                    Err(msg)
                }
            }
        }
    }

    fn run_elevated_diskpart(script_content: &str) -> Result<String, CoreError> {
        let pid = std::process::id();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let temp_dir = std::env::temp_dir();

        let dp_txt = temp_dir.join(format!("wslsweep-dp-{pid}-{ts}.txt"));
        let dp_cmd = temp_dir.join(format!("wslsweep-dp-{pid}-{ts}.cmd"));
        let log_txt = temp_dir.join(format!("wslsweep-dp-{pid}-{ts}.log"));
        let rc_txt = temp_dir.join(format!("wslsweep-dp-{pid}-{ts}.rc"));

        let _cleanup = TempFilesGuard {
            paths: vec![
                dp_txt.clone(),
                dp_cmd.clone(),
                log_txt.clone(),
                rc_txt.clone(),
            ],
        };

        std::fs::write(&dp_txt, script_content)?;

        let cmd_content = format!(
            "@echo off\r\ndiskpart.exe /s \"{}\" > \"{}\" 2>&1\r\n> \"{}\" echo(%ERRORLEVEL%\r\n",
            escape_batch_path(&dp_txt),
            escape_batch_path(&log_txt),
            escape_batch_path(&rc_txt),
        );
        std::fs::write(&dp_cmd, cmd_content)?;

        let ps_cmd_path = dp_cmd.to_string_lossy().replace('\'', "''");
        let ps_script = format!(
            "$ErrorActionPreference = 'Stop'; \
             try {{ \
                 Start-Process -FilePath 'cmd.exe' -ArgumentList '/c','\"{ps_cmd_path}\"' -Verb RunAs -Wait -WindowStyle Hidden \
             }} catch {{ \
                 $cancelMsg = (New-Object System.ComponentModel.Win32Exception 1223).Message; \
                 if ($_.Exception.NativeErrorCode -eq 1223 -or ($_.Exception.InnerException -and $_.Exception.InnerException.NativeErrorCode -eq 1223) -or $_.Exception.Message -like \"*$cancelMsg*\" -or $_.Exception.Message -match 'cancel|1223') {{ \
                     exit 1223 \
                 }}; \
                 throw \
             }}"
        );

        let ps_output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &ps_script,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;

        if !rc_txt.exists() {
            let ps_stderr = String::from_utf8_lossy(&ps_output.stderr);
            let ps_stdout = String::from_utf8_lossy(&ps_output.stdout);
            let combined = format!("{ps_stderr} {ps_stdout}").to_ascii_lowercase();

            if ps_output.status.code() == Some(1223)
                || combined.contains("cancel")
                || combined.contains("1223")
                || ps_stderr.trim().is_empty()
            {
                return Err(CoreError::ElevationCancelled);
            }

            return Err(CoreError::CommandFailed {
                command: "diskpart.exe (elevated)".to_string(),
                message: ps_stderr.trim().to_string(),
            });
        }

        let diskpart_log = std::fs::read(&log_txt)
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
            .unwrap_or_default();

        let rc_raw = std::fs::read_to_string(&rc_txt).unwrap_or_default();
        let diskpart_rc = rc_raw.trim().parse::<i32>().unwrap_or(-1);

        if diskpart_rc != 0 {
            let detail = if diskpart_log.is_empty() {
                format!("diskpart exited with code {diskpart_rc}")
            } else {
                format!("diskpart exited with code {diskpart_rc}:\n{diskpart_log}")
            };
            return Err(CoreError::CommandFailed {
                command: "diskpart.exe /s <compact-script>".to_string(),
                message: detail,
            });
        }

        Ok(diskpart_log)
    }

    pub fn reclaim_preflight(distro_name: &str) -> Result<ReclaimPreflight, CoreError> {
        let distros = list_distros()?;
        let running_distros: Vec<String> = distros
            .iter()
            .filter(|d| d.state == DistroState::Running)
            .map(|d| d.name.clone())
            .collect();

        let distro = distros
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro_name))
            .ok_or_else(|| CoreError::DistroNotFound(distro_name.to_string()))?;

        let mut warnings = Vec::new();
        let mut can_compact = distro.wsl_version == 2;
        if distro.wsl_version != 2 {
            warnings.push(format!(
                "`{}` uses WSL version {} — only WSL 2 distributions have an ext4.vhdx disk that can be compacted.",
                distro.name, distro.wsl_version
            ));
        }

        let (vhdx_path, vhdx_logical_bytes, vhdx_on_disk_bytes, is_sparse) =
            match distro.vhdx_path.as_deref() {
                Some(path) => match read_vhdx_metrics(path) {
                    Ok(metrics) => {
                        if let Err(err) = build_diskpart_script(&metrics.path) {
                            can_compact = false;
                            warnings.push(format!(
                                "VHDX path failed diskpart validation: {err}"
                            ));
                        }
                        (
                            metrics.path,
                            metrics.logical_bytes,
                            metrics.on_disk_bytes,
                            metrics.is_sparse,
                        )
                    }
                    Err(err) => {
                        can_compact = false;
                        warnings.push(format!("Could not read VHDX metrics: {err}"));
                        (path.to_string(), 0, 0, false)
                    }
                },
                None => {
                    can_compact = false;
                    warnings.push(
                        "Could not locate ext4.vhdx in the Windows Lxss registry.".to_string(),
                    );
                    (String::new(), 0, 0, false)
                }
            };

        let host_drive = if vhdx_path.is_empty() {
            None
        } else {
            extract_drive_root(&vhdx_path).and_then(|root| read_host_drive_usage(&root).ok())
        };

        // Passive: only query Linux disk usage if the target distro is already Running.
        let linux_used_bytes = if distro.state == DistroState::Running {
            match probe_linux_disk(&distro.name) {
                Ok(usage) => Some(usage.used_bytes),
                Err(err) => {
                    warnings.push(format!("Could not query Linux disk usage: {err}"));
                    None
                }
            }
        } else {
            None
        };

        let reclaimable_bytes = match linux_used_bytes {
            Some(used) => compute_reclaimable_bytes(vhdx_on_disk_bytes, used),
            None => 0,
        };

        let (mut docker_running, blockers) = match Command::new("tasklist.exe")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(output) if output.status.success() => {
                let raw = String::from_utf8_lossy(&output.stdout);
                let processes = parse_tasklist_csv(&raw);
                detect_reclaim_blockers(&processes)
            }
            _ => {
                warnings.push(
                    "Could not inspect running Windows processes via tasklist.exe.".to_string(),
                );
                (false, Vec::new())
            }
        };

        if !docker_running
            && running_distros
                .iter()
                .any(|name| name.eq_ignore_ascii_case("docker-desktop"))
        {
            docker_running = true;
        }

        if docker_running {
            warnings.push(
                "Docker Desktop is running and may automatically restart WSL2 right after shutdown, locking ext4.vhdx during compaction. Quit Docker Desktop from the system tray before continuing."
                    .to_string(),
            );
        }

        let other_running: Vec<&str> = running_distros
            .iter()
            .filter(|name| !name.eq_ignore_ascii_case(&distro.name))
            .map(String::as_str)
            .collect();
        if !other_running.is_empty() {
            warnings.push(format!(
                "Other WSL distributions are currently running ({}). Running wsl --shutdown will stop all WSL2 distributions and terminals.",
                other_running.join(", ")
            ));
        }

        if is_sparse {
            warnings.push(
                "Sparse VHD mode is ON — compaction will temporarily turn sparse mode off before running diskpart and can restore it afterward."
                    .to_string(),
            );
        }

        if let Some(drive) = &host_drive {
            let ten_gib = 10 * 1024 * 1024 * 1024;
            if drive.free_bytes < ten_gib {
                warnings.push(format!(
                    "Host drive {} is low on free space (< 10 GiB).",
                    drive.root
                ));
            }
        }

        Ok(ReclaimPreflight {
            distro: distro.name,
            distro_state: distro.state,
            vhdx_path,
            vhdx_logical_bytes,
            vhdx_on_disk_bytes,
            is_sparse,
            linux_used_bytes,
            reclaimable_bytes,
            host_drive,
            running_distros,
            docker_running,
            blockers,
            warnings,
            can_compact,
        })
    }

    pub fn run_fstrim(distro_name: &str) -> Result<FstrimResult, CoreError> {
        let started = Instant::now();
        let distros = list_distros()?;
        let distro = distros
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro_name))
            .ok_or_else(|| CoreError::DistroNotFound(distro_name.to_string()))?;

        if distro.wsl_version != 2 {
            return Err(CoreError::ReclaimError(format!(
                "WSL distribution `{}` is WSL version {} (fstrim only applies to WSL 2 ext4 disks)",
                distro.name, distro.wsl_version
            )));
        }

        let args = [
            "-d",
            distro.name.as_str(),
            "-u",
            "root",
            "--",
            "fstrim",
            "-v",
            "/",
        ];
        let output = Command::new("wsl.exe")
            .args(args)
            .env("WSL_UTF8", "1")
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;

        let stdout = decode_wsl_output(&output.stdout);
        let stderr = decode_wsl_output(&output.stderr);

        if !output.status.success() {
            return Err(CoreError::CommandFailed {
                command: format!("wsl.exe {}", args.join(" ")),
                message: if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else {
                    stderr.trim().to_string()
                },
            });
        }

        let raw_output = if stdout.trim().is_empty() && !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        let trimmed_bytes = parse_fstrim_output(&raw_output);

        Ok(FstrimResult {
            distro: distro.name,
            trimmed_bytes,
            raw_output,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }

    pub fn shutdown_wsl(timeout_secs: u64) -> Result<ShutdownResult, CoreError> {
        let started = Instant::now();
        let clamped_timeout = timeout_secs.clamp(3, 60);
        let deadline = started + Duration::from_secs(clamped_timeout);

        run_wsl(&["--shutdown"])?;

        let mut polls: u32 = 0;
        loop {
            polls = polls.saturating_add(1);
            let distros = list_distros()?;
            let remaining_running: Vec<String> = distros
                .into_iter()
                .filter(|d| d.state == DistroState::Running)
                .map(|d| d.name)
                .collect();

            if remaining_running.is_empty() {
                // Allow vmmem / WSL to fully release ext4.vhdx handles before diskpart runs.
                std::thread::sleep(Duration::from_millis(1500));

                let after_settle: Vec<String> = list_distros()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|d| d.state == DistroState::Running)
                    .map(|d| d.name)
                    .collect();

                return Ok(ShutdownResult {
                    all_stopped: after_settle.is_empty(),
                    remaining_running: after_settle,
                    polls,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            }

            if Instant::now() >= deadline {
                return Ok(ShutdownResult {
                    all_stopped: false,
                    remaining_running,
                    polls,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            }

            std::thread::sleep(Duration::from_millis(500));
        }
    }

    pub fn compact_vhdx(
        distro_name: &str,
        restore_sparse: bool,
    ) -> Result<CompactResult, CoreError> {
        let started = Instant::now();
        let distros = list_distros()?;

        let distro = distros
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro_name))
            .cloned()
            .ok_or_else(|| CoreError::DistroNotFound(distro_name.to_string()))?;

        if distro.wsl_version != 2 {
            return Err(CoreError::ReclaimError(format!(
                "WSL distribution `{}` is WSL version {} (only WSL 2 ext4.vhdx disks can be compacted)",
                distro.name, distro.wsl_version
            )));
        }

        if distro.state == DistroState::Running {
            return Err(CoreError::DistroStillRunning(distro.name));
        }

        if distro.state != DistroState::Stopped {
            return Err(CoreError::ReclaimError(format!(
                "WSL distribution `{}` is in state `{:?}`; wait until it is stopped before compacting",
                distro.name, distro.state
            )));
        }

        let vhdx_path = distro.vhdx_path.clone().ok_or_else(|| {
            CoreError::ReclaimError(format!(
                "Could not locate ext4.vhdx for distribution `{}` in the Windows registry",
                distro.name
            ))
        })?;

        let before_vhdx = read_vhdx_metrics(&vhdx_path)?;
        let host_drive_root = extract_drive_root(&vhdx_path);
        let before_host_free_bytes = host_drive_root
            .as_deref()
            .and_then(|root| read_host_drive_usage(root).ok())
            .map(|d| d.free_bytes);

        let script_content = build_diskpart_script(&vhdx_path)?;

        let mut warnings = Vec::new();
        let other_running: Vec<&str> = distros
            .iter()
            .filter(|d| {
                d.state == DistroState::Running && !d.name.eq_ignore_ascii_case(&distro.name)
            })
            .map(|d| d.name.as_str())
            .collect();
        if !other_running.is_empty() {
            warnings.push(format!(
                "Other WSL distributions remained running during compaction ({}).",
                other_running.join(", ")
            ));
        }

        let sparse_was_on = before_vhdx.is_sparse;
        let mut sparse_toggled_off = false;
        let mut sparse_restored = false;

        if sparse_was_on {
            run_wsl(&["--manage", &distro.name, "--set-sparse", "false"])?;
            sparse_toggled_off = true;
        }

        let diskpart_log = match run_elevated_diskpart(&script_content) {
            Ok(log) => log,
            Err(err) => {
                if sparse_toggled_off && restore_sparse {
                    let _ = try_restore_sparse(&distro.name);
                }
                return Err(err);
            }
        };

        if sparse_toggled_off && restore_sparse {
            match try_restore_sparse(&distro.name) {
                Ok(()) => {
                    sparse_restored = true;
                }
                Err(err) => {
                    warnings.push(format!(
                        "Compaction succeeded, but restoring sparse VHD mode failed: {err}"
                    ));
                }
            }
        }

        let after_vhdx = read_vhdx_metrics(&vhdx_path)?;
        let after_host_free_bytes = host_drive_root
            .as_deref()
            .and_then(|root| read_host_drive_usage(root).ok())
            .map(|d| d.free_bytes);

        let reclaimed_vhdx_bytes =
            compute_reclaimed_bytes(before_vhdx.on_disk_bytes, after_vhdx.on_disk_bytes);
        let reclaimed_host_bytes =
            compute_host_gain(before_host_free_bytes, after_host_free_bytes);

        Ok(CompactResult {
            distro: distro.name,
            vhdx_path,
            sparse_was_on,
            sparse_toggled_off,
            sparse_restored,
            before_on_disk_bytes: before_vhdx.on_disk_bytes,
            after_on_disk_bytes: after_vhdx.on_disk_bytes,
            reclaimed_vhdx_bytes,
            before_host_free_bytes,
            after_host_free_bytes,
            reclaimed_host_bytes,
            host_drive_root,
            diskpart_log,
            duration_ms: started.elapsed().as_millis() as u64,
            warnings,
        })
    }
}

#[cfg(not(windows))]
mod platform {
    use crate::error::CoreError;
    use crate::model::{
        CompactResult, DeleteResult, DirectoryScan, DistroSummary, FstrimResult, PreflightReport,
        ReclaimPreflight, ShutdownResult, SpaceSnapshot,
    };

    pub fn list_distros() -> Result<Vec<DistroSummary>, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn get_space_snapshot(
        _distro_name: &str,
        _wake_if_stopped: bool,
    ) -> Result<SpaceSnapshot, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn scan_directory(
        _distro_name: &str,
        _path: &str,
        _max_depth: u8,
        _as_root: bool,
        _wake_if_stopped: bool,
    ) -> Result<DirectoryScan, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn preflight_delete(
        _distro_name: &str,
        _path: &str,
        _as_root: bool,
    ) -> Result<PreflightReport, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn execute_delete(
        _distro_name: &str,
        _path: &str,
        _stop_services: &[String],
        _use_root: bool,
    ) -> Result<DeleteResult, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn reclaim_preflight(_distro_name: &str) -> Result<ReclaimPreflight, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn run_fstrim(_distro_name: &str) -> Result<FstrimResult, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn shutdown_wsl(_timeout_secs: u64) -> Result<ShutdownResult, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }

    pub fn compact_vhdx(
        _distro_name: &str,
        _restore_sparse: bool,
    ) -> Result<CompactResult, CoreError> {
        Err(CoreError::UnsupportedPlatform)
    }
}

pub fn list_distros() -> Result<Vec<DistroSummary>, CoreError> {
    platform::list_distros()
}

pub fn get_space_snapshot(
    distro_name: &str,
    wake_if_stopped: bool,
) -> Result<SpaceSnapshot, CoreError> {
    platform::get_space_snapshot(distro_name, wake_if_stopped)
}

pub fn scan_directory(
    distro_name: &str,
    path: &str,
    max_depth: u8,
    as_root: bool,
    wake_if_stopped: bool,
) -> Result<DirectoryScan, CoreError> {
    platform::scan_directory(distro_name, path, max_depth, as_root, wake_if_stopped)
}

pub fn preflight_delete(
    distro_name: &str,
    path: &str,
    as_root: bool,
) -> Result<PreflightReport, CoreError> {
    platform::preflight_delete(distro_name, path, as_root)
}

pub fn execute_delete(
    distro_name: &str,
    path: &str,
    stop_services: &[String],
    use_root: bool,
) -> Result<DeleteResult, CoreError> {
    platform::execute_delete(distro_name, path, stop_services, use_root)
}

pub fn reclaim_preflight(distro_name: &str) -> Result<ReclaimPreflight, CoreError> {
    platform::reclaim_preflight(distro_name)
}

pub fn run_fstrim(distro_name: &str) -> Result<FstrimResult, CoreError> {
    platform::run_fstrim(distro_name)
}

pub fn shutdown_wsl(timeout_secs: u64) -> Result<ShutdownResult, CoreError> {
    platform::shutdown_wsl(timeout_secs)
}

pub fn compact_vhdx(
    distro_name: &str,
    restore_sparse: bool,
) -> Result<CompactResult, CoreError> {
    platform::compact_vhdx(distro_name, restore_sparse)
}
