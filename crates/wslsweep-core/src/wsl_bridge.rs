use crate::error::CoreError;
use crate::model::{DirectoryScan, DistroSummary, SpaceSnapshot};

#[cfg(windows)]
mod platform {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR};
    use windows_sys::Win32::Storage::FileSystem::{
        GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetFileAttributesW,
        FILE_ATTRIBUTE_SPARSE_FILE, INVALID_FILE_ATTRIBUTES, INVALID_FILE_SIZE,
    };
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    use crate::error::CoreError;
    use crate::model::{
        DirectoryScan, DistroState, DistroSummary, HostDriveUsage, LinuxDiskUsage, SpaceSnapshot,
        VhdxMetrics,
    };
    use crate::parsers::{
        compute_reclaimable_bytes, decode_wsl_output, extract_drive_root, normalize_lxss_base_path,
        parse_df_bytes, parse_mount_discard, parse_user_probe, parse_wsl_list_verbose,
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

    fn run_wsl(args: &[&str]) -> Result<String, CoreError> {
        let output = Command::new("wsl.exe")
            .args(args)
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

    fn run_wsl_with_stdin(args: &[&str], stdin_bytes: &[u8]) -> Result<(bool, String, String), CoreError> {
        let mut child = Command::new("wsl.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(stdin_bytes)?;
        }

        let output = child.wait_with_output()?;
        let stdout = decode_wsl_output(&output.stdout);
        let stderr = decode_wsl_output(&output.stderr);
        Ok((output.status.success(), stdout, stderr))
    }

    fn read_lxss_base_paths() -> HashMap<String, String> {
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
            map.insert(distro_name, normalize_lxss_base_path(&raw_base));
        }

        map
    }

    fn read_vhdx_metrics(vhdx_path: &str) -> Result<VhdxMetrics, CoreError> {
        let path = Path::new(vhdx_path);
        if !path.exists() {
            return Err(CoreError::VhdxNotFound(vhdx_path.to_string()));
        }

        let logical_bytes = std::fs::metadata(path)?.len();
        let wide = to_wide_null(vhdx_path);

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
            "df -B1 / && printf '\\n{MOUNT_MARKER}\\n' && findmnt -no OPTIONS / ; printf '\\n{USER_MARKER}\\n' ; id -un ; printf '\\n%s\\n' \"$HOME\""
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
        let base_paths = read_lxss_base_paths();

        for distro in &mut distros {
            if let Some(base) = base_paths.get(&distro.name) {
                let vhdx = format!(r"{base}\ext4.vhdx");
                distro.base_path = Some(base.clone());
                distro.vhdx_path = Some(vhdx);
            }
        }

        Ok(distros)
    }

    pub fn get_space_snapshot(
        distro_name: &str,
        wake_if_stopped: bool,
    ) -> Result<SpaceSnapshot, CoreError> {
        let distros = list_distros()?;
        let distro = distros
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
                warnings.push("Could not locate ext4.vhdx in the Windows Lxss registry.".into());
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
                Ok(usage) => Some(usage),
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
}

#[cfg(not(windows))]
mod platform {
    use crate::error::CoreError;
    use crate::model::{DirectoryScan, DistroSummary, SpaceSnapshot};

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
