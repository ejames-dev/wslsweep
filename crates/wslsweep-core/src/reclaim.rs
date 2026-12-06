use std::collections::{BTreeMap, HashSet};

use crate::error::CoreError;
use crate::model::BlockerProcess;

const MAX_BLOCKERS: usize = 16;

/// Parses the trimmed byte count from `fstrim -v /` output.
///
/// Examples:
/// - `/: 12.3 GiB (13207024640 bytes) trimmed` -> `13207024640`
/// - `/: 0 B (0 bytes) trimmed` -> `0`
pub fn parse_fstrim_output(raw: &str) -> u64 {
    let mut total: u64 = 0;

    for line in raw.lines() {
        let mut rest = line;
        while let Some(open_idx) = rest.find('(') {
            let after_open = &rest[open_idx + 1..];
            let Some(close_idx) = after_open.find(')') else {
                break;
            };
            let inside = after_open[..close_idx].trim();
            if let Some(bytes) = parse_parenthesized_bytes(inside) {
                total = total.saturating_add(bytes);
                break;
            }
            rest = &after_open[close_idx + 1..];
        }
    }

    total
}

fn parse_parenthesized_bytes(inside: &str) -> Option<u64> {
    let mut parts = inside.split_whitespace();
    let num_token = parts.next()?;
    let unit_token = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let unit_lower = unit_token.to_ascii_lowercase();
    if unit_lower != "bytes" && unit_lower != "byte" {
        return None;
    }

    let digits: String = num_token.chars().filter(|&c| c != ',' && c != '_').collect();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    digits.parse::<u64>().ok()
}

/// Parses `tasklist.exe /FO CSV /NH` output into `(image_name, pid)` tuples.
pub fn parse_tasklist_csv(raw: &str) -> Vec<(String, u32)> {
    let cleaned = raw.trim_start_matches('\u{feff}');
    let mut result = Vec::new();

    for line in cleaned.lines() {
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields = parse_csv_line(trimmed);
        if fields.len() < 2 {
            continue;
        }
        let name = fields[0].trim();
        let pid_str = fields[1].trim();
        if name.is_empty() {
            continue;
        }
        if let Ok(pid) = pid_str.parse::<u32>() {
            result.push((name.to_string(), pid));
        }
    }

    result
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                ',' => {
                    fields.push(std::mem::take(&mut current));
                }
                _ => current.push(ch),
            }
        }
    }
    fields.push(current);
    fields
}

/// Identifies Docker Desktop and active WSL host processes that can interfere with or be
/// terminated by WSL shutdown and VHDX compaction.
///
/// Returns `(docker_running, blockers)`, deduplicated by process image name and ordered with
/// Docker processes first, followed by WSL host processes.
pub fn detect_reclaim_blockers(processes: &[(String, u32)]) -> (bool, Vec<BlockerProcess>) {
    struct GroupedBlocker {
        canonical_name: String,
        category: &'static str,
        priority: u8,
        first_pid: u32,
        pids: HashSet<u32>,
    }

    let mut grouped: BTreeMap<String, GroupedBlocker> = BTreeMap::new();
    let mut docker_running = false;

    for (name, pid) in processes {
        let trimmed = name.trim();
        let lower = trimmed.to_ascii_lowercase();

        let matched: Option<(&'static str, u8)> = match lower.as_str() {
            "docker desktop.exe"
            | "com.docker.backend.exe"
            | "com.docker.build.exe"
            | "vpnkit.exe" => {
                docker_running = true;
                Some(("docker", 0))
            }
            "wsl.exe" | "wslhost.exe" => Some(("wsl", 1)),
            _ => None,
        };

        let Some((category, priority)) = matched else {
            continue;
        };

        let entry = grouped.entry(lower).or_insert_with(|| GroupedBlocker {
            canonical_name: trimmed.to_string(),
            category,
            priority,
            first_pid: *pid,
            pids: HashSet::new(),
        });
        entry.pids.insert(*pid);
    }

    let mut entries: Vec<GroupedBlocker> = grouped.into_values().collect();
    entries.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| {
                a.canonical_name
                    .to_ascii_lowercase()
                    .cmp(&b.canonical_name.to_ascii_lowercase())
            })
    });

    let blockers = entries
        .into_iter()
        .take(MAX_BLOCKERS)
        .map(|g| {
            let count = g.pids.len();
            let detail = match g.category {
                "docker" => {
                    if g.canonical_name.eq_ignore_ascii_case("Docker Desktop.exe") {
                        if count > 1 {
                            format!(
                                "{count} Docker Desktop processes running — quit Docker Desktop so it does not auto-restart WSL2"
                            )
                        } else {
                            "Docker Desktop is running — quit it from the tray so it does not auto-restart WSL2"
                                .to_string()
                        }
                    } else if count > 1 {
                        format!(
                            "{count} Docker backend processes running — may auto-restart WSL2 during compaction"
                        )
                    } else {
                        "Docker backend process running — may auto-restart WSL2 during compaction"
                            .to_string()
                    }
                }
                "wsl" => {
                    if g.canonical_name.eq_ignore_ascii_case("wsl.exe") {
                        if count > 1 {
                            format!(
                                "{count} active WSL CLI sessions (will be terminated by wsl --shutdown)"
                            )
                        } else {
                            "Active WSL CLI session (will be terminated by wsl --shutdown)"
                                .to_string()
                        }
                    } else if count > 1 {
                        format!(
                            "{count} active WSL host sessions (will be terminated by wsl --shutdown)"
                        )
                    } else {
                        "Active WSL host session (will be terminated by wsl --shutdown)".to_string()
                    }
                }
                _ => format!("{count} active process(es)"),
            };

            BlockerProcess {
                name: g.canonical_name,
                pid: g.first_pid,
                category: g.category.to_string(),
                detail,
            }
        })
        .collect();

    (docker_running, blockers)
}

/// Validates a Windows `.vhdx` path and builds a safe `diskpart` compaction script.
pub fn build_diskpart_script(vhdx_path: &str) -> Result<String, CoreError> {
    if vhdx_path.is_empty() || vhdx_path.trim().is_empty() {
        return Err(CoreError::ReclaimError(
            "VHDX path cannot be empty".to_string(),
        ));
    }

    if vhdx_path != vhdx_path.trim() {
        return Err(CoreError::ReclaimError(
            "VHDX path must not have leading or trailing whitespace".to_string(),
        ));
    }

    if vhdx_path
        .chars()
        .any(|c| c == '"' || c == '\r' || c == '\n' || c == '\0' || c.is_control())
    {
        return Err(CoreError::ReclaimError(
            "VHDX path contains disallowed characters (quotes or control characters)".to_string(),
        ));
    }

    let lower = vhdx_path.to_ascii_lowercase();
    if !lower.ends_with(".vhdx") {
        return Err(CoreError::ReclaimError(format!(
            "VHDX path `{vhdx_path}` must end with .vhdx"
        )));
    }

    let stem_part = &vhdx_path[..vhdx_path.len() - 5];
    if stem_part.is_empty() || stem_part.ends_with('\\') || stem_part.ends_with('/') {
        return Err(CoreError::ReclaimError(format!(
            "VHDX path `{vhdx_path}` is missing a filename before .vhdx"
        )));
    }

    Ok(format!(
        "select vdisk file=\"{vhdx_path}\"\r\nattach vdisk readonly\r\ncompact vdisk\r\ndetach vdisk\r\n"
    ))
}

/// Computes bytes reclaimed from a VHDX file (`before - after`, clamped at 0).
pub fn compute_reclaimed_bytes(before: u64, after: u64) -> u64 {
    before.saturating_sub(after)
}

/// Computes Windows host drive free space gained (`after_free - before_free`, clamped at 0).
pub fn compute_host_gain(before_free: Option<u64>, after_free: Option<u64>) -> u64 {
    match (before_free, after_free) {
        (Some(before), Some(after)) => after.saturating_sub(before),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fstrim_gib_output() {
        let raw = "/: 12.3 GiB (13207024640 bytes) trimmed\n";
        assert_eq!(parse_fstrim_output(raw), 13_207_024_640);
    }

    #[test]
    fn parses_fstrim_zero_and_singular_byte() {
        assert_eq!(parse_fstrim_output("/: 0 B (0 bytes) trimmed"), 0);
        assert_eq!(parse_fstrim_output("/: 1 B (1 byte) trimmed"), 1);
    }

    #[test]
    fn parses_fstrim_with_parens_in_mount_and_multiple_lines() {
        let raw = "\
/mnt/(data): 512 MiB (536870912 bytes) trimmed\r\n\
/: 2 GiB (2147483648 bytes) trimmed on /dev/sdd\r\n";
        assert_eq!(
            parse_fstrim_output(raw),
            536_870_912 + 2_147_483_648
        );
    }

    #[test]
    fn parses_fstrim_invalid_or_empty_returns_zero() {
        assert_eq!(parse_fstrim_output(""), 0);
        assert_eq!(parse_fstrim_output("/: trimmed nothing"), 0);
        assert_eq!(parse_fstrim_output("/: (notanumber bytes) trimmed"), 0);
    }

    #[test]
    fn parses_tasklist_csv_handles_quotes_commas_and_headers() {
        let raw = "\u{feff}\
\"Image Name\",\"PID\",\"Session Name\",\"Session#\",\"Mem Usage\"\r\n\
\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\
\"Docker Desktop.exe\",\"14232\",\"Console\",\"1\",\"120,432 K\"\r\n\
\"weird,name\"\"quoted.exe\",\"4242\",\"Console\",\"1\",\"1,024 K\"\r\n\
INFO: No tasks are running which match the specified criteria.\r\n\
\"wslhost.exe\",\"8812\",\"Console\",\"1\",\"12,340 K\"\r\n";

        let parsed = parse_tasklist_csv(raw);
        assert_eq!(
            parsed,
            vec![
                ("System Idle Process".to_string(), 0),
                ("Docker Desktop.exe".to_string(), 14232),
                ("weird,name\"quoted.exe".to_string(), 4242),
                ("wslhost.exe".to_string(), 8812),
            ]
        );
    }

    #[test]
    fn detects_docker_and_wsl_blockers_and_deduplicates() {
        let procs = vec![
            ("notepad.exe".to_string(), 100),
            ("wslhost.exe".to_string(), 300),
            ("wslhost.exe".to_string(), 301),
            ("wslhost.exe".to_string(), 301), // duplicate pid
            ("com.docker.backend.exe".to_string(), 200),
            ("Docker Desktop.exe".to_string(), 150),
            ("wsl.exe".to_string(), 400),
            ("VPNKIT.EXE".to_string(), 250),
            ("com.docker.build.exe".to_string(), 260),
        ];

        let (docker_running, blockers) = detect_reclaim_blockers(&procs);
        assert!(docker_running);
        assert_eq!(blockers.len(), 6);

        // Docker entries come before WSL entries
        assert_eq!(blockers[0].category, "docker");
        assert_eq!(blockers[1].category, "docker");
        assert_eq!(blockers[2].category, "docker");
        assert_eq!(blockers[3].category, "docker");
        assert_eq!(blockers[4].category, "wsl");
        assert_eq!(blockers[5].category, "wsl");

        let wslhost = blockers
            .iter()
            .find(|b| b.name.eq_ignore_ascii_case("wslhost.exe"))
            .expect("should include wslhost.exe");
        assert_eq!(wslhost.pid, 300);
        assert!(wslhost.detail.contains("2 active WSL host sessions"));
    }

    #[test]
    fn detects_no_blockers_when_clean() {
        let procs = vec![
            ("explorer.exe".to_string(), 1000),
            ("wslservice.exe".to_string(), 1200),
        ];
        let (docker_running, blockers) = detect_reclaim_blockers(&procs);
        assert!(!docker_running);
        assert!(blockers.is_empty());
    }

    #[test]
    fn builds_valid_diskpart_script() {
        let path = r"C:\Users\evanj\AppData\Local\wsl\{abc-123}\ext4.vhdx";
        let script = build_diskpart_script(path).expect("valid vhdx path");
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(
            lines,
            vec![
                r#"select vdisk file="C:\Users\evanj\AppData\Local\wsl\{abc-123}\ext4.vhdx""#,
                "attach vdisk readonly",
                "compact vdisk",
                "detach vdisk",
            ]
        );

        // Case-insensitive .VHDX extension should also be accepted.
        assert!(build_diskpart_script(r"D:\WSL\ext4.VHDX").is_ok());
    }

    #[test]
    fn rejects_invalid_diskpart_paths() {
        assert!(build_diskpart_script("").is_err());
        assert!(build_diskpart_script("   ").is_err());
        assert!(build_diskpart_script(".vhdx").is_err());
        assert!(build_diskpart_script(r"C:\wsl\.vhdx").is_err());
        assert!(build_diskpart_script(r"C:\wsl\ext4.img").is_err());
        assert!(build_diskpart_script("C:\\wsl\\ext4.vhdx\nformat fs=ntfs").is_err());
        assert!(build_diskpart_script("C:\\wsl\\ext4.vhdx\r").is_err());
        assert!(build_diskpart_script("C:\\wsl\\\"evil\".vhdx").is_err());
        assert!(build_diskpart_script("C:\\wsl\\ext4\0.vhdx").is_err());
        assert!(build_diskpart_script("C:\\wsl\\ext4\t.vhdx").is_err());
        assert!(build_diskpart_script(" C:\\wsl\\ext4.vhdx").is_err());
    }

    #[test]
    fn computes_reclaimed_bytes_and_host_gain_safely() {
        assert_eq!(compute_reclaimed_bytes(500, 320), 180);
        assert_eq!(compute_reclaimed_bytes(320, 500), 0);

        assert_eq!(compute_host_gain(Some(100), Some(250)), 150);
        assert_eq!(compute_host_gain(Some(250), Some(100)), 0);
        assert_eq!(compute_host_gain(None, Some(250)), 0);
        assert_eq!(compute_host_gain(Some(100), None), 0);
    }

    #[test]
    fn serializes_reclaim_models_with_exact_camel_case_contract() {
        use crate::model::{
            CompactResult, DistroState, FstrimResult, HostDriveUsage, ReclaimPreflight,
            ShutdownResult,
        };

        let preflight = ReclaimPreflight {
            distro: "Ubuntu".into(),
            distro_state: DistroState::Running,
            vhdx_path: r"C:\wsl\ext4.vhdx".into(),
            vhdx_logical_bytes: 1000,
            vhdx_on_disk_bytes: 800,
            is_sparse: true,
            linux_used_bytes: Some(500),
            reclaimable_bytes: 300,
            host_drive: Some(HostDriveUsage {
                root: r"C:\".into(),
                total_bytes: 10_000,
                free_bytes: 2_000,
            }),
            running_distros: vec!["Ubuntu".into()],
            docker_running: false,
            blockers: vec![BlockerProcess {
                name: "wslhost.exe".into(),
                pid: 1234,
                category: "wsl".into(),
                detail: "active".into(),
            }],
            warnings: vec!["notice".into()],
            can_compact: true,
        };
        let v = serde_json::to_value(&preflight).expect("serialize ReclaimPreflight");
        for key in [
            "distro",
            "distroState",
            "vhdxPath",
            "vhdxLogicalBytes",
            "vhdxOnDiskBytes",
            "isSparse",
            "linuxUsedBytes",
            "reclaimableBytes",
            "hostDrive",
            "runningDistros",
            "dockerRunning",
            "blockers",
            "warnings",
            "canCompact",
        ] {
            assert!(v.get(key).is_some(), "missing ReclaimPreflight key `{key}`");
        }

        let fstrim = FstrimResult {
            distro: "Ubuntu".into(),
            trimmed_bytes: 4096,
            raw_output: "/: 4 KiB (4096 bytes) trimmed".into(),
            duration_ms: 42,
        };
        let fv = serde_json::to_value(&fstrim).expect("serialize FstrimResult");
        for key in ["distro", "trimmedBytes", "rawOutput", "durationMs"] {
            assert!(fv.get(key).is_some(), "missing FstrimResult key `{key}`");
        }

        let shutdown = ShutdownResult {
            all_stopped: true,
            remaining_running: vec![],
            polls: 2,
            duration_ms: 2100,
        };
        let sv = serde_json::to_value(&shutdown).expect("serialize ShutdownResult");
        for key in ["allStopped", "remainingRunning", "polls", "durationMs"] {
            assert!(sv.get(key).is_some(), "missing ShutdownResult key `{key}`");
        }

        let compact = CompactResult {
            distro: "Ubuntu".into(),
            vhdx_path: r"C:\wsl\ext4.vhdx".into(),
            sparse_was_on: true,
            sparse_toggled_off: true,
            sparse_restored: true,
            before_on_disk_bytes: 800,
            after_on_disk_bytes: 500,
            reclaimed_vhdx_bytes: 300,
            before_host_free_bytes: Some(2000),
            after_host_free_bytes: Some(2300),
            reclaimed_host_bytes: 300,
            host_drive_root: Some(r"C:\".into()),
            diskpart_log: "DiskPart successfully compacted".into(),
            duration_ms: 9500,
            warnings: vec![],
        };
        let cv = serde_json::to_value(&compact).expect("serialize CompactResult");
        for key in [
            "distro",
            "vhdxPath",
            "sparseWasOn",
            "sparseToggledOff",
            "sparseRestored",
            "beforeOnDiskBytes",
            "afterOnDiskBytes",
            "reclaimedVhdxBytes",
            "beforeHostFreeBytes",
            "afterHostFreeBytes",
            "reclaimedHostBytes",
            "hostDriveRoot",
            "diskpartLog",
            "durationMs",
            "warnings",
        ] {
            assert!(cv.get(key).is_some(), "missing CompactResult key `{key}`");
        }
    }
}
