use serde::Deserialize;

use crate::error::CoreError;
use crate::model::{DirectoryEntry, DirectoryScan, EntryKind};
use crate::safety::{check_protected_path, normalize_linux_path};

pub const SCANNER_PY: &str = include_str!("scanner.py");

const BLOCKED_SCAN_PREFIXES: &[&str] = &["/proc", "/sys", "/dev", "/mnt", "/run"];

/// Normalizes and validates a Linux target path before scanning inside WSL.
///
/// Rejects virtual/kernel/runtime filesystems (`/proc`, `/sys`, `/dev`, `/run`) and Windows host
/// mounts (`/mnt`) so scanning never crawls `C:\` over 9P or hangs on virtual procfs trees.
pub fn validate_scan_path(path: &str) -> Result<String, CoreError> {
    let normalized = normalize_linux_path(path)?;

    for prefix in BLOCKED_SCAN_PREFIXES {
        if normalized == *prefix || normalized.starts_with(&format!("{prefix}/")) {
            let reason = if *prefix == "/mnt" {
                "Windows-mounted drives under /mnt should be inspected from Windows rather than crawled via WSL 9P."
            } else {
                "Virtual/runtime filesystems (/proc, /sys, /dev, /run) do not occupy VHDX disk space."
            };
            return Err(CoreError::ScanBlocked(normalized, reason.to_string()));
        }
    }

    Ok(normalized)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawScanPayload {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    path: String,
    #[serde(default)]
    default_user: Option<String>,
    #[serde(default)]
    scanned_as_root: bool,
    #[serde(default)]
    total_bytes: u64,
    #[serde(default)]
    entry_count: usize,
    #[serde(default)]
    hidden_count: usize,
    #[serde(default)]
    unreadable_count: u64,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    warnings: Vec<String>,
    #[serde(default)]
    entries: Vec<RawScanEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawScanEntry {
    name: String,
    path: String,
    kind: EntryKind,
    size_bytes: u64,
    uid: u32,
    owner: String,
    is_root_owned: bool,
    is_hidden: bool,
    #[serde(default)]
    is_mount_boundary: bool,
    #[serde(default)]
    unreadable_count: u64,
    #[serde(default)]
    children: Vec<RawScanEntry>,
}

fn enrich_entry(raw: RawScanEntry, default_user: Option<&str>) -> DirectoryEntry {
    let (is_protected, protected_reason) = match check_protected_path(&raw.path, default_user) {
        Ok(verdict) => (!verdict.allowed, verdict.reason),
        Err(_) => (false, None),
    };

    let mut children: Vec<DirectoryEntry> = raw
        .children
        .into_iter()
        .map(|child| enrich_entry(child, default_user))
        .collect();
    sort_entries(&mut children);

    DirectoryEntry {
        name: raw.name,
        path: raw.path,
        kind: raw.kind,
        size_bytes: raw.size_bytes,
        uid: raw.uid,
        owner: raw.owner,
        is_root_owned: raw.is_root_owned || raw.uid == 0,
        is_hidden: raw.is_hidden,
        is_mount_boundary: raw.is_mount_boundary,
        is_protected,
        protected_reason,
        unreadable_count: raw.unreadable_count,
        children,
    }
}

fn sort_entries(entries: &mut [DirectoryEntry]) {
    entries.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
}

/// Parses JSON emitted by `scanner.py` and enriches entries with Rust protected-path verdicts.
pub fn parse_directory_scan_json(
    distro: &str,
    raw_json: &str,
) -> Result<DirectoryScan, CoreError> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ParseError {
            context: "directory scanner output".into(),
            details: "empty response from Linux scanner".into(),
        });
    }

    let raw: RawScanPayload =
        serde_json::from_str(trimmed).map_err(|err| CoreError::ParseError {
            context: "directory scanner JSON".into(),
            details: err.to_string(),
        })?;

    if let Some(err_msg) = raw.error {
        return Err(CoreError::CommandFailed {
            command: format!("scan_directory({distro})"),
            message: err_msg,
        });
    }

    let default_user = raw
        .default_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let mut entries: Vec<DirectoryEntry> = raw
        .entries
        .into_iter()
        .map(|e| enrich_entry(e, default_user.as_deref()))
        .collect();
    sort_entries(&mut entries);

    let mut warnings = raw.warnings;
    if raw.unreadable_count > 0 && !raw.scanned_as_root {
        let user_label = default_user.as_deref().unwrap_or("current user");
        warnings.push(format!(
            "{} sub-entries could not be read as `{user_label}` (root/service permissions). Enable \"Scan as root\" to include their sizes.",
            raw.unreadable_count
        ));
    }

    Ok(DirectoryScan {
        distro: distro.to_string(),
        path: raw.path,
        default_user,
        scanned_as_root: raw.scanned_as_root,
        total_bytes: raw.total_bytes,
        entry_count: raw.entry_count,
        hidden_count: raw.hidden_count,
        unreadable_count: raw.unreadable_count,
        duration_ms: raw.duration_ms,
        truncated: raw.truncated,
        warnings,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_blocks_virtual_or_windows_mount_scan_paths() {
        assert_eq!(validate_scan_path("/home/evanj/").unwrap(), "/home/evanj");
        assert_eq!(validate_scan_path("/usr/share/../lib").unwrap(), "/usr/lib");
        assert_eq!(validate_scan_path("/").unwrap(), "/");

        for blocked in [
            "/mnt",
            "/mnt/c",
            "/mnt/c/Users",
            "/proc",
            "/proc/1",
            "/sys",
            "/dev",
            "/run",
            "/run/systemd",
        ] {
            assert!(
                matches!(validate_scan_path(blocked), Err(CoreError::ScanBlocked(_, _))),
                "expected `{blocked}` to be scan-blocked"
            );
        }
    }

    #[test]
    fn parses_scanner_json_and_enriches_protection_and_sorting() {
        let sample = r#"{
            "path": "/home",
            "defaultUser": "evanj",
            "scannedAsRoot": false,
            "totalBytes": 3072,
            "entryCount": 2,
            "hiddenCount": 1,
            "unreadableCount": 3,
            "durationMs": 42,
            "truncated": false,
            "warnings": [],
            "entries": [
                {
                    "name": ".root-cache",
                    "path": "/home/.root-cache",
                    "kind": "directory",
                    "sizeBytes": 1024,
                    "uid": 0,
                    "owner": "root",
                    "isRootOwned": true,
                    "isHidden": true,
                    "isMountBoundary": false,
                    "unreadableCount": 3,
                    "children": []
                },
                {
                    "name": "evanj",
                    "path": "/home/evanj",
                    "kind": "directory",
                    "sizeBytes": 2048,
                    "uid": 1000,
                    "owner": "evanj",
                    "isRootOwned": false,
                    "isHidden": false,
                    "isMountBoundary": false,
                    "unreadableCount": 0,
                    "children": [
                        {
                            "name": "projects",
                            "path": "/home/evanj/projects",
                            "kind": "directory",
                            "sizeBytes": 1536,
                            "uid": 1000,
                            "owner": "evanj",
                            "isRootOwned": false,
                            "isHidden": false,
                            "isMountBoundary": false,
                            "unreadableCount": 0,
                            "children": []
                        }
                    ]
                }
            ]
        }"#;

        let scan = parse_directory_scan_json("Ubuntu", sample).expect("should parse scan JSON");
        assert_eq!(scan.distro, "Ubuntu");
        assert_eq!(scan.default_user.as_deref(), Some("evanj"));
        assert_eq!(scan.entries.len(), 2);

        // Sorted descending by sizeBytes
        assert_eq!(scan.entries[0].name, "evanj");
        assert!(scan.entries[0].is_protected, "/home/evanj must be protected");
        assert!(!scan.entries[0].children[0].is_protected, "/home/evanj/projects should be allowed");

        assert_eq!(scan.entries[1].name, ".root-cache");
        assert!(scan.entries[1].is_root_owned);
        assert!(scan.entries[1].is_hidden);
        assert!(!scan.entries[1].is_protected);

        assert_eq!(scan.warnings.len(), 1);
        assert!(scan.warnings[0].contains("3 sub-entries could not be read"));
    }

    #[test]
    fn surfaces_scanner_error_payload() {
        let sample = r#"{"error":"cannot access '/nope': No such file or directory"}"#;
        let err = parse_directory_scan_json("Ubuntu", sample).unwrap_err();
        assert!(matches!(err, CoreError::CommandFailed { .. }));
        assert!(err.to_string().contains("No such file or directory"));
    }
}
