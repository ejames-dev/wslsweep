use crate::error::CoreError;
use crate::model::{DistroState, DistroSummary, LinuxDiskUsage};

/// Decodes stdout bytes from `wsl.exe`, which often emits UTF-16LE (with or without BOM)
/// on Windows, while Linux subcommands emit UTF-8.
pub fn decode_wsl_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }

    // UTF-16LE BOM
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        return decode_utf16le(&bytes[2..]);
    }

    // Heuristic: WSL --list outputs UTF-16LE without BOM (every second byte is often 0x00 for ASCII).
    let nul_count = bytes.iter().filter(|&&b| b == 0).count();
    if bytes.len() >= 2 && bytes.len() % 2 == 0 && nul_count > bytes.len() / 4 {
        return decode_utf16le(bytes);
    }

    String::from_utf8_lossy(bytes)
        .trim_start_matches('\u{feff}')
        .to_string()
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    String::from_utf16_lossy(&units)
        .trim_start_matches('\u{feff}')
        .to_string()
}

/// Parses `wsl.exe --list --verbose` output into structured distro entries.
pub fn parse_wsl_list_verbose(raw: &str) -> Vec<DistroSummary> {
    let mut distros = Vec::new();

    for line in raw.lines() {
        let cleaned = line.replace('\r', "");
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Skip header row (e.g. "NAME      STATE           VERSION")
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("NAME") && upper.contains("STATE") && upper.contains("VERSION") {
            continue;
        }

        let is_default = trimmed.starts_with('*');
        let rest = if is_default {
            trimmed.trim_start_matches('*').trim()
        } else {
            trimmed
        };

        // Split from the right so distro names containing spaces (e.g. "Ubuntu 24.04") stay intact.
        let mut tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }

        let version_str = tokens.pop().unwrap_or_default();
        let state_str = tokens.pop().unwrap_or_default();
        let name = tokens.join(" ");

        let Ok(wsl_version) = version_str.parse::<u8>() else {
            continue;
        };

        distros.push(DistroSummary {
            name,
            is_default,
            state: DistroState::from_raw(state_str),
            wsl_version,
            base_path: None,
            vhdx_path: None,
        });
    }

    distros
}

/// Parses `df -B1 /` output into `LinuxDiskUsage`.
pub fn parse_df_bytes(raw: &str, discard_enabled: bool) -> Result<LinuxDiskUsage, CoreError> {
    let data_line = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .nth(1)
        .ok_or_else(|| CoreError::ParseError {
            context: "df -B1 /".into(),
            details: "missing filesystem row".into(),
        })?;

    let cols: Vec<&str> = data_line.split_whitespace().collect();
    if cols.len() < 4 {
        return Err(CoreError::ParseError {
            context: "df -B1 /".into(),
            details: format!("expected at least 4 columns, got `{data_line}`"),
        });
    }

    let parse_u64 = |idx: usize, field: &str| -> Result<u64, CoreError> {
        cols[idx].parse::<u64>().map_err(|err| CoreError::ParseError {
            context: format!("df -B1 / ({field})"),
            details: format!("`{}`: {err}", cols[idx]),
        })
    };

    Ok(LinuxDiskUsage {
        filesystem: cols[0].to_string(),
        total_bytes: parse_u64(1, "total_bytes")?,
        used_bytes: parse_u64(2, "used_bytes")?,
        available_bytes: parse_u64(3, "available_bytes")?,
        discard_enabled,
        default_user: None,
        home_dir: None,
    })
}

/// Parses two-line `id -un` + `$HOME` probe output into `(default_user, home_dir)`.
pub fn parse_user_probe(raw: &str) -> (Option<String>, Option<String>) {
    let mut lines = raw
        .lines()
        .map(|l| l.replace('\r', "").trim().to_string())
        .filter(|l| !l.is_empty());
    let user = lines.next();
    let home = lines.next().filter(|h| h.starts_with('/'));
    (user, home)
}

/// Returns true if comma-separated mount options from `findmnt -no OPTIONS /` include `discard`.
pub fn parse_mount_discard(raw: &str) -> bool {
    raw.trim()
        .split(',')
        .any(|opt| opt.trim().eq_ignore_ascii_case("discard"))
}

/// Parses `wsl.exe --list --running --quiet` output into distro names.
pub fn parse_wsl_list_quiet(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.replace('\r', "").trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Normalizes a Windows Lxss Registry `BasePath` by stripping the `\\?\` extended path prefix
/// and converting `\\?\UNC\server\share` to `\\server\share`.
pub fn normalize_lxss_base_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    if let Some(unc_rest) = trimmed
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| trimmed.strip_prefix(r"\\?\unc\"))
    {
        return format!(r"\\{unc_rest}");
    }
    trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(trimmed)
        .to_string()
}

/// Extracts a Windows drive root like `C:\` from a Windows path.
pub fn extract_drive_root(path: &str) -> Option<String> {
    let normalized = normalize_lxss_base_path(path);
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Computes the gap between VHDX on-disk allocation and actual Linux filesystem used bytes.
pub fn compute_reclaimable_bytes(vhdx_on_disk: u64, linux_used: u64) -> u64 {
    vhdx_on_disk.saturating_sub(linux_used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf16le_without_bom() {
        let sample = "  NAME      STATE           VERSION\r\n* Ubuntu    Running         2\r\n";
        let utf16: Vec<u8> = sample.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(decode_wsl_output(&utf16), sample);
    }

    #[test]
    fn parses_wsl_list_verbose_with_spaces_and_default() {
        let raw = "\
  NAME            STATE           VERSION\r\n\
* Ubuntu          Running         2\r\n\
  Ubuntu 24.04    Stopped         2\r\n\
  docker-desktop  Running         2\r\n";

        let parsed = parse_wsl_list_verbose(raw);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "Ubuntu");
        assert!(parsed[0].is_default);
        assert_eq!(parsed[0].state, DistroState::Running);
        assert_eq!(parsed[0].wsl_version, 2);

        assert_eq!(parsed[1].name, "Ubuntu 24.04");
        assert!(!parsed[1].is_default);
        assert_eq!(parsed[1].state, DistroState::Stopped);
    }

    #[test]
    fn parses_df_bytes_output() {
        let raw = "\
Filesystem         1B-blocks         Used    Available Use% Mounted on\n\
/dev/sdd       1081101176832 245077184512 781031636992  24% /\n";

        let usage = parse_df_bytes(raw, true).expect("should parse df output");
        assert_eq!(usage.filesystem, "/dev/sdd");
        assert_eq!(usage.total_bytes, 1_081_101_176_832);
        assert_eq!(usage.used_bytes, 245_077_184_512);
        assert_eq!(usage.available_bytes, 781_031_636_992);
        assert!(usage.discard_enabled);
    }

    #[test]
    fn parses_mount_discard_option() {
        assert!(parse_mount_discard("rw,relatime,discard,errors=remount-ro"));
        assert!(!parse_mount_discard("rw,relatime,errors=remount-ro"));
        assert!(!parse_mount_discard("rw,nodiscard,relatime"));
    }

    #[test]
    fn normalizes_lxss_paths_and_extracts_drive_root() {
        let raw = r"\\?\C:\Users\evanj\AppData\Local\wsl\{d5e4f530}\";
        let norm = normalize_lxss_base_path(raw);
        assert_eq!(norm, r"C:\Users\evanj\AppData\Local\wsl\{d5e4f530}");
        assert_eq!(extract_drive_root(raw).as_deref(), Some(r"C:\"));

        let unc = r"\\?\UNC\fileserver\wsl\Ubuntu\";
        assert_eq!(normalize_lxss_base_path(unc), r"\\fileserver\wsl\Ubuntu");
        assert_eq!(extract_drive_root(unc), None);
    }

    #[test]
    fn parses_wsl_list_quiet_output() {
        let raw = "Ubuntu\r\n  Ubuntu 24.04  \r\n\r\n";
        assert_eq!(
            parse_wsl_list_quiet(raw),
            vec!["Ubuntu".to_string(), "Ubuntu 24.04".to_string()]
        );
    }

    #[test]
    fn computes_reclaimable_gap_safely() {
        assert_eq!(compute_reclaimable_bytes(250_000, 229_000), 21_000);
        assert_eq!(compute_reclaimable_bytes(100_000, 120_000), 0);
    }

    #[test]
    fn parses_user_probe_output() {
        let (user, home) = parse_user_probe("\n evanj \r\n /home/evanj \n");
        assert_eq!(user.as_deref(), Some("evanj"));
        assert_eq!(home.as_deref(), Some("/home/evanj"));

        let (empty_user, empty_home) = parse_user_probe("   ");
        assert_eq!(empty_user, None);
        assert_eq!(empty_home, None);
    }
}
