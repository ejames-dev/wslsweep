use serde::Deserialize;

use crate::error::CoreError;
use crate::model::{
    EntryKind, GitRepoStatus, OpenHandleInfo, PreflightReport, RiskLevel, SystemdUnitRef,
};
use crate::safety::{check_protected_path_with_homes, normalize_linux_path};

pub const PREFLIGHT_PY: &str = include_str!("preflight.py");
pub const DELETE_GUARD_PY: &str = include_str!("delete_guard.py");

/// Result of running `delete_guard.py` inside WSL before `rm -rf`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteGuardPayload {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub canonical: String,
    #[serde(default)]
    pub blocked: Option<String>,
    #[serde(default)]
    pub regular_users: Vec<String>,
    #[serde(default)]
    pub user_homes: Vec<String>,
}

/// Parses JSON emitted by `delete_guard.py` and normalizes the returned canonical path.
pub fn parse_delete_guard_json(
    distro: &str,
    raw_json: &str,
) -> Result<DeleteGuardPayload, CoreError> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ParseError {
            context: "delete guard output".into(),
            details: "empty response from Linux delete guard".into(),
        });
    }

    let mut payload: DeleteGuardPayload =
        serde_json::from_str(trimmed).map_err(|err| CoreError::ParseError {
            context: "delete guard JSON".into(),
            details: err.to_string(),
        })?;

    if let Some(err_msg) = payload.error {
        return Err(CoreError::CommandFailed {
            command: format!("delete_guard({distro})"),
            message: err_msg,
        });
    }

    payload.canonical = normalize_linux_path(&payload.canonical)?;
    Ok(payload)
}

/// Validates a systemd unit name before passing it to `systemctl stop -- <unit>`.
///
/// Allows only safe unit identifiers ending in `.service`, `.socket`, or `.timer` with
/// ASCII alphanumeric, `@`, `.`, `_`, `:`, or `-` characters (never starting with `-`),
/// and rejects session/system-critical units (`user@*`, `systemd-*`, `dbus*`, `wsl*`,
/// `session-*`, `init.scope`).
pub fn validate_systemd_unit_name(unit: &str) -> Result<String, CoreError> {
    let trimmed = unit.trim();
    let valid_len = !trimmed.is_empty() && trimmed.len() <= 128;
    let valid_start = !trimmed.starts_with('-');
    let valid_suffix = trimmed.ends_with(".service")
        || trimmed.ends_with(".socket")
        || trimmed.ends_with(".timer");
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b':' | b'-'));

    let lower = trimmed.to_ascii_lowercase();
    let is_critical = lower.starts_with("user@")
        || lower.starts_with("systemd-")
        || lower.starts_with("dbus")
        || lower.starts_with("wsl")
        || lower.starts_with("session-")
        || lower == "init.scope";

    if valid_len && valid_start && valid_suffix && valid_chars && !is_critical {
        Ok(trimmed.to_string())
    } else {
        Err(CoreError::InvalidServiceUnit(unit.to_string()))
    }
}

/// Evaluates the overall deletion risk level from the structured preflight findings.
pub fn compute_risk_level(
    allowed: bool,
    requires_root: bool,
    unreadable_count: u64,
    open_handles: &[OpenHandleInfo],
    systemd_units: &[SystemdUnitRef],
    git_repos: &[GitRepoStatus],
) -> RiskLevel {
    if !allowed {
        return RiskLevel::Blocked;
    }

    let has_active_service = systemd_units.iter().any(|u| u.is_active);
    let has_open_handles = !open_handles.is_empty();
    let has_dirty_or_unpushed_git = git_repos.iter().any(|g| {
        g.unpushed_commits > 0 || g.dirty_files > 0 || g.untracked_files > 0 || g.stash_count > 0
    });

    if has_active_service || has_open_handles || has_dirty_or_unpushed_git {
        return RiskLevel::High;
    }

    if requires_root || unreadable_count > 0 || !git_repos.is_empty() {
        return RiskLevel::Caution;
    }

    RiskLevel::Safe
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPreflightPayload {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    path: String,
    #[serde(default)]
    exists: bool,
    #[serde(default)]
    kind: Option<EntryKind>,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default)]
    default_user: Option<String>,
    #[serde(default)]
    user_homes: Vec<String>,
    #[serde(default)]
    scanned_as_root: bool,
    #[serde(default)]
    uid: Option<u32>,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    parent_owner: Option<String>,
    #[serde(default)]
    requires_root: bool,
    #[serde(default)]
    root_reason: Option<String>,
    #[serde(default)]
    nested_other_owners: Vec<String>,
    #[serde(default)]
    unreadable_count: u64,
    #[serde(default)]
    open_handles: Vec<OpenHandleInfo>,
    #[serde(default)]
    systemd_units: Vec<SystemdUnitRef>,
    #[serde(default)]
    git_repos: Vec<GitRepoStatus>,
    #[serde(default)]
    warnings: Vec<String>,
    #[serde(default)]
    inspection_incomplete: bool,
    #[serde(default)]
    duration_ms: u64,
}

/// Parses JSON emitted by `preflight.py`, re-evaluates the Rust hard denylist with the
/// detected `default_user`, and computes the final `RiskLevel` and consolidated warnings.
pub fn parse_preflight_json(
    distro: &str,
    original_path: &str,
    raw_json: &str,
) -> Result<PreflightReport, CoreError> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err(CoreError::ParseError {
            context: "preflight output".into(),
            details: "empty response from Linux preflight script".into(),
        });
    }

    let raw: RawPreflightPayload =
        serde_json::from_str(trimmed).map_err(|err| CoreError::ParseError {
            context: "preflight JSON".into(),
            details: err.to_string(),
        })?;

    if let Some(err_msg) = raw.error {
        return Err(CoreError::CommandFailed {
            command: format!("preflight_delete({distro})"),
            message: err_msg,
        });
    }

    let default_user = raw
        .default_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let check_target = if raw.path.is_empty() {
        original_path
    } else {
        raw.path.as_str()
    };
    let protected_verdict =
        check_protected_path_with_homes(check_target, default_user.as_deref(), &raw.user_homes)?;

    let mut risk_level = compute_risk_level(
        protected_verdict.allowed,
        raw.requires_root,
        raw.unreadable_count,
        &raw.open_handles,
        &raw.systemd_units,
        &raw.git_repos,
    );
    if protected_verdict.allowed && raw.inspection_incomplete {
        risk_level = RiskLevel::High;
    }

    let mut warnings = raw.warnings;
    if raw.inspection_incomplete && warnings.is_empty() {
        warnings.push(
            "Preflight inspection was incomplete (timeout or command failure); treating target as high risk."
                .to_string(),
        );
    }
    if !protected_verdict.allowed {
        if let Some(reason) = &protected_verdict.reason {
            warnings.insert(0, reason.clone());
        }
    }

    let unpushed_repos: Vec<&GitRepoStatus> = raw
        .git_repos
        .iter()
        .filter(|g| g.unpushed_commits > 0)
        .collect();
    if !unpushed_repos.is_empty() {
        let total_commits: u64 = unpushed_repos.iter().map(|g| g.unpushed_commits).sum();
        warnings.push(format!(
            "{} git repositor{} inside target contain {} unpushed local commit{} that will be permanently lost.",
            unpushed_repos.len(),
            if unpushed_repos.len() == 1 { "y" } else { "ies" },
            total_commits,
            if total_commits == 1 { "" } else { "s" },
        ));
    }

    let dirty_repos = raw
        .git_repos
        .iter()
        .filter(|g| g.dirty_files > 0 || g.untracked_files > 0 || g.stash_count > 0)
        .count();
    if dirty_repos > 0 {
        warnings.push(format!(
            "{dirty_repos} git repositor{} inside target have uncommitted changes, untracked files, or stashes.",
            if dirty_repos == 1 { "y" } else { "ies" }
        ));
    }

    let active_units = raw.systemd_units.iter().filter(|u| u.is_active).count();
    if active_units > 0 {
        warnings.push(format!(
            "{active_units} active systemd unit{} reference this path — stop them before deleting.",
            if active_units == 1 { "" } else { "s" }
        ));
    }

    if !raw.open_handles.is_empty() {
        warnings.push(format!(
            "{} running process handle{} currently reference this path.",
            raw.open_handles.len(),
            if raw.open_handles.len() == 1 { "" } else { "s" }
        ));
    }

    Ok(PreflightReport {
        distro: distro.to_string(),
        path: original_path.to_string(),
        normalized_path: protected_verdict.normalized_path.clone(),
        exists: raw.exists,
        kind: raw.kind,
        size_bytes: raw.size_bytes,
        default_user,
        scanned_as_root: raw.scanned_as_root,
        uid: raw.uid,
        owner: raw.owner,
        parent_owner: raw.parent_owner,
        requires_root: raw.requires_root,
        root_reason: raw.root_reason,
        nested_other_owners: raw.nested_other_owners,
        unreadable_count: raw.unreadable_count,
        protected_verdict,
        open_handles: raw.open_handles,
        systemd_units: raw.systemd_units,
        git_repos: raw.git_repos,
        risk_level,
        warnings,
        duration_ms: raw.duration_ms,
    })
}

/// Builds a fast local `Blocked` `PreflightReport` when the hard denylist already rejects
/// a path before invoking WSL.
pub fn blocked_preflight_report(
    distro: &str,
    original_path: &str,
    verdict: crate::model::ProtectedPathVerdict,
    default_user: Option<String>,
) -> PreflightReport {
    let warnings = verdict.reason.clone().into_iter().collect();
    PreflightReport {
        distro: distro.to_string(),
        path: original_path.to_string(),
        normalized_path: verdict.normalized_path.clone(),
        exists: true,
        kind: None,
        size_bytes: 0,
        default_user,
        scanned_as_root: false,
        uid: None,
        owner: None,
        parent_owner: None,
        requires_root: false,
        root_reason: None,
        nested_other_owners: Vec::new(),
        unreadable_count: 0,
        protected_verdict: verdict,
        open_handles: Vec::new(),
        systemd_units: Vec::new(),
        git_repos: Vec::new(),
        risk_level: RiskLevel::Blocked,
        warnings,
        duration_ms: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_systemd_unit_names_strictly() {
        for valid in [
            "ollama.service",
            "docker.socket",
            "apt-daily.timer",
            "postgresql@16-main.service",
            "my_app:v2.service",
        ] {
            assert_eq!(validate_systemd_unit_name(valid).unwrap(), valid);
        }

        for invalid in [
            "",
            "-ollama.service",
            "ollama.service; rm -rf /",
            "ollama",
            "../etc/passwd.service",
            "foo bar.service",
            "foo.mount",
            "user@1000.service",
            "USER@1000.service",
            "systemd-journald.service",
            "systemd-udevd.socket",
            "dbus.service",
            "dbus.socket",
            "dbus-broker.service",
            "wsl-pro.service",
            "session-1.scope",
            "init.scope",
        ] {
            assert!(
                validate_systemd_unit_name(invalid).is_err(),
                "expected `{invalid}` to be rejected"
            );
        }
    }

    #[test]
    fn parses_high_risk_preflight_with_git_unpushed_and_systemd() {
        let sample = r#"{
            "path": "/home/evanj/projects/demo",
            "exists": true,
            "kind": "directory",
            "sizeBytes": 536870912,
            "defaultUser": "evanj",
            "scannedAsRoot": false,
            "uid": 1000,
            "owner": "evanj",
            "parentOwner": "evanj",
            "requiresRoot": false,
            "rootReason": null,
            "nestedOtherOwners": [],
            "unreadableCount": 0,
            "openHandles": [
                {
                    "pid": 412,
                    "user": "evanj",
                    "command": "node",
                    "path": "/home/evanj/projects/demo",
                    "access": "cwd"
                }
            ],
            "systemdUnits": [
                {
                    "unit": "demo-worker.service",
                    "activeState": "active",
                    "subState": "running",
                    "isActive": true,
                    "matchedProperty": "WorkingDirectory",
                    "matchedValue": "/home/evanj/projects/demo"
                }
            ],
            "gitRepos": [
                {
                    "repoPath": "/home/evanj/projects/demo",
                    "branch": "feat/wip",
                    "dirtyFiles": 2,
                    "untrackedFiles": 1,
                    "unpushedCommits": 3,
                    "unpushedSubjects": ["abc1234 wip commit"],
                    "hasRemote": true,
                    "stashCount": 1
                }
            ],
            "warnings": [],
            "durationMs": 85
        }"#;

        let report = parse_preflight_json("Ubuntu", "/home/evanj/projects/demo", sample)
            .expect("should parse preflight report");
        assert!(report.protected_verdict.allowed);
        assert_eq!(report.risk_level, RiskLevel::High);
        assert_eq!(report.git_repos[0].unpushed_commits, 3);
        assert_eq!(report.systemd_units.len(), 1);
        assert_eq!(report.open_handles.len(), 1);
        assert!(report.warnings.iter().any(|w| w.contains("3 unpushed local commits")));
        assert!(report.warnings.iter().any(|w| w.contains("1 active systemd unit")));
    }

    #[test]
    fn enforces_user_home_protection_from_detected_default_user() {
        let sample = r#"{
            "path": "/home/evanj",
            "exists": true,
            "kind": "directory",
            "sizeBytes": 1024,
            "defaultUser": "evanj",
            "scannedAsRoot": false,
            "uid": 1000,
            "owner": "evanj",
            "parentOwner": "root",
            "requiresRoot": true,
            "rootReason": "parent directory `/home` is owned by `root`",
            "nestedOtherOwners": [],
            "unreadableCount": 0,
            "openHandles": [],
            "systemdUnits": [],
            "gitRepos": [],
            "warnings": [],
            "durationMs": 12
        }"#;

        let report = parse_preflight_json("Ubuntu", "/home/evanj", sample).unwrap();
        assert!(!report.protected_verdict.allowed);
        assert_eq!(report.risk_level, RiskLevel::Blocked);
    }

    #[test]
    fn computes_caution_for_root_owned_safe_tool_dir() {
        let risk = compute_risk_level(true, true, 0, &[], &[], &[]);
        assert_eq!(risk, RiskLevel::Caution);

        let safe = compute_risk_level(true, false, 0, &[], &[], &[]);
        assert_eq!(safe, RiskLevel::Safe);
    }

    #[test]
    fn fails_closed_to_high_risk_when_inspection_incomplete() {
        let sample = r#"{
            "path": "/home/evanj/projects/demo",
            "exists": true,
            "kind": "directory",
            "sizeBytes": 1024,
            "defaultUser": "evanj",
            "userHomes": ["/home/evanj", "/home/alice"],
            "scannedAsRoot": false,
            "uid": 1000,
            "owner": "evanj",
            "parentOwner": "evanj",
            "requiresRoot": false,
            "rootReason": null,
            "nestedOtherOwners": [],
            "unreadableCount": 0,
            "openHandles": [],
            "systemdUnits": [],
            "gitRepos": [],
            "warnings": ["Git status check failed for `/home/evanj/projects/demo` (timed out)"],
            "inspectionIncomplete": true,
            "durationMs": 6012
        }"#;

        let report = parse_preflight_json("Ubuntu", "/home/evanj/projects/demo", sample).unwrap();
        assert!(report.protected_verdict.allowed);
        assert_eq!(report.risk_level, RiskLevel::High);

        // Even when inspectionIncomplete is true, blocked paths remain Blocked.
        let blocked_sample = sample.replace("/home/evanj/projects/demo", "/home/alice");
        let blocked = parse_preflight_json("Ubuntu", "/home/alice", &blocked_sample).unwrap();
        assert!(!blocked.protected_verdict.allowed);
        assert_eq!(blocked.risk_level, RiskLevel::Blocked);
    }

    #[test]
    fn parses_delete_guard_payload() {
        let ok_json = r#"{
            "canonical": "/home/evanj/cache",
            "blocked": null,
            "regularUsers": ["evanj", "alice"],
            "userHomes": ["/home/evanj", "/home/alice"]
        }"#;
        let guard = parse_delete_guard_json("Ubuntu", ok_json).unwrap();
        assert_eq!(guard.canonical, "/home/evanj/cache");
        assert!(guard.blocked.is_none());
        assert_eq!(guard.regular_users, vec!["evanj", "alice"]);

        let blocked_json = r#"{
            "canonical": "/c/Users/evanj",
            "blocked": "Refusing to delete `/c/Users/evanj`: resides on `9p` filesystem",
            "regularUsers": ["evanj"],
            "userHomes": ["/home/evanj"]
        }"#;
        let blocked = parse_delete_guard_json("Ubuntu", blocked_json).unwrap();
        assert!(blocked.blocked.unwrap().contains("9p"));
    }
}
