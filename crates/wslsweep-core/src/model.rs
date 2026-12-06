use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DistroState {
    Running,
    Stopped,
    Installing,
    Unknown(String),
}

impl DistroState {
    pub fn from_raw(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "running" => Self::Running,
            "stopped" => Self::Stopped,
            "installing" => Self::Installing,
            other => Self::Unknown(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DistroSummary {
    pub name: String,
    pub is_default: bool,
    pub state: DistroState,
    pub wsl_version: u8,
    pub base_path: Option<String>,
    pub vhdx_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VhdxMetrics {
    pub path: String,
    /// Logical file length (what Windows File Explorer shows in the "Size" column).
    pub logical_bytes: u64,
    /// Actual allocated size on NTFS (Win32 GetCompressedFileSizeW, i.e. "Size on disk").
    pub on_disk_bytes: u64,
    /// Whether the Windows NTFS FILE_ATTRIBUTE_SPARSE_FILE flag is set on ext4.vhdx.
    pub is_sparse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxDiskUsage {
    pub filesystem: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    /// Whether `/` is currently mounted with the `discard` option inside WSL.
    pub discard_enabled: bool,
    /// Default Linux username inside this distro (e.g. `evanj`), if detected.
    pub default_user: Option<String>,
    /// Default Linux user's home directory (e.g. `/home/evanj`), if detected.
    pub home_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostDriveUsage {
    pub root: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpaceSnapshot {
    pub distro: DistroSummary,
    pub vhdx: Option<VhdxMetrics>,
    pub linux: Option<LinuxDiskUsage>,
    pub host_drive: Option<HostDriveUsage>,
    /// Upper-bound estimate of reclaimable space: `vhdx.on_disk_bytes - linux.used_bytes`.
    pub reclaimable_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedPathVerdict {
    pub path: String,
    pub normalized_path: String,
    pub allowed: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EntryKind {
    Directory,
    File,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryEntry {
    pub name: String,
    pub path: String,
    pub kind: EntryKind,
    /// Actual allocated disk usage in bytes (`st_blocks * 512`), staying on one filesystem.
    pub size_bytes: u64,
    pub uid: u32,
    pub owner: String,
    pub is_root_owned: bool,
    pub is_hidden: bool,
    pub is_mount_boundary: bool,
    pub is_protected: bool,
    pub protected_reason: Option<String>,
    pub unreadable_count: u64,
    pub children: Vec<DirectoryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryScan {
    pub distro: String,
    pub path: String,
    pub default_user: Option<String>,
    pub scanned_as_root: bool,
    pub total_bytes: u64,
    pub entry_count: usize,
    pub hidden_count: usize,
    pub unreadable_count: u64,
    pub duration_ms: u64,
    pub truncated: bool,
    pub warnings: Vec<String>,
    pub entries: Vec<DirectoryEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RiskLevel {
    Safe,
    Caution,
    High,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenHandleInfo {
    pub pid: u32,
    pub user: String,
    pub command: String,
    pub path: String,
    pub access: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemdUnitRef {
    pub unit: String,
    pub active_state: String,
    pub sub_state: String,
    pub is_active: bool,
    pub matched_property: String,
    pub matched_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GitRepoStatus {
    pub repo_path: String,
    pub branch: String,
    pub dirty_files: u64,
    pub untracked_files: u64,
    pub unpushed_commits: u64,
    pub unpushed_subjects: Vec<String>,
    pub has_remote: bool,
    pub stash_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    pub distro: String,
    pub path: String,
    pub normalized_path: String,
    pub exists: bool,
    pub kind: Option<EntryKind>,
    pub size_bytes: u64,
    pub default_user: Option<String>,
    pub scanned_as_root: bool,
    pub uid: Option<u32>,
    pub owner: Option<String>,
    pub parent_owner: Option<String>,
    pub requires_root: bool,
    pub root_reason: Option<String>,
    pub nested_other_owners: Vec<String>,
    pub unreadable_count: u64,
    pub protected_verdict: ProtectedPathVerdict,
    pub open_handles: Vec<OpenHandleInfo>,
    pub systemd_units: Vec<SystemdUnitRef>,
    pub git_repos: Vec<GitRepoStatus>,
    pub risk_level: RiskLevel,
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteResult {
    pub distro: String,
    pub path: String,
    pub normalized_path: String,
    pub deleted: bool,
    pub used_root: bool,
    pub stopped_services: Vec<String>,
    pub freed_estimate_bytes: u64,
    pub duration_ms: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockerProcess {
    pub name: String,
    pub pid: u32,
    pub category: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReclaimPreflight {
    pub distro: String,
    pub distro_state: DistroState,
    pub vhdx_path: String,
    pub vhdx_logical_bytes: u64,
    pub vhdx_on_disk_bytes: u64,
    pub is_sparse: bool,
    pub linux_used_bytes: Option<u64>,
    pub reclaimable_bytes: u64,
    pub host_drive: Option<HostDriveUsage>,
    pub running_distros: Vec<String>,
    pub docker_running: bool,
    pub blockers: Vec<BlockerProcess>,
    pub warnings: Vec<String>,
    pub can_compact: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FstrimResult {
    pub distro: String,
    pub trimmed_bytes: u64,
    pub raw_output: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShutdownResult {
    pub all_stopped: bool,
    pub remaining_running: Vec<String>,
    pub polls: u32,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactResult {
    pub distro: String,
    pub vhdx_path: String,
    pub sparse_was_on: bool,
    pub sparse_toggled_off: bool,
    pub sparse_restored: bool,
    pub before_on_disk_bytes: u64,
    pub after_on_disk_bytes: u64,
    pub reclaimed_vhdx_bytes: u64,
    pub before_host_free_bytes: Option<u64>,
    pub after_host_free_bytes: Option<u64>,
    pub reclaimed_host_bytes: u64,
    pub host_drive_root: Option<String>,
    pub diskpart_log: String,
    pub duration_ms: u64,
    pub warnings: Vec<String>,
}
