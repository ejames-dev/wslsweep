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
