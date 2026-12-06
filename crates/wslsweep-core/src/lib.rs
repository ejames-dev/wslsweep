pub mod error;
pub mod model;
pub mod parsers;
pub mod safety;
pub mod scanner;
pub mod wsl_bridge;

pub use error::CoreError;
pub use model::{
    DirectoryEntry, DirectoryScan, DistroState, DistroSummary, EntryKind, HostDriveUsage,
    LinuxDiskUsage, ProtectedPathVerdict, SpaceSnapshot, VhdxMetrics,
};
pub use safety::{check_protected_path, normalize_linux_path};
pub use scanner::{parse_directory_scan_json, validate_scan_path};
pub use wsl_bridge::{get_space_snapshot, list_distros, scan_directory};
