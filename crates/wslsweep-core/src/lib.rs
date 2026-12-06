pub mod error;
pub mod model;
pub mod parsers;
pub mod preflight;
pub mod reclaim;
pub mod safety;
pub mod scanner;
pub mod wsl_bridge;

pub use error::CoreError;
pub use model::{
    BlockerProcess, CompactResult, DeleteResult, DirectoryEntry, DirectoryScan, DistroState,
    DistroSummary, EntryKind, FstrimResult, GitRepoStatus, HostDriveUsage, LinuxDiskUsage,
    OpenHandleInfo, PreflightReport, ProtectedPathVerdict, ReclaimPreflight, RiskLevel,
    ShutdownResult, SpaceSnapshot, SystemdUnitRef, VhdxMetrics,
};
pub use preflight::{compute_risk_level, parse_preflight_json, validate_systemd_unit_name};
pub use reclaim::{
    build_diskpart_script, compute_host_gain, compute_reclaimed_bytes, detect_reclaim_blockers,
    parse_fstrim_output, parse_tasklist_csv,
};
pub use safety::{check_protected_path, normalize_linux_path};
pub use scanner::{parse_directory_scan_json, validate_scan_path};
pub use wsl_bridge::{
    compact_vhdx, execute_delete, get_space_snapshot, list_distros, preflight_delete,
    reclaim_preflight, run_fstrim, scan_directory, shutdown_wsl,
};
