use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("command `{command}` failed: {message}")]
    CommandFailed { command: String, message: String },

    #[error("failed to parse {context}: {details}")]
    ParseError { context: String, details: String },

    #[error("WSL distribution `{0}` not found")]
    DistroNotFound(String),

    #[error("WSL distribution `{0}` is currently stopped; confirm waking it before scanning")]
    DistroStopped(String),

    #[error("WSL distribution `{0}` is still running; shut down WSL before compacting its VHDX")]
    DistroStillRunning(String),

    #[error("VHDX file not found at `{0}`")]
    VhdxNotFound(String),

    #[error("Administrator elevation (UAC) was cancelled")]
    ElevationCancelled,

    #[error("space reclamation failed: {0}")]
    ReclaimError(String),

    #[error("invalid Linux path `{0}`: {1}")]
    InvalidPath(String, String),

    #[error("cannot scan `{0}`: {1}")]
    ScanBlocked(String, String),

    #[error("deletion of `{0}` is blocked: {1}")]
    DeleteBlocked(String, String),

    #[error("invalid systemd unit name `{0}`")]
    InvalidServiceUnit(String),

    #[error("Win32 API `{api}` failed (error code {code})")]
    Win32 { api: &'static str, code: u32 },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("this operation requires Windows (WSL host APIs are Windows-only)")]
    UnsupportedPlatform,
}
