//! Plain sentence-case application errors and deterministic exit codes.

use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitStatus {
    Pass = 0,
    Fail = 1,
    Error = 2,
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    Usage(String),

    #[error("{0}")]
    Security(String),

    #[error("{0}")]
    Config(String),

    #[error("{0}")]
    Git(String),

    #[error("{0}")]
    GitHub(String),

    #[error("{0}")]
    RateLimit(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Io(String),

    /// Sentinel returned after printing a failing preflight report.
    #[error("")]
    CheckFailed,
}

impl AppError {
    pub fn exit_code(&self) -> ExitStatus {
        match self {
            Self::CheckFailed => ExitStatus::Fail,
            _ => ExitStatus::Error,
        }
    }
}
