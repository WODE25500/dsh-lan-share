//! Security-sensitive runtime for `dsh-lan-share`.
//!
//! The public surface is intentionally small: configuration and credential
//! parsing, relative-path normalization, and the HTTP core used by the
//! standalone daemon.

mod auth;
mod core;
mod paths;
mod server;

pub use auth::{AuthTable, CredentialConfig, Expiry, Role, parse_expiry};
pub use core::{Entry, ShareConfig, ShareCore, ShareStatus};
pub use paths::{RelativePath, is_hidden_path, normalize_relative_path};
pub use server::{BoundServer, ControlCommand, ControlEvent, StartupInfo, run_bound_server};

use std::io;
use std::time::{Duration, SystemTime};

use thiserror::Error;

pub const DEFAULT_PORT: u16 = 3980;
pub const DEFAULT_RATE_LIMIT: u32 = 120;
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 100 * 1024 * 1024;

/// Typed failures from the native security boundary.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid expiry value")]
    InvalidExpiry,
    #[error("invalid relative path")]
    InvalidPath,
    #[error("path is hidden by the current policy")]
    HiddenPath,
    #[error("operation is not allowed")]
    Forbidden,
    #[error("target was not found")]
    NotFound,
    #[error("target type does not allow this operation")]
    Conflict,
    #[error("upload exceeds the configured size limit")]
    UploadTooLarge,
    #[error("upload was interrupted before completion")]
    UploadInterrupted,
    #[error("filesystem operation failed")]
    Io(#[from] io::Error),
    #[error("invalid configuration: {0}")]
    Config(String),
}

impl CoreError {
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::InvalidExpiry
            | Self::InvalidPath
            | Self::HiddenPath
            | Self::Forbidden
            | Self::Conflict
            | Self::UploadInterrupted => 400,
            Self::NotFound => 404,
            Self::UploadTooLarge => 413,
            Self::Io(_) | Self::Config(_) => 500,
        }
    }

    #[must_use]
    pub fn public_message(&self) -> &'static str {
        match self {
            Self::InvalidExpiry => "invalid expiry",
            Self::InvalidPath => "invalid path",
            Self::HiddenPath => "hidden path",
            Self::Forbidden => "forbidden",
            Self::NotFound => "not found",
            Self::Conflict => "conflict",
            Self::UploadTooLarge => "upload too large",
            Self::UploadInterrupted => "upload aborted",
            Self::Io(_) | Self::Config(_) => "internal error",
        }
    }
}

pub(crate) fn expiry_expired(expiry: Expiry, now: SystemTime) -> bool {
    matches!(expiry, Expiry::After(deadline) if now >= deadline)
}

pub(crate) fn month_duration() -> Duration {
    Duration::from_secs(30 * 24 * 60 * 60)
}
