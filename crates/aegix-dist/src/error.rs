//! Typed error taxonomy for release automation and distribution operations.

#![deny(unsafe_code)]

use std::path::PathBuf;
use thiserror::Error;

/// Typed errors occurring during release packaging, verification, and self-update.
#[derive(Error, Debug)]
pub enum DistError {
    #[error("I/O failure during distribution operation: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization failure: {0}")]
    Json(#[from] serde_json::Error),

    #[error(
        "Cryptographic hash mismatch for asset '{asset}': expected {expected}, calculated {actual}"
    )]
    DigestMismatch {
        asset: String,
        expected: String,
        actual: String,
    },

    #[error("Size mismatch for asset '{asset}': expected {expected} bytes, found {actual} bytes")]
    SizeMismatch {
        asset: String,
        expected: u64,
        actual: u64,
    },

    #[error("Release manifest is missing a cryptographic signature")]
    MissingSignature,

    #[error("Release manifest signature verification failed: {0}")]
    InvalidSignature(String),

    #[error(
        "Semver downgrade rejection: active version {current} is >= target version {proposed}"
    )]
    DowngradeRejected { current: String, proposed: String },

    #[error("Semver parse failure: {0}")]
    SemverParse(#[from] semver::Error),

    #[error("Manifest format or validation error: {0}")]
    InvalidManifest(String),

    #[error("Target file or directory not found: {0}")]
    NotFound(PathBuf),

    #[error("Unsupported platform or target triple: {0}")]
    UnsupportedTarget(String),

    #[error("Post-update self-test verification failed (exit code: {exit_code:?}): {stderr}")]
    SelfTestFailed {
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("Atomic rollback execution failed: primary error was [{primary_error}], rollback error was [{rollback_error}]")]
    RollbackFailed {
        primary_error: String,
        rollback_error: String,
    },

    #[error("Cross-device link failure (EXDEV) could not be resolved safely: {0}")]
    CrossDeviceFailure(String),

    #[error("Installation is managed by package manager or container environment: {0}")]
    ManagedEnvironment(String),
}
