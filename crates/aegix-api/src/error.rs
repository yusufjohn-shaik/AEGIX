//! Strongly typed error definitions for the API Security & Spec Fuzzing engine.

use thiserror::Error;

#[derive(Error, Debug)]
pub enum ApiError {
    #[error("I/O error reading specification: {0}")]
    Io(#[from] std::io::Error),

    #[error("Failed to parse YAML specification: {0}")]
    YamlParse(#[from] serde_norway::Error),

    #[error("YAML specification exceeds the safe alias-expansion budget: {0}")]
    YamlBudgetExceeded(String),

    #[error("Failed to parse JSON specification: {0}")]
    JsonParse(#[from] serde_json::Error),

    #[error("Unsupported specification dialect or missing version: {0}")]
    UnsupportedVersion(String),

    #[error("External network $ref URIs are strictly forbidden to prevent SSRF: {0}")]
    ExternalNetworkRefForbidden(String),

    #[error("{0}")]
    InvalidRefPath(String),

    #[error("Recursion depth limit exceeded ({0}) while dereferencing schema")]
    RecursionLimitExceeded(usize),

    #[error("Target base URL is required for active API contract fuzzing")]
    TargetUrlRequired,

    #[error("Invalid target URL: {0}")]
    InvalidTargetUrl(String),

    #[error("Scope authorization violation: {0}")]
    ScopeViolation(String),

    #[error("Scope proxy error: {0}")]
    Proxy(String),

    #[error(
        "Refusing to run state-changing Schemathesis operations without --allow-destructive: {0}"
    )]
    DestructiveMethodsRequireOptIn(String),

    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Process execution error: {0}")]
    Process(#[from] aegix_core::error::AegixError),

    #[error("DAST transport error: {0}")]
    Dast(#[from] aegix_dast::DastError),

    #[error("Invalid specification: {0}")]
    InvalidSpec(String),
}
