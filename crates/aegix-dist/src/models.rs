//! Multi-architecture models, release manifests, and packaging schemas.

#![deny(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use time::OffsetDateTime;

/// Supported target architecture and operating system triples.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetTriple {
    #[serde(rename = "x86_64-unknown-linux-musl")]
    X86_64UnknownLinuxMusl,
    #[serde(rename = "aarch64-unknown-linux-musl")]
    Aarch64UnknownLinuxMusl,
    #[serde(rename = "x86_64-unknown-linux-gnu")]
    X86_64UnknownLinuxGnu,
    #[serde(rename = "aarch64-unknown-linux-gnu")]
    Aarch64UnknownLinuxGnu,
    #[serde(rename = "x86_64-apple-darwin")]
    X86_64AppleDarwin,
    #[serde(rename = "aarch64-apple-darwin")]
    Aarch64AppleDarwin,
    #[serde(rename = "x86_64-pc-windows-msvc")]
    X86_64PcWindowsMsvc,
}

impl TargetTriple {
    /// Canonical target triple string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X86_64UnknownLinuxMusl => "x86_64-unknown-linux-musl",
            Self::Aarch64UnknownLinuxMusl => "aarch64-unknown-linux-musl",
            Self::X86_64UnknownLinuxGnu => "x86_64-unknown-linux-gnu",
            Self::Aarch64UnknownLinuxGnu => "aarch64-unknown-linux-gnu",
            Self::X86_64AppleDarwin => "x86_64-apple-darwin",
            Self::Aarch64AppleDarwin => "aarch64-apple-darwin",
            Self::X86_64PcWindowsMsvc => "x86_64-pc-windows-msvc",
        }
    }

    /// Debian architecture identifier (e.g., amd64, arm64).
    pub fn debian_arch(&self) -> &'static str {
        match self {
            Self::X86_64UnknownLinuxMusl | Self::X86_64UnknownLinuxGnu => "amd64",
            Self::Aarch64UnknownLinuxMusl | Self::Aarch64UnknownLinuxGnu => "arm64",
            _ => "all",
        }
    }

    /// RPM architecture identifier (e.g., x86_64, aarch64).
    pub fn rpm_arch(&self) -> &'static str {
        match self {
            Self::X86_64UnknownLinuxMusl | Self::X86_64UnknownLinuxGnu => "x86_64",
            Self::Aarch64UnknownLinuxMusl | Self::Aarch64UnknownLinuxGnu => "aarch64",
            _ => "noarch",
        }
    }

    /// Detects current host environment target triple.
    pub fn current() -> Result<Self, crate::error::DistError> {
        let arch = std::env::consts::ARCH;
        let os = std::env::consts::OS;
        match (arch, os) {
            ("x86_64", "linux") => Ok(Self::X86_64UnknownLinuxMusl),
            ("aarch64", "linux") => Ok(Self::Aarch64UnknownLinuxMusl),
            ("x86_64", "macos") => Ok(Self::X86_64AppleDarwin),
            ("aarch64", "macos") => Ok(Self::Aarch64AppleDarwin),
            ("x86_64", "windows") => Ok(Self::X86_64PcWindowsMsvc),
            _ => Err(crate::error::DistError::UnsupportedTarget(format!(
                "{}-{}",
                arch, os
            ))),
        }
    }

    /// Parses a string representation of a target triple.
    pub fn from_triple_str(s: &str) -> Option<Self> {
        match s {
            "x86_64-unknown-linux-musl" => Some(Self::X86_64UnknownLinuxMusl),
            "aarch64-unknown-linux-musl" => Some(Self::Aarch64UnknownLinuxMusl),
            "x86_64-unknown-linux-gnu" => Some(Self::X86_64UnknownLinuxGnu),
            "aarch64-unknown-linux-gnu" => Some(Self::Aarch64UnknownLinuxGnu),
            "x86_64-apple-darwin" => Some(Self::X86_64AppleDarwin),
            "aarch64-apple-darwin" => Some(Self::Aarch64AppleDarwin),
            "x86_64-pc-windows-msvc" => Some(Self::X86_64PcWindowsMsvc),
            _ => None,
        }
    }
}

impl fmt::Display for TargetTriple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Metadata and digest information for a release artifact asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub file_name: String,
    pub target_triple: TargetTriple,
    pub sha256: String,
    pub sha512: String,
    pub size_bytes: u64,
}

/// Detached cryptographic signature metadata attached to a [`ReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignature {
    /// Signature algorithm identifier (currently `"ed25519"`).
    pub algorithm: String,
    /// Optional key identifier (for example, the lowercase hex SHA-256 prefix of the public key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Standard base64-encoded signature bytes over the canonical manifest signing payload.
    pub value: String,
}

/// Canonical release manifest cataloging release assets and compatibility bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema_version: String,
    pub platform_version: String,
    #[serde(with = "time::serde::rfc3339")]
    pub release_timestamp: OffsetDateTime,
    pub git_commit: String,
    pub min_compatible_version: String,
    pub assets: Vec<ReleaseAsset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ManifestSignature>,
}

/// Metadata passed to package definition generators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageMetadata {
    pub name: String,
    pub version: String,
    pub description: String,
    pub homepage: String,
    pub license: String,
    pub maintainer: String,
    pub target_triple: TargetTriple,
    pub archive_sha256: String,
    pub archive_url: String,
}

/// Execution plan for an atomic self-update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePlan {
    pub current_version: String,
    pub target_version: String,
    pub target_triple: TargetTriple,
    pub staged_binary_path: PathBuf,
    pub active_binary_path: PathBuf,
    pub backup_binary_path: PathBuf,
    pub expected_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_size_bytes: Option<u64>,
}

/// Result of an executed self-update attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResult {
    pub previous_version: String,
    pub updated_version: String,
    pub active_path: PathBuf,
    pub success: bool,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_target_triple_roundtrip() {
        let triple = TargetTriple::X86_64UnknownLinuxMusl;
        assert_eq!(triple.as_str(), "x86_64-unknown-linux-musl");
        assert_eq!(triple.debian_arch(), "amd64");
        assert_eq!(triple.rpm_arch(), "x86_64");

        let parsed = TargetTriple::from_triple_str("x86_64-unknown-linux-musl");
        assert_eq!(parsed, Some(triple));

        let arm = TargetTriple::Aarch64AppleDarwin;
        assert_eq!(arm.as_str(), "aarch64-apple-darwin");
        assert_eq!(arm.debian_arch(), "all");
        assert_eq!(arm.rpm_arch(), "noarch");
    }

    #[test]
    fn test_models_serialization() {
        let manifest = ReleaseManifest {
            schema_version: "2.0.0".to_string(),
            platform_version: "0.9.0".to_string(),
            release_timestamp: OffsetDateTime::now_utc(),
            git_commit: "abcdef123456".to_string(),
            min_compatible_version: "0.1.0".to_string(),
            assets: vec![ReleaseAsset {
                file_name: "aegix-v0.9.0-x86_64-unknown-linux-musl.tar.gz".to_string(),
                target_triple: TargetTriple::X86_64UnknownLinuxMusl,
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
                sha512: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
                    .to_string(),
                size_bytes: 1024,
            }],
            signature: None,
        };

        let json = serde_json::to_string_pretty(&manifest).expect("serialization failed");
        let decoded: ReleaseManifest = serde_json::from_str(&json).expect("deserialization failed");
        assert_eq!(decoded.platform_version, "0.9.0");
        assert_eq!(decoded.assets.len(), 1);
        assert_eq!(
            decoded.assets[0].target_triple,
            TargetTriple::X86_64UnknownLinuxMusl
        );
    }
}
