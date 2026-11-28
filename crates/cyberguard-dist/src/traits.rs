//! Core distribution traits defining manifest synthesis, verification, packaging, and updates.

#![deny(unsafe_code)]

use crate::error::DistError;
use crate::models::{
    PackageMetadata, ReleaseAsset, ReleaseManifest, TargetTriple, UpdatePlan, UpdateResult,
};
use std::path::Path;

/// Builder for synthesizing and persisting `release-manifest.json`.
pub trait ManifestBuilder {
    fn create_manifest(
        &self,
        version: &str,
        git_commit: &str,
        min_compatible_version: &str,
        assets: Vec<ReleaseAsset>,
    ) -> ReleaseManifest;

    fn write_manifest(&self, manifest: &ReleaseManifest, out_path: &Path) -> Result<(), DistError>;
}

/// Verifier for validating asset hashes, manifest integrity, and SemVer version monotonicity.
pub trait ReleaseVerifier {
    fn verify_checksum(&self, file_path: &Path, expected_sha256: &str) -> Result<bool, DistError>;
    fn verify_manifest_assets(
        &self,
        manifest: &ReleaseManifest,
        base_dir: &Path,
    ) -> Result<Vec<String>, DistError>;
    fn check_version_monotonicity(&self, current: &str, target: &str) -> Result<bool, DistError>;
}

/// Packager for producing deterministic `.tar.gz` release archives.
pub trait ArchivePackager {
    fn package_tar_gz(
        &self,
        binary_path: &Path,
        additional_files: &[(&str, &[u8])],
        out_archive: &Path,
    ) -> Result<ReleaseAsset, DistError>;
}

/// Generator synthesizing packaging definitions (Homebrew, Debian, RPM, Distroless Dockerfile).
pub trait PackageGenerator {
    fn generate_homebrew(&self, meta: &PackageMetadata) -> String;
    fn generate_debian_control(&self, meta: &PackageMetadata) -> String;
    fn generate_rpm_spec(&self, meta: &PackageMetadata) -> String;
    fn generate_hardened_dockerfile(&self, binary_name: &str) -> String;
}

/// Manager orchestrating safe, atomic binary updates with pre-swap health checks and rollback.
pub trait UpdateManager {
    fn plan_update(
        &self,
        current_version: &str,
        manifest: &ReleaseManifest,
        target_triple: TargetTriple,
        staged_binary: &Path,
    ) -> Result<UpdatePlan, DistError>;

    fn apply_atomic_update(&self, plan: &UpdatePlan) -> Result<UpdateResult, DistError>;
    fn rollback_update(&self, plan: &UpdatePlan) -> Result<(), DistError>;
}
