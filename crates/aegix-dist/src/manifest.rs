//! Release manifest builder, cryptographic checksumming, constant-time verification,
//! and SemVer monotonicity enforcement.

#![deny(unsafe_code)]

use crate::error::DistError;
use crate::models::{ReleaseAsset, ReleaseManifest};
use crate::traits::{ManifestBuilder, ReleaseVerifier};
use semver::Version;
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};
use time::OffsetDateTime;

/// Engine responsible for calculating hashes, creating manifests, and verifying integrity.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultManifestEngine;

impl DefaultManifestEngine {
    /// Computes streaming SHA-256 hex digest for a file on disk.
    pub fn compute_sha256(path: &Path) -> Result<String, DistError> {
        let mut file = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        Ok(aegix_core::hex_lower(hasher.finalize()))
    }

    /// Computes streaming SHA-512 hex digest for a file on disk.
    pub fn compute_sha512(path: &Path) -> Result<String, DistError> {
        let mut file = File::open(path)?;
        let mut hasher = Sha512::new();
        let mut buffer = [0u8; 65536];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        Ok(aegix_core::hex_lower(hasher.finalize()))
    }

    /// Constant-time byte array equality check to eliminate timing side-channels.
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let diff = a
            .iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y));
        diff == 0
    }
}

impl ManifestBuilder for DefaultManifestEngine {
    fn create_manifest(
        &self,
        version: &str,
        git_commit: &str,
        min_compatible_version: &str,
        assets: Vec<ReleaseAsset>,
    ) -> ReleaseManifest {
        ReleaseManifest {
            schema_version: "2.0.0".to_string(),
            platform_version: version.to_string(),
            release_timestamp: OffsetDateTime::now_utc(),
            git_commit: git_commit.to_string(),
            min_compatible_version: min_compatible_version.to_string(),
            assets,
        }
    }

    fn write_manifest(&self, manifest: &ReleaseManifest, out_path: &Path) -> Result<(), DistError> {
        let json = serde_json::to_string_pretty(manifest)?;
        let mut f = File::create(out_path)?;
        f.write_all(json.as_bytes())?;
        Ok(())
    }
}

impl ReleaseVerifier for DefaultManifestEngine {
    fn verify_checksum(&self, file_path: &Path, expected_sha256: &str) -> Result<bool, DistError> {
        let actual = Self::compute_sha256(file_path)?;
        let matches = Self::constant_time_eq(
            actual.to_lowercase().as_bytes(),
            expected_sha256.to_lowercase().as_bytes(),
        );
        if !matches {
            return Err(DistError::DigestMismatch {
                asset: file_path.display().to_string(),
                expected: expected_sha256.to_string(),
                actual,
            });
        }
        Ok(true)
    }

    fn verify_manifest_assets(
        &self,
        manifest: &ReleaseManifest,
        base_dir: &Path,
    ) -> Result<Vec<String>, DistError> {
        let mut verified = Vec::new();
        for asset in &manifest.assets {
            // Reject manifest asset names that traverse outside the target directory.
            let mut components = Path::new(&asset.file_name).components();
            let is_plain_file_name = matches!(components.next(), Some(Component::Normal(_)))
                && components.next().is_none();
            if !is_plain_file_name {
                return Err(DistError::InvalidManifest(format!(
                    "Asset file name '{}' must be a plain file name without path separators or traversal.",
                    asset.file_name
                )));
            }

            let asset_path = base_dir.join(&asset.file_name);
            if !asset_path.exists() {
                return Err(DistError::NotFound(asset_path));
            }
            self.verify_checksum(&asset_path, &asset.sha256)?;
            verified.push(asset.file_name.clone());
        }
        Ok(verified)
    }

    fn check_version_monotonicity(&self, current: &str, target: &str) -> Result<bool, DistError> {
        let cur_v = Version::parse(current)?;
        let tgt_v = Version::parse(target)?;
        if tgt_v <= cur_v {
            return Err(DistError::DowngradeRejected {
                current: current.to_string(),
                proposed: target.to_string(),
            });
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::TargetTriple;
    use std::io::Write;

    #[test]
    fn test_constant_time_eq() {
        assert!(DefaultManifestEngine::constant_time_eq(b"hello", b"hello"));
        assert!(!DefaultManifestEngine::constant_time_eq(b"hello", b"hellp"));
        assert!(!DefaultManifestEngine::constant_time_eq(b"hello", b"hell"));
    }

    #[test]
    fn test_compute_hashes_and_verification() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegix_test_manifest_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let test_file = temp_dir.join("sample.bin");

        let content = b"Aegix secure distribution binary test vector payload";
        {
            let mut f = File::create(&test_file).expect("create test file");
            f.write_all(content).expect("write content");
        }

        let sha256 = DefaultManifestEngine::compute_sha256(&test_file).expect("compute sha256");
        let sha512 = DefaultManifestEngine::compute_sha512(&test_file).expect("compute sha512");
        assert_eq!(sha256.len(), 64);
        assert_eq!(sha512.len(), 128);

        let engine = DefaultManifestEngine;
        assert!(engine
            .verify_checksum(&test_file, &sha256)
            .expect("verify ok"));

        let bad_sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
        let err = engine.verify_checksum(&test_file, bad_sha256).unwrap_err();
        match err {
            DistError::DigestMismatch {
                expected, actual, ..
            } => {
                assert_eq!(expected, bad_sha256);
                assert_eq!(actual, sha256);
            }
            other => panic!("expected DigestMismatch, got {:?}", other),
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_manifest_builder_and_verify_assets() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegix_test_assets_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);

        let asset1_path = temp_dir.join("aegix-v0.9.1-x86_64-musl.tar.gz");
        let asset2_path = temp_dir.join("aegix-v0.9.1-aarch64-musl.tar.gz");

        std::fs::write(&asset1_path, b"musl-x86_64-binary-payload").unwrap();
        std::fs::write(&asset2_path, b"musl-aarch64-binary-payload").unwrap();

        let sha256_1 = DefaultManifestEngine::compute_sha256(&asset1_path).unwrap();
        let sha512_1 = DefaultManifestEngine::compute_sha512(&asset1_path).unwrap();
        let sha256_2 = DefaultManifestEngine::compute_sha256(&asset2_path).unwrap();
        let sha512_2 = DefaultManifestEngine::compute_sha512(&asset2_path).unwrap();

        let assets = vec![
            ReleaseAsset {
                file_name: "aegix-v0.9.1-x86_64-musl.tar.gz".to_string(),
                target_triple: TargetTriple::X86_64UnknownLinuxMusl,
                sha256: sha256_1,
                sha512: sha512_1,
                size_bytes: asset1_path.metadata().unwrap().len(),
            },
            ReleaseAsset {
                file_name: "aegix-v0.9.1-aarch64-musl.tar.gz".to_string(),
                target_triple: TargetTriple::Aarch64UnknownLinuxMusl,
                sha256: sha256_2,
                sha512: sha512_2,
                size_bytes: asset2_path.metadata().unwrap().len(),
            },
        ];

        let engine = DefaultManifestEngine;
        let manifest = engine.create_manifest("0.9.1", "123456789abc", "0.9.0", assets);
        let manifest_path = temp_dir.join("release-manifest.json");

        engine.write_manifest(&manifest, &manifest_path).unwrap();
        assert!(manifest_path.exists());

        let verified = engine.verify_manifest_assets(&manifest, &temp_dir).unwrap();
        assert_eq!(verified.len(), 2);
        assert!(verified.contains(&"aegix-v0.9.1-x86_64-musl.tar.gz".to_string()));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_manifest_asset_traversal_rejected() {
        let temp_dir =
            std::env::temp_dir().join(format!("aegix_dist_traversal_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();

        let engine = DefaultManifestEngine;
        let manifest = engine.create_manifest(
            "0.9.1",
            "123456789abc",
            "0.9.0",
            vec![ReleaseAsset {
                file_name: "../../etc/passwd".to_string(),
                target_triple: TargetTriple::X86_64UnknownLinuxMusl,
                sha256: "00".repeat(32),
                sha512: "00".repeat(64),
                size_bytes: 1,
            }],
        );

        let err = engine
            .verify_manifest_assets(&manifest, &temp_dir)
            .expect_err("path traversal in asset name must be rejected");
        assert!(matches!(err, DistError::InvalidManifest(_)));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_version_monotonicity() {
        let engine = DefaultManifestEngine;
        assert!(engine.check_version_monotonicity("0.9.0", "0.9.1").is_ok());
        assert!(engine.check_version_monotonicity("0.9.0", "1.0.0").is_ok());

        let downgrade = engine.check_version_monotonicity("0.9.0", "0.8.9");
        assert!(matches!(
            downgrade,
            Err(DistError::DowngradeRejected { .. })
        ));

        let same = engine.check_version_monotonicity("0.9.0", "0.9.0");
        assert!(matches!(same, Err(DistError::DowngradeRejected { .. })));
    }
}
