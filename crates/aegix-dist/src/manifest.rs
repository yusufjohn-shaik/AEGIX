//! Release manifest builder, cryptographic checksumming, constant-time verification,
//! and SemVer monotonicity enforcement.

#![deny(unsafe_code)]

use crate::error::DistError;
use crate::models::{ManifestSignature, ReleaseAsset, ReleaseManifest};
use crate::traits::{ManifestBuilder, ReleaseVerifier};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use semver::Version;
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path};
use time::OffsetDateTime;

/// Domain-separation prefix included in Ed25519 manifest signatures.
const MANIFEST_SIGNING_DOMAIN: &[u8] = b"aegix-release-manifest-v1\0";

/// Supported detached manifest signature algorithm.
const MANIFEST_SIGNATURE_ALGORITHM: &str = "ed25519";

/// Engine responsible for calculating hashes, creating manifests, and verifying integrity.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultManifestEngine;

impl DefaultManifestEngine {
    /// Reject symlinks and non-regular files before reading or hashing.
    pub(crate) fn ensure_regular_file(path: &Path) -> Result<std::fs::Metadata, DistError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DistError::NotFound(path.to_path_buf())
            } else {
                DistError::Io(e)
            }
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(DistError::InvalidManifest(format!(
                "Refusing non-regular file or symlink '{}'",
                path.display()
            )));
        }
        Ok(meta)
    }

    /// Computes streaming SHA-256 hex digest for a regular file on disk.
    pub fn compute_sha256(path: &Path) -> Result<String, DistError> {
        Self::ensure_regular_file(path)?;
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

    /// Computes streaming SHA-512 hex digest for a regular file on disk.
    pub fn compute_sha512(path: &Path) -> Result<String, DistError> {
        Self::ensure_regular_file(path)?;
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

    /// Verifies a file's SHA-512 digest using constant-time comparison.
    pub fn verify_sha512(path: &Path, expected_sha512: &str) -> Result<bool, DistError> {
        if expected_sha512.len() != 128 || !expected_sha512.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DistError::InvalidManifest(format!(
                "Invalid SHA-512 digest format for '{}'",
                path.display()
            )));
        }
        let actual = Self::compute_sha512(path)?;
        let matches = Self::constant_time_eq(
            actual.as_bytes(),
            expected_sha512.to_ascii_lowercase().as_bytes(),
        );
        if !matches {
            return Err(DistError::DigestMismatch {
                asset: path.display().to_string(),
                expected: expected_sha512.to_string(),
                actual,
            });
        }
        Ok(true)
    }

    /// Build domain-separated canonical bytes for signing or verifying a manifest.
    pub fn canonical_manifest_bytes(manifest: &ReleaseManifest) -> Result<Vec<u8>, DistError> {
        let mut unsigned = manifest.clone();
        unsigned.signature = None;
        unsigned.assets.sort_by(|a, b| {
            a.file_name
                .cmp(&b.file_name)
                .then(a.target_triple.as_str().cmp(b.target_triple.as_str()))
        });
        let mut payload = Vec::with_capacity(MANIFEST_SIGNING_DOMAIN.len() + 256);
        payload.extend_from_slice(MANIFEST_SIGNING_DOMAIN);
        let body = serde_json::to_vec(&unsigned)?;
        payload.extend_from_slice(&body);
        Ok(payload)
    }

    /// Sign a release manifest in place using an Ed25519 PKCS#8 DER private key.
    pub fn sign_manifest(
        manifest: &mut ReleaseManifest,
        pkcs8_key_der: &[u8],
        key_id: Option<String>,
    ) -> Result<(), DistError> {
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8_key_der).map_err(|_| {
            DistError::InvalidSignature("Invalid Ed25519 PKCS#8 private key".to_string())
        })?;
        let payload = Self::canonical_manifest_bytes(manifest)?;
        let sig = key_pair.sign(&payload);
        let computed_key_id = key_id.unwrap_or_else(|| {
            let digest = Sha256::digest(key_pair.public_key().as_ref());
            aegix_core::hex_lower(&digest[..8])
        });
        manifest.signature = Some(ManifestSignature {
            algorithm: MANIFEST_SIGNATURE_ALGORITHM.to_string(),
            key_id: Some(computed_key_id),
            value: BASE64.encode(sig.as_ref()),
        });
        Ok(())
    }

    /// Decode a 32-byte raw Ed25519 public key from hex (64 chars) or standard base64 text.
    pub fn decode_ed25519_public_key(encoded: &str) -> Result<Vec<u8>, DistError> {
        let trimmed = encoded.trim();
        let key = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = Vec::with_capacity(32);
            let bytes = trimmed.as_bytes();
            for chunk in bytes.as_chunks::<2>().0 {
                let s = std::str::from_utf8(chunk)
                    .map_err(|_| DistError::InvalidSignature("Invalid hex public key".into()))?;
                let val = u8::from_str_radix(s, 16)
                    .map_err(|_| DistError::InvalidSignature("Invalid hex public key".into()))?;
                out.push(val);
            }
            out
        } else {
            BASE64.decode(trimmed).map_err(|e| {
                DistError::InvalidSignature(format!("Invalid base64 public key: {e}"))
            })?
        };

        if key.len() != 32 {
            return Err(DistError::InvalidSignature(format!(
                "Ed25519 public key must be 32 bytes, got {}",
                key.len()
            )));
        }
        Ok(key)
    }

    /// Verify a manifest's detached Ed25519 signature against one or more trusted raw 32-byte public keys.
    pub fn verify_manifest_signature(
        manifest: &ReleaseManifest,
        trusted_public_keys: &[Vec<u8>],
    ) -> Result<(), DistError> {
        if trusted_public_keys.is_empty() {
            return Err(DistError::InvalidSignature(
                "No trusted Ed25519 public keys configured".to_string(),
            ));
        }

        let sig = manifest
            .signature
            .as_ref()
            .ok_or(DistError::MissingSignature)?;
        if sig.algorithm != MANIFEST_SIGNATURE_ALGORITHM {
            return Err(DistError::InvalidSignature(format!(
                "Unsupported signature algorithm '{}'; expected '{MANIFEST_SIGNATURE_ALGORITHM}'",
                sig.algorithm
            )));
        }

        let sig_bytes = BASE64
            .decode(sig.value.trim())
            .map_err(|e| DistError::InvalidSignature(format!("Invalid base64 signature: {e}")))?;
        if sig_bytes.len() != 64 {
            return Err(DistError::InvalidSignature(format!(
                "Ed25519 signature must be 64 bytes, got {}",
                sig_bytes.len()
            )));
        }

        let payload = Self::canonical_manifest_bytes(manifest)?;
        for raw_key in trusted_public_keys {
            if raw_key.len() != 32 {
                continue;
            }
            if UnparsedPublicKey::new(&ED25519, raw_key.as_slice())
                .verify(&payload, &sig_bytes)
                .is_ok()
            {
                return Ok(());
            }
        }

        Err(DistError::InvalidSignature(
            "Manifest signature did not verify against any trusted Ed25519 public key".to_string(),
        ))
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
            signature: None,
        }
    }

    fn write_manifest(&self, manifest: &ReleaseManifest, out_path: &Path) -> Result<(), DistError> {
        let json = serde_json::to_string_pretty(manifest)?;
        aegix_core::write_file_nofollow(out_path, json.as_bytes()).map_err(DistError::Io)?;
        Ok(())
    }
}

impl ReleaseVerifier for DefaultManifestEngine {
    fn verify_checksum(&self, file_path: &Path, expected_sha256: &str) -> Result<bool, DistError> {
        if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DistError::InvalidManifest(format!(
                "Invalid SHA-256 digest format for '{}'",
                file_path.display()
            )));
        }
        let actual = Self::compute_sha256(file_path)?;
        let matches = Self::constant_time_eq(
            actual.as_bytes(),
            expected_sha256.to_ascii_lowercase().as_bytes(),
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
            let meta = Self::ensure_regular_file(&asset_path)?;
            if meta.len() != asset.size_bytes {
                return Err(DistError::SizeMismatch {
                    asset: asset.file_name.clone(),
                    expected: asset.size_bytes,
                    actual: meta.len(),
                });
            }
            self.verify_checksum(&asset_path, &asset.sha256)?;
            Self::verify_sha512(&asset_path, &asset.sha512)?;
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
