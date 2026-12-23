//! Integration tests for `aegix-dist` trust chain, integrity checks, and atomic updates.

#![deny(unsafe_code)]

use aegix_dist::{
    ArchivePackager, DefaultManifestEngine, DeterministicTarGzPackager, DistError, ManifestBuilder,
    ReleaseAsset, ReleaseVerifier, TargetTriple,
};
#[cfg(unix)]
use aegix_dist::{AtomicUpdateEngine, UpdateManager, UpdatePlan};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn generate_ed25519_keypair() -> (Vec<u8>, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate pkcs8");
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parse pkcs8");
    (pkcs8.as_ref().to_vec(), pair.public_key().as_ref().to_vec())
}

#[test]
fn test_manifest_ed25519_sign_verify_and_tamper_rejection() {
    let dir = unique_temp_dir("aegix_dist_sig");
    let bin = dir.join("aegix");
    fs::write(&bin, b"binary-v2").expect("write bin");
    let archive = dir.join("aegix-v2.0.0-x86_64-unknown-linux-musl.tar.gz");

    let packager = DeterministicTarGzPackager::new(TargetTriple::X86_64UnknownLinuxMusl);
    let asset = packager
        .package_tar_gz(&bin, &[], &archive)
        .expect("package archive");

    let engine = DefaultManifestEngine;
    let mut manifest = engine.create_manifest("2.0.0", "deadbeef", "1.0.0", vec![asset]);

    // Unsigned manifest fails signature verification.
    let (pkcs8, pub_key) = generate_ed25519_keypair();
    let (_, wrong_pub_key) = generate_ed25519_keypair();
    assert!(matches!(
        DefaultManifestEngine::verify_manifest_signature(&manifest, std::slice::from_ref(&pub_key)),
        Err(DistError::MissingSignature)
    ));

    // Sign and verify with matching public key (including hex decode roundtrip).
    DefaultManifestEngine::sign_manifest(&mut manifest, &pkcs8, None).expect("sign manifest");
    assert!(DefaultManifestEngine::verify_manifest_signature(
        &manifest,
        std::slice::from_ref(&pub_key)
    )
    .is_ok());
    let pub_hex = aegix_core::hex_lower(&pub_key);
    let decoded = DefaultManifestEngine::decode_ed25519_public_key(&pub_hex).expect("decode hex");
    assert_eq!(decoded, pub_key);

    // Wrong key fails.
    assert!(matches!(
        DefaultManifestEngine::verify_manifest_signature(&manifest, &[wrong_pub_key]),
        Err(DistError::InvalidSignature(_))
    ));

    // Tampering with manifest version invalidates signature.
    let mut tampered = manifest.clone();
    tampered.platform_version = "2.0.1".to_string();
    assert!(matches!(
        DefaultManifestEngine::verify_manifest_signature(&tampered, std::slice::from_ref(&pub_key)),
        Err(DistError::InvalidSignature(_))
    ));

    // Unsupported algorithm fails.
    let mut bad_alg = manifest.clone();
    bad_alg.signature.as_mut().unwrap().algorithm = "rsa-sha256".to_string();
    assert!(matches!(
        DefaultManifestEngine::verify_manifest_signature(&bad_alg, &[pub_key]),
        Err(DistError::InvalidSignature(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_verify_manifest_assets_enforces_size_sha512_and_no_symlink() {
    let dir = unique_temp_dir("aegix_dist_integrity");
    let asset_path = dir.join("aegix-linux.tar.gz");
    fs::write(&asset_path, b"release-bytes").expect("write asset");

    let sha256 = DefaultManifestEngine::compute_sha256(&asset_path).expect("sha256");
    let sha512 = DefaultManifestEngine::compute_sha512(&asset_path).expect("sha512");
    let size_bytes = asset_path.metadata().expect("meta").len();

    let engine = DefaultManifestEngine;
    let good_asset = ReleaseAsset {
        file_name: "aegix-linux.tar.gz".to_string(),
        target_triple: TargetTriple::X86_64UnknownLinuxMusl,
        sha256: sha256.clone(),
        sha512: sha512.clone(),
        size_bytes,
    };
    let manifest = engine.create_manifest("1.2.0", "abc", "1.0.0", vec![good_asset.clone()]);
    assert_eq!(
        engine
            .verify_manifest_assets(&manifest, &dir)
            .unwrap()
            .len(),
        1
    );

    // Wrong size_bytes rejected even when sha256/sha512 match.
    let mut bad_size = good_asset.clone();
    bad_size.size_bytes = size_bytes + 1;
    let bad_size_manifest = engine.create_manifest("1.2.0", "abc", "1.0.0", vec![bad_size]);
    assert!(matches!(
        engine.verify_manifest_assets(&bad_size_manifest, &dir),
        Err(DistError::SizeMismatch { .. })
    ));

    // Wrong sha512 rejected even when size_bytes and sha256 match.
    let mut bad_sha512 = good_asset;
    bad_sha512.sha512 = "00".repeat(64);
    let bad_sha512_manifest = engine.create_manifest("1.2.0", "abc", "1.0.0", vec![bad_sha512]);
    assert!(matches!(
        engine.verify_manifest_assets(&bad_sha512_manifest, &dir),
        Err(DistError::DigestMismatch { .. })
    ));

    #[cfg(unix)]
    {
        let link_path = dir.join("linked.tar.gz");
        std::os::unix::fs::symlink(&asset_path, &link_path).expect("create symlink");
        let link_manifest = engine.create_manifest(
            "1.2.0",
            "abc",
            "1.0.0",
            vec![ReleaseAsset {
                file_name: "linked.tar.gz".to_string(),
                target_triple: TargetTriple::X86_64UnknownLinuxMusl,
                sha256,
                sha512,
                size_bytes,
            }],
        );
        assert!(matches!(
            engine.verify_manifest_assets(&link_manifest, &dir),
            Err(DistError::InvalidManifest(_))
        ));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_apply_atomic_update_rechecks_digest_and_canary_version() {
    let dir = unique_temp_dir("aegix_dist_update");
    let active = dir.join("aegix");
    let staged = dir.join("aegix.staged");
    let backup = dir.join("aegix.bak");

    fs::write(&active, b"#!/bin/sh\necho 'aegix 1.0.0'\n").expect("write active");
    AtomicUpdateEngine::set_executable_permissions(&active).expect("chmod active");

    // Staged script exits 0 but reports wrong version (1.9.9 instead of 2.0.0).
    let wrong_ver = b"#!/bin/sh\necho 'aegix 1.9.9'\n";
    fs::write(&staged, wrong_ver).expect("write staged");
    let plan = UpdatePlan {
        current_version: "1.0.0".to_string(),
        target_version: "2.0.0".to_string(),
        target_triple: TargetTriple::X86_64UnknownLinuxMusl,
        staged_binary_path: staged.clone(),
        active_binary_path: active.clone(),
        backup_binary_path: backup.clone(),
        expected_sha256: DefaultManifestEngine::compute_sha256(&staged).expect("sha256"),
        expected_sha512: Some(DefaultManifestEngine::compute_sha512(&staged).expect("sha512")),
        expected_size_bytes: Some(wrong_ver.len() as u64),
    };

    let engine = AtomicUpdateEngine;
    let err = engine
        .apply_atomic_update(&plan)
        .expect_err("wrong canary version must be rejected");
    assert!(matches!(err, DistError::SelfTestFailed { .. }));
    assert!(
        String::from_utf8(fs::read(&active).unwrap())
            .unwrap()
            .contains("1.0.0"),
        "active binary must remain untouched on canary rejection"
    );

    // Tamper staged binary after planning (TOCTOU simulation).
    fs::write(&staged, b"#!/bin/sh\necho 'aegix 2.0.0'\n").expect("tamper staged");
    let err = engine
        .apply_atomic_update(&plan)
        .expect_err("tampered staged binary must be rejected");
    assert!(matches!(
        err,
        DistError::SizeMismatch { .. } | DistError::DigestMismatch { .. }
    ));

    // Missing backup fails closed on rollback.
    assert!(matches!(
        engine.rollback_update(&plan),
        Err(DistError::NotFound(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn test_apply_atomic_update_succeeds_with_matching_version() {
    let dir = unique_temp_dir("aegix_dist_update_ok");
    let active = dir.join("aegix");
    let staged = dir.join("aegix.staged");
    let backup = dir.join("aegix.bak");

    fs::write(&active, b"#!/bin/sh\necho 'aegix 1.0.0'\n").expect("write active");
    let good = b"#!/bin/sh\necho 'aegix 2.0.0'\n";
    fs::write(&staged, good).expect("write staged");

    let plan = UpdatePlan {
        current_version: "1.0.0".to_string(),
        target_version: "2.0.0".to_string(),
        target_triple: TargetTriple::X86_64UnknownLinuxMusl,
        staged_binary_path: staged,
        active_binary_path: active.clone(),
        backup_binary_path: backup.clone(),
        expected_sha256: DefaultManifestEngine::compute_sha256(&dir.join("aegix.staged"))
            .expect("sha256"),
        expected_sha512: Some(
            DefaultManifestEngine::compute_sha512(&dir.join("aegix.staged")).expect("sha512"),
        ),
        expected_size_bytes: Some(good.len() as u64),
    };

    let res = AtomicUpdateEngine
        .apply_atomic_update(&plan)
        .expect("matching version update succeeds");
    assert!(res.success);
    assert!(!backup.exists(), "backup should be removed after success");
    assert!(String::from_utf8(fs::read(&active).unwrap())
        .unwrap()
        .contains("2.0.0"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ustar_rejects_oversized_and_traversal_names() {
    let mut out = Vec::new();
    let long_name = "a".repeat(101);
    assert!(matches!(
        DeterministicTarGzPackager::write_ustar_entry(&mut out, &long_name, b"x", 0o644),
        Err(DistError::InvalidManifest(_))
    ));
    assert!(matches!(
        DeterministicTarGzPackager::write_ustar_entry(&mut out, "../escape", b"x", 0o644),
        Err(DistError::InvalidManifest(_))
    ));
    assert!(matches!(
        DeterministicTarGzPackager::write_ustar_entry(&mut out, "/etc/passwd", b"x", 0o644),
        Err(DistError::InvalidManifest(_))
    ));
}
