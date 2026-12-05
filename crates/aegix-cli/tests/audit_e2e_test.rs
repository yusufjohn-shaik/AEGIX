use aegix_sca::engine::ScaEngine;
use aegix_sca::sbom::generate_cyclonedx_json;
use aegix_sca::traits::ScaAnalyzer;
use std::fs;

#[tokio::test]
async fn test_cli_audit_e2e_lockfile_discovery_and_sbom() {
    let test_dir = std::env::temp_dir().join(format!("aegix-audit-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    fs::create_dir_all(&test_dir).unwrap();

    let cargo_lock = test_dir.join("Cargo.lock");
    let lock_content = r#"
version = 3

[[package]]
name = "chrono"
version = "0.4.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"

[[package]]
name = "serde"
version = "1.0.210"
"#;
    fs::write(&cargo_lock, lock_content).unwrap();

    let engine = ScaEngine::new();
    let report = engine.scan(&test_dir).await.unwrap();

    assert_eq!(report.total_packages, 2);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].vulnerability.id, "RUSTSEC-2020-0071");

    // Test CycloneDX SBOM generation
    let sbom = generate_cyclonedx_json("test-app", &report.packages).unwrap();
    assert!(sbom.contains("CycloneDX"));
    assert!(sbom.contains("pkg:cargo/chrono@0.4.19"));
    assert!(sbom.contains("pkg:cargo/serde@1.0.210"));

    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn test_lockfile_discovery_includes_hidden_scan_root() {
    let test_dir =
        std::env::temp_dir().join(format!(".aegix-audit-hidden-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&test_dir);
    fs::create_dir_all(&test_dir).unwrap();

    fs::write(
        test_dir.join("Cargo.lock"),
        r#"
version = 3

[[package]]
name = "serde"
version = "1.0.210"
"#,
    )
    .unwrap();

    let engine = ScaEngine::new();
    let report = engine.scan(&test_dir).await.unwrap();

    assert_eq!(report.lockfiles_scanned.len(), 1);
    assert_eq!(report.total_packages, 1);

    let _ = fs::remove_dir_all(&test_dir);
}
