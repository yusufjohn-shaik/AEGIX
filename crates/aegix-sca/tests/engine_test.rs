use aegix_sca::engine::ScaEngine;
use aegix_sca::traits::ScaAnalyzer;
use std::fs;

#[tokio::test]
async fn test_sca_engine_end_to_end_scan_and_sarif_export() {
    let test_dir = std::env::temp_dir().join(format!("aegix-sca-test-{}", std::process::id()));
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
name = "safe-pkg"
version = "1.0.0"
"#;

    fs::write(&cargo_lock, lock_content).unwrap();

    let engine = ScaEngine::new();
    let report = engine.scan(&test_dir).await.unwrap();

    assert_eq!(report.total_packages, 2);
    assert_eq!(report.findings.len(), 1);

    let finding = &report.findings[0];
    assert_eq!(finding.package.name, "chrono");
    assert_eq!(finding.vulnerability.id, "RUSTSEC-2020-0071");
    assert!(finding.tri_factor_score > 0.0);

    // Test SARIF serialization
    let sarif = engine.to_sarif_log(&report);
    assert_eq!(sarif.runs.len(), 1);
    assert_eq!(sarif.runs[0].results.len(), 1);
    assert_eq!(sarif.runs[0].results[0].rule_id, "RUSTSEC-2020-0071");

    let sarif_json = serde_json::to_string_pretty(&sarif).unwrap();
    assert!(sarif_json.contains("Aegix SCA"));
    assert!(sarif_json.contains("RUSTSEC-2020-0071"));

    let _ = fs::remove_dir_all(&test_dir);
}

#[tokio::test]
async fn test_sca_sarif_attribution_uses_the_matching_lockfile() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_sca_attribution_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let first = dir.join("first");
    let second = dir.join("second");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();

    let lock_content = r#"
version = 3

[[package]]
name = "chrono"
version = "0.4.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"
"#;
    fs::write(first.join("Cargo.lock"), lock_content).unwrap();
    fs::write(second.join("Cargo.lock"), lock_content).unwrap();

    let engine = ScaEngine::new();
    let report = engine.scan(&dir).await.unwrap();
    assert_eq!(report.findings.len(), 2);
    assert!(report
        .findings
        .iter()
        .all(|finding| !finding.lockfile.as_os_str().is_empty()));

    let sarif = engine.to_sarif_log(&report);
    let uris: Vec<&str> = sarif.runs[0]
        .results
        .iter()
        .map(|result| {
            result.locations[0]
                .physical_location
                .as_ref()
                .unwrap()
                .artifact_location
                .uri
                .as_str()
        })
        .collect();

    assert_eq!(uris.len(), 2);
    let normalized: Vec<String> = uris.iter().map(|uri| uri.replace('\\', "/")).collect();
    assert!(
        normalized
            .iter()
            .any(|uri| uri.ends_with("first/Cargo.lock")),
        "{normalized:?}"
    );
    assert!(
        normalized
            .iter()
            .any(|uri| uri.ends_with("second/Cargo.lock")),
        "{normalized:?}"
    );
    assert_ne!(uris[0], uris[1]);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn test_sca_rejects_symlink_lockfile_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_sca_symlink_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("Cargo.lock");
    fs::write(&target, "version = 3\n").unwrap();
    let link = dir.join("link.lock");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let engine = ScaEngine::new();
    let err = engine
        .scan(&link)
        .await
        .expect_err("symlink must be rejected");
    assert!(err.to_string().to_lowercase().contains("symlink"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_sca_rejects_oversized_lockfile_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_sca_oversize_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("Cargo.lock");
    let file = fs::File::create(&target).unwrap();
    file.set_len(16 * 1024 * 1024 + 1).unwrap();
    drop(file);

    let engine = ScaEngine::new();
    let err = engine
        .scan(&target)
        .await
        .expect_err("oversized lockfile must fail closed");
    assert!(err.to_string().to_lowercase().contains("size") || err.to_string().contains("exceed"));
    let _ = fs::remove_dir_all(&dir);
}
