use aegix_core::baseline::AegixBaseline;
use aegix_pipeline::engine::PipelineEngine;
use aegix_pipeline::traits::PipelineScanner;
use std::collections::BTreeSet;
use std::path::Path;

#[tokio::test]
async fn test_pipeline_engine_scan_and_sarif() {
    let fixture_path =
        Path::new("../../tests/fixtures/vulnerable-pipeline/gha-vulnerable-injection.yaml");
    let engine = PipelineEngine::new();

    let report = engine
        .scan_file(fixture_path, None)
        .await
        .expect("Scan file failed");

    assert!(
        !report.findings.is_empty(),
        "Vulnerable workflow must produce findings"
    );
    assert_eq!(report.suppressed_findings_count, 0);

    // Verify SARIF export
    let sarif = engine.to_sarif(&report).expect("Failed to export SARIF");
    assert_eq!(sarif.runs.len(), 1);
    assert_eq!(sarif.runs[0].results.len(), report.findings.len());

    // Verify partial fingerprints
    for res in &sarif.runs[0].results {
        let fps = res
            .partial_fingerprints
            .as_ref()
            .expect("Fingerprints should be present");
        assert!(fps.contains_key(aegix_core::sarif::FINGERPRINT_KEY));
        assert!(fps.contains_key("sha256/v1"));
    }
}

#[tokio::test]
async fn test_pipeline_engine_baseline_suppression() {
    let fixture_path =
        Path::new("../../tests/fixtures/vulnerable-pipeline/gha-vulnerable-injection.yaml");
    let unsuppressed_engine = PipelineEngine::new();

    let unsuppressed_report = unsuppressed_engine
        .scan_file(fixture_path, None)
        .await
        .expect("Scan failed");

    assert!(!unsuppressed_report.findings.is_empty());
    let finding_to_suppress = &unsuppressed_report.findings[0];

    let mut baseline_fps = BTreeSet::new();
    baseline_fps.insert(PipelineEngine::canonical_fingerprint(finding_to_suppress));

    let baseline = AegixBaseline {
        version: aegix_core::baseline::BASELINE_VERSION.to_string(),
        tool: "aegix-test".to_string(),
        generated_at: "2026-11-21T00:00:00Z".to_string(),
        total_findings: 1,
        fingerprints: baseline_fps,
        findings: Vec::new(),
    };

    let engine = PipelineEngine::new().with_baseline(baseline);
    let report = engine
        .scan_file(fixture_path, None)
        .await
        .expect("Scan with baseline failed");

    assert_eq!(report.suppressed_findings_count, 1);
    assert_eq!(
        report.findings.len(),
        unsuppressed_report.findings.len() - 1
    );
    assert!(!report
        .findings
        .iter()
        .any(|f| f.fingerprint == finding_to_suppress.fingerprint));
}

#[cfg(unix)]
#[tokio::test]
async fn test_pipeline_rejects_symlink_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_pipeline_symlink_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("workflow.yml");
    std::fs::write(&target, "name: test\non: push\njobs: {}\n").unwrap();
    let link = dir.join("link.yml");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let engine = PipelineEngine::new();
    engine
        .scan_file(&link, None)
        .await
        .expect_err("symlink pipeline target must be rejected");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_pipeline_rejects_oversized_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_pipeline_oversize_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("workflow.yml");
    let file = std::fs::File::create(&target).unwrap();
    file.set_len(10 * 1024 * 1024 + 1).unwrap();
    drop(file);

    let engine = PipelineEngine::new();
    engine
        .scan_file(&target, None)
        .await
        .expect_err("oversized pipeline target must fail closed");
    let _ = std::fs::remove_dir_all(&dir);
}
