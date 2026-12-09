use aegix_sca::db::VulnerabilityDatabase;
use aegix_sca::engine::ScaEngine;
use aegix_sca::models::{Ecosystem, Package};
use aegix_sca::traits::ScaAnalyzer;
use std::fs;
use std::path::PathBuf;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aegix_sca_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn pypi_matcher_flags_vulnerable_and_patched_requests() {
    let db = VulnerabilityDatabase::embedded();

    let vulnerable = Package::new("requests", "2.30.0", Ecosystem::PyPi, None, true);
    let matches = db.find_vulnerabilities(&vulnerable);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].id, "GHSA-j8r2-6x86-q33q");
    assert_eq!(matches[0].fixed_version.as_deref(), Some("2.31.0"));

    let patched = Package::new("requests", "2.31.0", Ecosystem::PyPi, None, true);
    assert!(db.find_vulnerabilities(&patched).is_empty());
}

#[tokio::test]
async fn requirements_txt_is_scanned_and_attributed() {
    let dir = temp_dir("requirements");
    fs::write(
        dir.join("requirements.txt"),
        r#"
# production pins
requests[socks]==2.30.0
Flask==2.3.2
urllib3==2.0.6 ; python_version >= "3.8"
unpinned>=1.0
-r dev-requirements.txt
"#,
    )
    .unwrap();

    let engine = ScaEngine::new();
    let report = engine.scan(&dir).await.unwrap();

    assert_eq!(report.total_packages, 3);
    assert_eq!(report.direct_dependencies, 3);
    assert_eq!(report.findings.len(), 2);

    let mut ids: Vec<&str> = report
        .findings
        .iter()
        .map(|finding| finding.vulnerability.id.as_str())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["GHSA-g4mx-q9vg-27p4", "GHSA-j8r2-6x86-q33q"]);

    let mut names: Vec<&str> = report
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, vec!["flask", "requests", "urllib3"]);

    assert!(report
        .packages
        .iter()
        .all(|package| package.ecosystem == Ecosystem::PyPi));

    let sarif = engine.to_sarif_log(&report);
    let uri = &sarif.runs[0].results[0].locations[0]
        .physical_location
        .as_ref()
        .unwrap()
        .artifact_location
        .uri;
    assert!(uri.replace('\\', "/").ends_with("requirements.txt"));

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn nested_requirements_variant_is_discovered() {
    let dir = temp_dir("requirements_nested");
    fs::create_dir_all(dir.join("requirements")).unwrap();
    fs::write(
        dir.join("requirements").join("dev.txt"),
        "requests==2.30.0 --hash=sha256:deadbeef\n",
    )
    .unwrap();

    let engine = ScaEngine::new();
    let report = engine.scan(&dir).await.unwrap();

    assert_eq!(report.total_packages, 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].package.name, "requests");
    assert_eq!(
        report.findings[0].package.checksum.as_deref(),
        Some("sha256:deadbeef")
    );

    let _ = fs::remove_dir_all(&dir);
}
