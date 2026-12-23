//! Fixture matrix and security-regression tests for `aegix-pipeline`.

use aegix_pipeline::engine::PipelineEngine;
use aegix_pipeline::models::PipelineFormat;
use aegix_pipeline::parser::PipelineParser;
use aegix_pipeline::slsa::DefaultSlsaAuditor;
use aegix_pipeline::traits::{PipelineScanner, SlsaAuditor};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("tests")
        .join("fixtures")
        .join("vulnerable-pipeline")
}

#[tokio::test]
async fn pipeline_fixture_matrix_covers_safe_and_slsa_fixtures() {
    let engine = PipelineEngine::new()
        .with_trusted_builder("https://github.com/slsa-framework/slsa-github-generator")
        .with_expected_source_repo("https://github.com/yusufjohn-shaik/AEGIX");

    let safe = engine
        .scan_file(&fixture_dir().join("gha-safe-workflow.yaml"), None)
        .await
        .expect("scan safe workflow");
    assert!(safe.findings.is_empty());

    let tampered = engine
        .scan_file(&fixture_dir().join("slsa-tampered-digest.json"), None)
        .await
        .expect("scan tampered slsa");
    let rules: BTreeSet<&str> = tampered
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    assert!(rules.contains("CG-PIPE-009"));
    assert!(rules.contains("CG-PIPE-010"));
    assert!(rules.contains("CG-PIPE-011"));
}

#[test]
fn pipeline_slsa_rejects_substring_spoofing_and_empty_materials() {
    let spoofed = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "aegix",
            "digest": { "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://slsa.dev/container-based-build/v1",
                "resolvedDependencies": []
            },
            "runDetails": {
                "builder": {
                    "id": "https://evil.test/?ref=https://github.com/slsa-framework/slsa-github-generator",
                    "version": { "runner": "1.0.0" }
                }
            }
        }
    });

    let raw = spoofed.to_string();
    let doc = PipelineParser::parse_str(&raw, Path::new("spoofed.json")).expect("parse SLSA v1.0");
    let slsa = doc.slsa.unwrap();

    let findings = DefaultSlsaAuditor
        .audit_slsa(
            &slsa,
            "spoofed.json",
            &raw,
            None,
            &["https://github.com/slsa-framework/slsa-github-generator".to_string()],
            Some("https://github.com/yusufjohn-shaik/AEGIX"),
        )
        .unwrap();
    let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains("CG-PIPE-009"), "spoofed builder must fail");
    assert!(rules.contains("CG-PIPE-010"), "empty materials must fail");
}

#[tokio::test]
async fn pipeline_gitlab_ci_uses_native_parser_and_rules() {
    let gitlab_yaml = r#"
stages:
  - build
variables:
  DOCKER_TLS_CERTDIR: ""
build_job:
  stage: build
  image: rust:latest
  script:
    - eval "echo $CI_MERGE_REQUEST_TITLE"
"#;
    let doc = PipelineParser::parse_str(gitlab_yaml, Path::new(".gitlab-ci.yml"))
        .expect("parse gitlab ci");
    assert_eq!(doc.format, PipelineFormat::GitLabCi);
    assert!(doc.workflow.is_none());
    assert!(doc.gitlab_ci.is_some());

    let report = PipelineEngine::new().scan(&[doc]).await.unwrap();
    let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains("CG-PIPE-001"), "unpinned :latest image");
    assert!(rules.contains("CG-PIPE-002"), "eval untrusted CI var");
    assert!(rules.contains("CG-PIPE-006"), "disabled DOCKER_TLS_CERTDIR");
    assert!(
        !rules.contains("CG-PIPE-003"),
        "GitLab CI must not trigger GitHub Actions permissions FP"
    );
}

#[tokio::test]
async fn pipeline_scoped_write_permission_not_flagged_as_write_all_and_release_checks_007() {
    let gha = r#"
name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: softprops/action-gh-release@88b783939ccdbabad21b9a37510aed7fad5f2e60
"#;
    let doc = PipelineParser::parse_str(gha, Path::new(".github/workflows/rel.yml")).unwrap();
    let report = PipelineEngine::new().scan(&[doc]).await.unwrap();
    let rules: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(!rules.contains("CG-PIPE-003"), "scoped write != write-all");
    assert!(rules.contains("CG-PIPE-007"), "release without provenance");
}
