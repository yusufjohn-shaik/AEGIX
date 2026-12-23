//! Fixture matrix and HCL/Plan/OCI regression tests for `aegix-iac`.

use aegix_iac::engine::IacEngine;
use aegix_iac::parser::IacParser;
use aegix_iac::traits::IacScanner;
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
        .join("vulnerable-iac")
}

#[tokio::test]
async fn iac_fixture_matrix_matches_expected_outcomes() {
    let engine = IacEngine::new();
    let safe_k8s = engine
        .scan_file(&fixture_dir().join("k8s-safe-deployment.yaml"))
        .await
        .unwrap();
    assert!(safe_k8s.findings.is_empty());

    let vuln_k8s = engine
        .scan_file(&fixture_dir().join("k8s-privileged-pod.yaml"))
        .await
        .unwrap();
    assert!(!vuln_k8s.findings.is_empty());

    let safe_tf = engine
        .scan_file(&fixture_dir().join("terraform-safe.tf"))
        .await
        .unwrap();
    assert!(
        safe_tf.findings.is_empty(),
        "unexpected safe tf findings: {:?}",
        safe_tf.findings
    );

    let vuln_tf = engine
        .scan_file(&fixture_dir().join("terraform-vulnerable.tf"))
        .await
        .unwrap();
    let rules: BTreeSet<&str> = vuln_tf
        .findings
        .iter()
        .map(|f| f.rule_id.as_str())
        .collect();
    for expected in ["CG-IAC-007", "CG-IAC-008", "CG-IAC-009", "CG-IAC-010"] {
        assert!(rules.contains(expected), "missing {expected} in {rules:?}");
    }
}

#[tokio::test]
async fn iac_hcl_comments_multiline_arrays_and_plan_replacements() {
    let tf = r#"
resource "aws_security_group" "web" {
  ingress {
    from_port = 22 # ssh
    to_port   = 22 // ssh
    protocol  = "tcp"
    cidr_blocks = [
      "0.0.0.0/0",
    ]
  }
}
"#;
    let docs = IacParser::parse_str(tf, Path::new("sg.tf")).unwrap();
    let report = IacEngine::new().scan(&docs).await.unwrap();
    assert!(report.findings.iter().any(|f| f.rule_id == "CG-IAC-007"));

    // Terraform Plan JSON with ["delete", "create"] replacement must still be audited.
    let plan = r#"{
      "format_version": "1.2",
      "resource_changes": [{
        "type": "aws_s3_bucket",
        "name": "replaced_bucket",
        "change": {
          "actions": ["delete", "create"],
          "after": { "bucket": "replaced" }
        }
      }]
    }"#;
    let docs = IacParser::parse_str(plan, Path::new("plan.json")).unwrap();
    let report = IacEngine::new().scan(&docs).await.unwrap();
    assert!(report.findings.iter().any(|f| f.rule_id == "CG-IAC-008"));
    assert!(report.findings.iter().any(|f| f.rule_id == "CG-IAC-010"));

    // Cross-file standalone aws_s3_bucket_server_side_encryption_configuration + aws_s3_bucket_logging
    let bucket_doc = IacParser::parse_str(
        r#"resource "aws_s3_bucket" "data" { bucket = "my-data" }"#,
        Path::new("s3.tf"),
    )
    .unwrap();
    let sidecar_doc = IacParser::parse_str(
        r#"
resource "aws_s3_bucket_server_side_encryption_configuration" "data_sse" {
  bucket = aws_s3_bucket.data.id
}
resource "aws_s3_bucket_logging" "data_log" {
  bucket = aws_s3_bucket.data.id
}
"#,
        Path::new("s3_controls.tf"),
    )
    .unwrap();
    let mut combined = bucket_doc;
    combined.extend(sidecar_doc);
    let report = IacEngine::new().scan(&combined).await.unwrap();
    assert!(report.findings.is_empty());
}
