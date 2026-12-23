//! Fixture matrix and bypass-regression tests for `aegix-cloud`.

use aegix_cloud::engine::CloudEngine;
use aegix_cloud::parser::CloudParser;
use aegix_cloud::traits::CloudScanner;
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
        .join("vulnerable-cloud")
}

#[tokio::test]
async fn cloud_fixture_matrix_matches_expected_rules() {
    let engine = CloudEngine::default();
    let cases: &[(&str, &[&str])] = &[
        ("aws-iam-vulnerable.json", &["CG-CLOUD-001", "CG-CLOUD-002"]),
        ("aws-s3-vulnerable.json", &["CG-CLOUD-003", "CG-CLOUD-004"]),
        ("aws-sg-vulnerable.json", &["CG-CLOUD-005"]),
        ("gcp-iam-vulnerable.json", &["CG-CLOUD-006", "CG-CLOUD-007"]),
        ("azure-nsg-vulnerable.json", &["CG-CLOUD-009"]),
        ("safe-cloud-config.json", &[]),
    ];

    for (file, expected) in cases {
        let report = engine
            .scan_file(&fixture_dir().join(file))
            .await
            .expect("scan fixture");
        let got: BTreeSet<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        let want: BTreeSet<&str> = expected.iter().copied().collect();
        assert_eq!(got, want, "unexpected findings for fixture {file}");
    }
}

#[tokio::test]
async fn cloud_regression_security_groups_action_colon_and_defaults() {
    let engine = CloudEngine::default();

    // aws ec2 describe-security-groups wrapper must yield findings.
    let sg_json = r#"{
      "SecurityGroups": [{
        "GroupId": "sg-1234",
        "GroupName": "prod-web",
        "IpPermissions": [{
          "IpProtocol": "tcp",
          "FromPort": 22,
          "ToPort": 22,
          "IpRanges": [{"CidrIp": "0.0.0.0/0"}]
        }]
      }]
    }"#;
    let cfg = CloudParser::parse_str(sg_json, Path::new("sg.json")).unwrap();
    let report = engine.scan(&cfg).await.unwrap();
    assert!(report.findings.iter().any(|f| f.rule_id == "CG-CLOUD-005"));

    // Action "*:*" and Bool: false MFA condition must trigger CG-CLOUD-001 and CG-CLOUD-002.
    let iam_json = r#"{
      "Statement": [{
        "Effect": "Allow",
        "Action": "*:*",
        "Resource": "*",
        "Condition": { "Bool": { "aws:MultiFactorAuthPresent": false } }
      }]
    }"#;
    let cfg = CloudParser::parse_str(iam_json, Path::new("iam.json")).unwrap();
    let report = engine.scan(&cfg).await.unwrap();
    assert!(report.findings.iter().any(|f| f.rule_id == "CG-CLOUD-001"));
    assert!(report.findings.iter().any(|f| f.rule_id == "CG-CLOUD-002"));

    // Azure assignment missing roleDefinitionName with unknown GUID must NOT default to Owner.
    let azure_json = r#"{
      "id": "ra-reader",
      "roleDefinitionId": "/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7",
      "principalId": "user-1",
      "scope": "/subscriptions/sub-1"
    }"#;
    let cfg = CloudParser::parse_str(azure_json, Path::new("az.json")).unwrap();
    let report = engine.scan(&cfg).await.unwrap();
    assert!(report.findings.is_empty());

    // AWS account summary missing AccountMFAEnabled must fail closed (CG-CLOUD-010).
    let acct_json = r#"{ "AccountAccessKeysPresent": 0 }"#;
    let cfg = CloudParser::parse_str(acct_json, Path::new("acct.json")).unwrap();
    let report = engine.scan(&cfg).await.unwrap();
    assert!(report.findings.iter().any(|f| f.rule_id == "CG-CLOUD-010"));
}
