// Copyright 2026 Aegix Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use aegix_secret::{SecretEngine, SecretScanner};
use std::fs;

#[tokio::test]
async fn test_secret_engine_scan_and_sarif() {
    let temp_dir = std::env::temp_dir().join(format!("cg_sec_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).unwrap();

    let clean_file = temp_dir.join("clean.rs");
    fs::write(&clean_file, "fn main() { println!(\"Hello World\"); }").unwrap();

    let stripe_dummy = ["sk", "live", "51Abcdefghijklmnopqrstuvw"].join("_");
    let secrets_file = temp_dir.join("secrets.env");
    let secrets_content = format!(
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nSTRIPE_SECRET={}\n",
        stripe_dummy
    );
    fs::write(&secrets_file, secrets_content).unwrap();

    let binary_file = temp_dir.join("test.bin");
    fs::write(&binary_file, b"ELF\x00\x01\x02\x00AKIAIOSFODNN7EXAMPLE").unwrap();

    let git_dir = temp_dir.join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(git_dir.join("config"), "AKIAIOSFODNN7EXAMPLE").unwrap();

    let engine = SecretEngine::default();
    let findings = engine.scan_path(&temp_dir).await.expect("Scan succeeds");

    assert_eq!(
        findings.len(),
        2,
        "Expected 2 findings, found {}",
        findings.len()
    );

    let aws_finding = findings
        .iter()
        .find(|f| f.rule_id == "CG-SEC-AWS-001")
        .unwrap();
    assert_eq!(aws_finding.provider, "AWS");
    assert_eq!(aws_finding.line_number, 1);
    assert_eq!(aws_finding.masked_secret, "AKIA**************LE");
    assert!(aws_finding.entropy > 3.0);

    let stripe_finding = findings
        .iter()
        .find(|f| f.rule_id == "CG-SEC-STRIPE-001")
        .unwrap();
    assert_eq!(stripe_finding.provider, "Stripe");
    assert_eq!(stripe_finding.line_number, 2);
    assert!(stripe_finding.masked_secret.starts_with("sk_l"));

    // Check SARIF conversion
    let sarif_results = engine.to_sarif(&findings);
    assert_eq!(sarif_results.len(), 2);
    for r in &sarif_results {
        assert!(r.partial_fingerprints.is_some());
        let fps = r.partial_fingerprints.as_ref().unwrap();
        assert!(fps.contains_key(aegix_core::sarif::FINGERPRINT_KEY));
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn test_secret_engine_rejects_symlink_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_secret_symlink_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("real.env");
    fs::write(&target, "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n").unwrap();
    let link = dir.join("link.env");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let engine = SecretEngine::default();
    let err = engine
        .scan_path(&link)
        .await
        .expect_err("symlink must be rejected");
    assert!(err.to_string().to_lowercase().contains("symlink"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_secret_engine_rejects_oversized_target() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_secret_oversize_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let target = dir.join("huge.env");
    let file = fs::File::create(&target).unwrap();
    file.set_len(16 * 1024 * 1024 + 1).unwrap();
    drop(file);

    let engine = SecretEngine::default();
    let err = engine
        .scan_path(&target)
        .await
        .expect_err("oversized target must fail closed");
    assert!(err.to_string().to_lowercase().contains("size") || err.to_string().contains("exceed"));
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_secret_engine_excludes_configured_paths() {
    let dir = std::env::temp_dir().join(format!(
        "aegix_secret_exclude_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let excluded_dir = dir.join("fixtures");
    let included_dir = dir.join("src");
    fs::create_dir_all(&excluded_dir).unwrap();
    fs::create_dir_all(&included_dir).unwrap();
    fs::write(
        excluded_dir.join("bad.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();
    fs::write(
        included_dir.join("good.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLF\n",
    )
    .unwrap();

    let engine = SecretEngine::default().with_excluded_paths(vec!["fixtures".to_string()]);
    let findings = engine.scan_path(&dir).await.expect("scan succeeds");

    assert_eq!(findings.len(), 1, "excluded path still produced findings");
    assert!(
        findings[0].file_path.starts_with(&included_dir),
        "unexpected finding path: {}",
        findings[0].file_path.display()
    );
    let _ = fs::remove_dir_all(&dir);
}
