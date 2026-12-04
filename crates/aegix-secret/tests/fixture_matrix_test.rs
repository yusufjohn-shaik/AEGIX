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

//! Paired known-bad/known-good fixtures for every built-in secret rule.

use aegix_secret::{SecretEngine, SecretScanner};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

fn matrix_dir(side: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/rule-matrix/secrets")
        .join(side)
}

#[tokio::test]
async fn secret_known_bad_fixtures_trigger_exactly_their_rule() {
    let engine = SecretEngine::default();
    let cases = [
        ("aws_access_key.env", "CG-SEC-AWS-001"),
        ("aws_secret_key.env", "CG-SEC-AWS-002"),
        ("github_token.txt", "CG-SEC-GITHUB-001"),
        ("openai_key.env", "CG-SEC-OPENAI-001"),
        ("stripe_key.env", "CG-SEC-STRIPE-001"),
        ("slack_token.env", "CG-SEC-SLACK-001"),
        ("private_key.pem", "CG-SEC-KEY-001"),
        ("generic_token.env", "CG-SEC-GENERIC-001"),
    ];

    for (file, expected) in cases {
        let path = matrix_dir("known-bad").join(file);
        let findings = engine
            .scan_path(&path)
            .await
            .unwrap_or_else(|err| panic!("scan failed for {}: {err}", path.display()));
        let ids: BTreeSet<_> = findings
            .iter()
            .map(|finding| finding.rule_id.clone())
            .collect();
        assert_eq!(
            ids,
            BTreeSet::from([expected.to_string()]),
            "{} must trigger only {expected}, got {ids:?}",
            path.display()
        );
    }
}

#[tokio::test]
async fn secret_known_good_fixtures_produce_no_findings() {
    let engine = SecretEngine::default();
    let path = matrix_dir("known-good");
    let findings = engine
        .scan_path(&path)
        .await
        .expect("known-good scan should succeed");

    let ids: BTreeSet<_> = findings
        .iter()
        .map(|finding| finding.rule_id.clone())
        .collect();
    assert!(
        findings.is_empty(),
        "known-good fixtures produced findings {ids:?}: {findings:#?}"
    );
}
