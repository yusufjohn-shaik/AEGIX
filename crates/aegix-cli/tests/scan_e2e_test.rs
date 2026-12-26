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

use aegix_core::SarifLog;
use aegix_sast::{NativeRuleEngine, SastAnalyzer, ScanContext};
use std::fs;

#[tokio::test]
async fn test_end_to_end_sast_scan_flow() {
    let test_dir = std::env::temp_dir().join(format!("cg_e2e_scan_{}", std::process::id()));
    let _ = fs::create_dir_all(&test_dir);

    // 1. Write vulnerable source files
    let py_file = test_dir.join("vulnerable_app.py");
    let py_content = r#"
        def authenticate(username, password):
            query = "SELECT * FROM users WHERE user = '" + username + "'"
            return db.query(query)
    "#;
    fs::write(&py_file, py_content).unwrap();

    let js_file = test_dir.join("handler.js");
    let js_content = r#"
        function runBackup(dest) {
            exec("tar -czf backup.tar.gz " + dest);
        }
    "#;
    fs::write(&js_file, js_content).unwrap();

    // 2. Execute ScanContext and NativeRuleEngine
    let ctx = ScanContext::new(&test_dir);
    let engine = NativeRuleEngine::default();
    let findings = engine.analyze(&ctx).await.unwrap();

    assert_eq!(findings.len(), 2);
    assert!(findings.iter().any(|f| f.rule_id == "CG-SQLI-001"));
    assert!(findings.iter().any(|f| f.rule_id == "CG-CMDI-001"));

    // 3. Assemble full SARIF v2.1.0 log
    let mut sarif_log = SarifLog::new("Aegix SAST", env!("CARGO_PKG_VERSION"));
    for f in findings {
        sarif_log.add_result(f);
    }

    // Verify valid serialization
    let serialized_json = serde_json::to_string_pretty(&sarif_log).unwrap();
    assert!(serialized_json.contains("Aegix SAST"));
    assert!(serialized_json.contains("CG-SQLI-001"));
    assert!(serialized_json.contains("CG-CMDI-001"));
    assert!(serialized_json.contains(aegix_core::sarif::FINGERPRINT_KEY));

    // 4. Cleanup
    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_scan_cli_excludes_paths_from_both_engines() {
    let test_dir = std::env::temp_dir().join(format!(
        "aegix_cli_exclude_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let excluded_dir = test_dir.join("fixtures");
    let included_dir = test_dir.join("src");
    fs::create_dir_all(&excluded_dir).unwrap();
    fs::create_dir_all(&included_dir).unwrap();

    fs::write(
        excluded_dir.join("secret.env"),
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
    )
    .unwrap();
    fs::write(
        excluded_dir.join("query.py"),
        "def find(cursor, name):\n    cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n",
    )
    .unwrap();
    fs::write(
        included_dir.join("query.py"),
        "def find(cursor, name):\n    cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")\n",
    )
    .unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args([
            "scan",
            test_dir.to_str().unwrap(),
            "--exclude",
            "fixtures",
            "--format",
            "json",
        ])
        .output()
        .expect("aegix binary should run");

    assert!(
        output.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sarif: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("scan output should be valid SARIF JSON");
    let result_rules: Vec<&str> = sarif["runs"][0]["results"]
        .as_array()
        .expect("SARIF results array")
        .iter()
        .filter_map(|result| result["ruleId"].as_str())
        .collect();

    assert!(
        result_rules.contains(&"CG-SQLI-001"),
        "included finding missing from SARIF results: {result_rules:?}"
    );
    assert!(
        !result_rules.contains(&"CG-SEC-AWS-001"),
        "excluded secret finding leaked into SARIF results: {result_rules:?}"
    );

    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_scan_deduplicates_cg_secr_001_when_secret_engine_runs() {
    let test_dir = std::env::temp_dir().join(format!(
        "aegix_cli_dedupe_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&test_dir).unwrap();
    fs::write(
        test_dir.join("config.py"),
        "AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\"\n",
    )
    .unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(["scan", test_dir.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("aegix binary should run");
    assert!(
        output.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sarif: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    let rules: Vec<&str> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["ruleId"].as_str())
        .collect();
    assert!(
        rules.contains(&"CG-SEC-AWS-001"),
        "expected richer secret finding: {rules:?}"
    );
    assert!(
        !rules.contains(&"CG-SECR-001"),
        "duplicate CG-SECR-001 should be deduplicated when secret engine runs: {rules:?}"
    );

    let _ = fs::remove_dir_all(&test_dir);
}

#[cfg(unix)]
#[test]
fn test_scan_fails_closed_on_symlink_dockerfile_and_corrupt_archive() {
    let test_dir = std::env::temp_dir().join(format!(
        "aegix_cli_container_fail_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&test_dir).unwrap();

    let real_df = test_dir.join("real_df");
    fs::write(&real_df, "FROM alpine:3.19\nUSER root\n").unwrap();
    let link_df = test_dir.join("Dockerfile");
    std::os::unix::fs::symlink(&real_df, &link_df).unwrap();

    let df_out = std::process::Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(["scan", link_df.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("aegix binary should run");
    assert!(
        !df_out.status.success(),
        "symlink Dockerfile must fail closed instead of silently succeeding"
    );

    let bad_tar = test_dir.join("bad.tar.gz");
    fs::write(&bad_tar, [0x1F_u8, 0x8B, 0x08, 0x00, 0xFF, 0xFF]).unwrap();
    let tar_out = std::process::Command::new(env!("CARGO_BIN_EXE_aegix"))
        .args(["scan", bad_tar.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("aegix binary should run");
    assert!(
        !tar_out.status.success(),
        "corrupt archive must fail closed instead of silently succeeding"
    );

    let _ = fs::remove_dir_all(&test_dir);
}
