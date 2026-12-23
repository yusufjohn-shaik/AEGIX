//! Full CLI pipeline end-to-end test: scan -> risk -> threat -> trace -> fix (dry-run) -> report.

#![deny(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aegix-e2e-{name}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn e2e_cli_pipeline_scan_risk_threat_trace_fix_report() {
    let dir = temp_dir("pipeline");
    let app_file = dir.join("app.py");
    fs::write(
        &app_file,
        "import sqlite3\n\ndef fetch(db, user_id):\n    return db.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_aegix");
    let sarif_path = dir.join("scan.sarif");
    let risk_path = dir.join("risk.json");
    let threat_path = dir.join("threat.json");
    let nav_path = dir.join("navigator.json");
    let trace_path = dir.join("trace.json");
    let html_path = dir.join("report.html");
    let report_json_path = dir.join("report.json");

    // 1. scan -> SARIF
    let scan = Command::new(bin)
        .args(["scan", "--format", "sarif", "--output"])
        .arg(&sarif_path)
        .arg(&dir)
        .output()
        .expect("run aegix scan");
    assert!(scan.status.success(), "scan failed: {:?}", scan);
    let sarif: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_path).unwrap()).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty(), "expected SQLi finding in scan.sarif");

    // 2. risk -> JSON
    let risk = Command::new(bin)
        .args(["risk", "--no-cargo-metadata", "--format", "json", "--input"])
        .arg(&sarif_path)
        .arg("--output")
        .arg(&risk_path)
        .arg(&dir)
        .output()
        .expect("run aegix risk");
    assert!(
        risk.status.code() == Some(0) || risk.status.code() == Some(1),
        "risk failed unexpectedly: {:?}",
        risk
    );
    let risk_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&risk_path).unwrap()).unwrap();
    assert!(risk_val.get("findings").is_some());

    // 3. threat -> JSON & Navigator (exits 1 when findings > 0)
    let threat = Command::new(bin)
        .args([
            "threat",
            "--domain",
            "enterprise",
            "--format",
            "json",
            "--output",
        ])
        .arg(&threat_path)
        .arg(&sarif_path)
        .output()
        .expect("run aegix threat");
    assert_eq!(
        threat.status.code(),
        Some(1),
        "threat should exit 1 on findings"
    );
    let threat_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&threat_path).unwrap()).unwrap();
    assert!(threat_val["total_findings"].as_u64().unwrap() >= 1);

    let nav = Command::new(bin)
        .args([
            "threat",
            "--domain",
            "cloud",
            "--format",
            "navigator",
            "--output",
        ])
        .arg(&nav_path)
        .arg(&sarif_path)
        .output()
        .expect("run aegix threat navigator");
    assert_eq!(nav.status.code(), Some(1));
    let nav_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&nav_path).unwrap()).unwrap();
    assert_eq!(nav_val["domain"], "enterprise-attack");

    // 4. threat --stride / --matrix output filters
    let stride_only = Command::new(bin)
        .args(["threat", "--stride"])
        .arg(&sarif_path)
        .output()
        .expect("run aegix threat --stride");
    let stride_out = String::from_utf8_lossy(&stride_only.stdout);
    assert!(stride_out.contains("STRIDE THREAT PROPERTY PROFILE"));
    assert!(!stride_out.contains("MITRE ATT&CK TECHNIQUES DETECTED"));

    // 5. trace -> JSON
    let trace = Command::new(bin)
        .args(["trace", "--format", "json", "--input"])
        .arg(&sarif_path)
        .arg("--output")
        .arg(&trace_path)
        .output()
        .expect("run aegix trace");
    assert!(
        trace.status.code() == Some(0) || trace.status.code() == Some(1),
        "trace failed unexpectedly: {:?}",
        trace
    );
    let trace_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&trace_path).unwrap()).unwrap();
    assert!(trace_val["summary"]["total_nodes"].as_u64().unwrap() >= 1);

    // 6. fix --dry-run
    let fix = Command::new(bin)
        .args(["fix", "--dry-run", "--sarif"])
        .arg(&sarif_path)
        .arg(&app_file)
        .output()
        .expect("run aegix fix");
    assert!(
        fix.status.code() == Some(0) || fix.status.code() == Some(1),
        "fix failed unexpectedly: {:?}",
        fix
    );

    // 7. report -> HTML + JSON
    let report = Command::new(bin)
        .args(["report", "--no-terminal", "--sarif"])
        .arg(&sarif_path)
        .arg("--html")
        .arg(&html_path)
        .arg("--json")
        .arg(&report_json_path)
        .output()
        .expect("run aegix report");
    assert!(report.status.success(), "report failed: {:?}", report);
    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    let report_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_json_path).unwrap()).unwrap();
    assert!(report_val["total_findings"].as_u64().unwrap() >= 1);

    // Reject unknown threat domain loudly
    let bad_domain = Command::new(bin)
        .args(["threat", "--domain", "not-a-domain"])
        .arg(&sarif_path)
        .output()
        .expect("run aegix threat invalid domain");
    assert!(!bad_domain.status.success());

    let _ = fs::remove_dir_all(&dir);
}
