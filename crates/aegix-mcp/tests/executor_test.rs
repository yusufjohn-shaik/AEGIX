//! Integration and unit tests for Aegix MCP Tool Schemas and Multi-Engine Facade.

#![deny(unsafe_code)]

use aegix_mcp::executor::AegixEngineFacade;
use aegix_mcp::protocol::ToolContent;
use aegix_mcp::traits::ToolExecutor;
use serde_json::json;
use std::fs;

#[tokio::test]
async fn test_list_tools_schema_catalog() {
    let facade = AegixEngineFacade::new();
    let tools = facade.list_tools();

    assert_eq!(tools.len(), 19);

    let tool_names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    assert!(tool_names.contains(&"aegix_scan"));
    assert!(tool_names.contains(&"aegix_sast"));
    assert!(tool_names.contains(&"aegix_secrets"));
    assert!(tool_names.contains(&"aegix_sca"));
    assert!(tool_names.contains(&"aegix_iac"));
    assert!(tool_names.contains(&"aegix_pipeline"));
    assert!(tool_names.contains(&"aegix_mobile"));
    assert!(tool_names.contains(&"aegix_threat"));
    assert!(tool_names.contains(&"aegix_graph"));
    assert!(tool_names.contains(&"aegix_risk"));
    assert!(tool_names.contains(&"aegix_explain"));
    assert!(tool_names.contains(&"aegix_fix"));
    assert!(tool_names.contains(&"aegix_report"));
    assert!(tool_names.contains(&"aegix_dist"));
    assert!(tool_names.contains(&"aegix_cloud"));
    assert!(tool_names.contains(&"aegix_api"));
    assert!(tool_names.contains(&"aegix_container"));
    assert!(tool_names.contains(&"aegix_dast"));
    assert!(tool_names.contains(&"aegix_net"));

    for tool in &tools {
        assert!(tool.description.is_some());
        assert_eq!(tool.input_schema["type"], "object");
        assert!(tool.input_schema.get("properties").is_some());
        assert!(
            tool.annotations.is_some(),
            "missing annotations on {}",
            tool.name
        );
    }
}

#[tokio::test]
async fn test_call_tool_unknown_name() {
    let facade = AegixEngineFacade::new();
    let res = facade
        .call_tool("unknown_tool_xyz", None)
        .await
        .expect("facade call returns Ok");

    assert!(res.is_error);
    match &res.content[0] {
        ToolContent::Text { text } => assert!(text.contains("Unknown Aegix tool")),
    }
}

#[tokio::test]
async fn test_call_tool_nonexistent_path() {
    let facade = AegixEngineFacade::new();
    let args = json!({
        "path": "/path/does/not/exist/surely/123456"
    })
    .as_object()
    .cloned();

    let res = facade
        .call_tool("aegix_sast", args)
        .await
        .expect("facade call returns Ok");

    assert!(res.is_error);
    match &res.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("does not exist"));
        }
    }
}

#[tokio::test]
async fn test_call_explain_rule() {
    let facade = AegixEngineFacade::new();

    // Valid rule ID
    let args = json!({ "rule_id": "CG-SQLI-001" }).as_object().cloned();
    let res = facade
        .call_tool("aegix_explain", args)
        .await
        .expect("call explain");
    assert!(!res.is_error);
    match &res.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("SQL Injection"));
            assert!(text.contains("CWE-89"));
            assert!(text.contains("Remediation Guidance"));
        }
    }

    // Missing rule_id
    let res_missing = facade
        .call_tool("aegix_explain", None)
        .await
        .expect("call explain");
    assert!(res_missing.is_error);

    // Fallback rule
    let args_other = json!({ "rule_id": "CUSTOM-999`inject`" })
        .as_object()
        .cloned();
    let res_other = facade
        .call_tool("aegix_explain", args_other)
        .await
        .expect("call explain");
    assert!(!res_other.is_error);
    match &res_other.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("CUSTOM-999"));
            assert!(text.contains("No built-in explanation is available"));
            assert!(!text.contains("recognized Aegix detection signature"));
            assert!(!text.contains("`inject`"));
        }
    }
}

#[tokio::test]
async fn test_call_sast_and_secrets_on_fixtures() {
    let temp_dir = std::env::temp_dir().join(format!("aegix_mcp_exec_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create test dir");
    let facade =
        AegixEngineFacade::with_workspace(&temp_dir).expect("temp dir is a valid workspace");

    // 1. Create a file with SQL injection and command injection
    let code_file = temp_dir.join("app.py");
    fs::write(
        &code_file,
        r#"
def handler(user_input):
    query = "SELECT * FROM users WHERE id = " + user_input
    import os
    os.system("echo " + user_input)
"#,
    )
    .expect("write test file");

    // Test aegix_sast
    let args_sast = json!({
        "path": temp_dir.to_str().unwrap()
    })
    .as_object()
    .cloned();

    let res_sast = facade
        .call_tool("aegix_sast", args_sast)
        .await
        .expect("sast call");
    assert!(!res_sast.is_error);
    match &res_sast.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("Aegix Scan Report"));
            assert!(text.contains("CG-SQLI-001") || text.contains("CG-CMDI-001"));
        }
    }

    // 2. Create a file with secret token
    let secret_file = temp_dir.join("keys.env");
    fs::write(
        &secret_file,
        "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .expect("write secret file");

    // Test aegix_secrets
    let args_sec = json!({
        "path": temp_dir.to_str().unwrap()
    })
    .as_object()
    .cloned();

    let res_sec = facade
        .call_tool("aegix_secrets", args_sec)
        .await
        .expect("secrets call");
    assert!(!res_sec.is_error);
    match &res_sec.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("Aegix Scan Report"));
            assert!(text.contains("CG-SEC-GITHUB-001"));
        }
    }

    // 3. Test aegix_scan (multi-engine)
    let args_scan = json!({
        "path": temp_dir.to_str().unwrap()
    })
    .as_object()
    .cloned();

    let res_scan = facade
        .call_tool("aegix_scan", args_scan)
        .await
        .expect("scan call");
    assert!(!res_scan.is_error);
    match &res_scan.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("Aegix Scan Report"));
            assert!(text.contains("CG-SQLI-001") || text.contains("CG-SEC-GITHUB-001"));
        }
    }

    // Clean up
    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_call_aegix_fix_dry_run_and_auto() {
    let temp_dir = std::env::temp_dir().join(format!("aegix_mcp_fix_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create test dir");
    let facade = AegixEngineFacade::with_workspace(&temp_dir)
        .expect("temp dir is a valid workspace")
        .with_read_only(false);

    let py_file = temp_dir.join("vuln.py");
    let original_code = "import sqlite3\n\ndef get_user(db, user_id):\n    return db.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n";
    fs::write(&py_file, original_code).expect("write vuln file");

    // 1. Dry run
    let args_dry = json!({
        "path": py_file.to_str().unwrap(),
        "auto_apply": false,
        "generate_tests": true
    })
    .as_object()
    .cloned();

    let res_dry = facade
        .call_tool("aegix_fix", args_dry)
        .await
        .expect("fix call dry-run");
    assert!(!res_dry.is_error);
    match &res_dry.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("Aegix AST Remediation Report"));
            assert!(text.contains("Surgical Patches Planned"));
            assert!(text.contains("Proposed Unified Diffs"));
        }
    }

    // Verify file content untouched in dry run
    let content_after_dry = fs::read_to_string(&py_file).expect("read file");
    assert_eq!(content_after_dry, original_code);

    // 2. Auto apply
    let args_auto = json!({
        "path": py_file.to_str().unwrap(),
        "auto_apply": true,
        "generate_tests": false
    })
    .as_object()
    .cloned();

    let res_auto = facade
        .call_tool("aegix_fix", args_auto)
        .await
        .expect("fix call auto");
    assert!(!res_auto.is_error);
    match &res_auto.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("Successfully applied 1 patch(es)"));
            assert!(text.contains("Modified Files"));
        }
    }

    // Verify file content modified
    let content_after_auto = fs::read_to_string(&py_file).expect("read file");
    assert_ne!(content_after_auto, original_code);
    assert!(
        content_after_auto.contains("params")
            || content_after_auto.contains("%s")
            || content_after_auto.contains("?")
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_call_aegix_report() {
    let temp_dir =
        std::env::temp_dir().join(format!("aegix_mcp_report_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create test dir");
    let facade =
        AegixEngineFacade::with_workspace(&temp_dir).expect("temp dir is a valid workspace");

    let py_file = temp_dir.join("vuln.py");
    fs::write(
        &py_file,
        "def query(db, uid):\n    return db.execute('SELECT * FROM users WHERE id = ' + uid)\n",
    )
    .expect("write test file");

    let args = json!({
        "path": py_file.to_str().unwrap(),
        "format": "summary"
    })
    .as_object()
    .cloned();

    let res = facade
        .call_tool("aegix_report", args)
        .await
        .expect("report call");
    assert!(!res.is_error);
    match &res.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("SECURITY POSTURE SCORE"));
        }
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_call_aegix_dist_status_and_package() {
    let facade = AegixEngineFacade::new();

    // 1. Test status action
    let status_args = json!({ "action": "status" }).as_object().cloned();
    let status_res = facade
        .call_tool("aegix_dist", status_args)
        .await
        .expect("dist status call");
    assert!(!status_res.is_error);
    match &status_res.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("host_target_triple"));
            assert!(text.contains("version"));
        }
    }

    // 2. Test package action
    let pkg_args = json!({
        "action": "package",
        "package_format": "homebrew"
    })
    .as_object()
    .cloned();
    let pkg_res = facade
        .call_tool("aegix_dist", pkg_args)
        .await
        .expect("dist package call");
    assert!(!pkg_res.is_error);
    match &pkg_res.content[0] {
        ToolContent::Text { text } => {
            assert!(text.contains("class Aegix < Formula"));
        }
    }
}

#[tokio::test]
async fn test_aegix_fix_dry_run_redacts_secrets_and_prevents_fence_breakout() {
    let temp_dir = std::env::temp_dir().join(format!(
        "aegix_mcp_fix_redact_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&temp_dir).expect("create test dir");
    let facade =
        AegixEngineFacade::with_workspace(&temp_dir).expect("temp dir is a valid workspace");

    let secret = "sk_live_1234567890abcdef";
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let py_file = temp_dir.join("secrets.py");
    fs::write(
        &py_file,
        format!(
            "API_KEY = \"{secret}\"\n# context: ```\n# aws={aws}\ndef get_user(db, user_id):\n    return db.execute(f\"SELECT * FROM users WHERE id = '{{user_id}}'\")\n"
        ),
    )
    .expect("write file");

    let args = json!({
        "path": py_file.to_str().unwrap(),
        "auto_apply": false,
        "generate_tests": true
    })
    .as_object()
    .cloned();

    let res = facade
        .call_tool("aegix_fix", args)
        .await
        .expect("fix dry-run");
    assert!(!res.is_error);
    match &res.content[0] {
        ToolContent::Text { text } => {
            assert!(!text.contains(secret), "dry-run leaked secret: {text}");
            assert!(!text.contains(aws), "dry-run leaked AWS key: {text}");
            assert!(
                text.contains("<redacted hardcoded secret line>"),
                "expected redacted secret line marker: {text}"
            );
            assert!(
                text.contains("````diff"),
                "expected expanded fence for triple backticks in source: {text}"
            );
        }
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_graph_and_risk_accept_huge_limits_safely() {
    let temp_dir = std::env::temp_dir().join(format!(
        "aegix_mcp_limits_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&temp_dir).expect("create test dir");
    fs::write(temp_dir.join("clean.py"), "x = 1\n").unwrap();
    let facade =
        AegixEngineFacade::with_workspace(&temp_dir).expect("temp dir is a valid workspace");

    let graph_args = json!({
        "path": temp_dir.to_str().unwrap(),
        "limit": 999999999,
        "max_depth": 999999
    })
    .as_object()
    .cloned();
    let graph_res = facade
        .call_tool("aegix_graph", graph_args)
        .await
        .expect("graph call");
    assert!(!graph_res.is_error);

    let risk_args = json!({
        "path": temp_dir.to_str().unwrap(),
        "limit": 999999999
    })
    .as_object()
    .cloned();
    let risk_res = facade
        .call_tool("aegix_risk", risk_args)
        .await
        .expect("risk call");
    assert!(!risk_res.is_error);

    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_new_mcp_tools_offline_and_scope_fail_closed() {
    let temp_dir = std::env::temp_dir().join(format!(
        "aegix_mcp_new_tools_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&temp_dir).expect("create test dir");

    let cloud_file = temp_dir.join("iam.json");
    fs::write(
        &cloud_file,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
    )
    .unwrap();
    let api_file = temp_dir.join("openapi.yaml");
    fs::write(
        &api_file,
        "openapi: 3.0.3\ninfo:\n  title: Demo\n  version: 1.0.0\npaths:\n  /items:\n    get:\n      responses:\n        '200':\n          description: ok\n",
    )
    .unwrap();
    let df_file = temp_dir.join("Dockerfile");
    fs::write(&df_file, "FROM alpine:latest\nUSER root\n").unwrap();

    let facade = AegixEngineFacade::with_workspace(&temp_dir).unwrap();

    let cloud_res = facade
        .call_tool(
            "aegix_cloud",
            json!({ "path": cloud_file.to_str().unwrap() })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
    assert!(!cloud_res.is_error);
    assert!(cloud_res.structured_content.is_some());

    let api_res = facade
        .call_tool(
            "aegix_api",
            json!({ "path": api_file.to_str().unwrap() })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
    assert!(!api_res.is_error);
    assert!(api_res.structured_content.is_some());

    let cont_res = facade
        .call_tool(
            "aegix_container",
            json!({ "path": df_file.to_str().unwrap() })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
    assert!(!cont_res.is_error);
    assert!(
        cont_res.structured_content.unwrap()["dockerfile_findings"]
            .as_u64()
            .unwrap()
            >= 1
    );

    // Active tools must fail closed without a signed scope file.
    let dast_res = facade
        .call_tool(
            "aegix_dast",
            json!({ "target_url": "http://127.0.0.1:8080" })
                .as_object()
                .cloned(),
        )
        .await
        .unwrap();
    assert!(dast_res.is_error);

    let net_res = facade
        .call_tool(
            "aegix_net",
            json!({ "target": "127.0.0.1" }).as_object().cloned(),
        )
        .await
        .unwrap();
    assert!(net_res.is_error);

    let _ = fs::remove_dir_all(&temp_dir);
}
