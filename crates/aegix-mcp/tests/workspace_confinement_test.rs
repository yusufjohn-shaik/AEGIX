//! Regression tests for MCP workspace confinement and read-only execution.
//!
//! An AI agent can pass arbitrary path arguments. Every path must resolve inside
//! the operator-selected workspace root, and remediation writes must be opt-in.

#![deny(unsafe_code)]

use aegix_mcp::executor::AegixEngineFacade;
use aegix_mcp::protocol::ToolContent;
use aegix_mcp::traits::ToolExecutor;
use serde_json::json;
use std::fs;
use std::path::PathBuf;

fn setup(name: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!("aegix_mcp_ws_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&base);
    let workspace = base.join("workspace");
    let outside = base.join("outside");
    fs::create_dir_all(&workspace).expect("create workspace");
    fs::create_dir_all(&outside).expect("create outside dir");
    (workspace, outside)
}

fn text_of(result: &aegix_mcp::protocol::CallToolResult) -> &str {
    match &result.content[0] {
        ToolContent::Text { text } => text,
    }
}

#[tokio::test]
async fn test_workspace_rejects_absolute_and_traversal_paths() {
    let (workspace, outside) = setup("reject");
    let secret = outside.join("secret.py");
    fs::write(&secret, "password = 'hunter2'\n").expect("write outside file");

    let facade = AegixEngineFacade::with_workspace(&workspace).expect("valid workspace");

    for target in [
        secret.to_string_lossy().to_string(),
        "../outside".to_string(),
        outside.to_string_lossy().to_string(),
    ] {
        let args = json!({ "path": target }).as_object().cloned();
        let res = facade
            .call_tool("aegix_sast", args)
            .await
            .expect("tool call returns Ok");

        assert!(res.is_error, "path '{target}' must be rejected");
        assert!(
            text_of(&res).contains("outside the MCP workspace"),
            "unexpected rejection message: {}",
            text_of(&res)
        );
    }

    let _ = fs::remove_dir_all(workspace.parent().unwrap());
}

#[tokio::test]
async fn test_workspace_allows_relative_and_absolute_paths_inside_root() {
    let (workspace, _outside) = setup("allow");
    fs::write(workspace.join("app.py"), "def handler():\n    return 1\n").expect("write source");

    let facade = AegixEngineFacade::with_workspace(&workspace).expect("valid workspace");

    for target in [
        "app.py".to_string(),
        workspace.join("app.py").to_string_lossy().to_string(),
        ".".to_string(),
    ] {
        let args = json!({ "path": target }).as_object().cloned();
        let res = facade
            .call_tool("aegix_sast", args)
            .await
            .expect("tool call returns Ok");

        assert!(
            !res.is_error,
            "path '{target}' should be allowed: {}",
            text_of(&res)
        );
    }

    let _ = fs::remove_dir_all(workspace.parent().unwrap());
}

#[cfg(unix)]
#[tokio::test]
async fn test_workspace_rejects_symlink_escape() {
    let (workspace, outside) = setup("symlink");
    let secret = outside.join("secret.py");
    fs::write(
        &secret,
        "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n",
    )
    .expect("write outside secret");
    std::os::unix::fs::symlink(&secret, workspace.join("leak.py")).expect("create symlink");

    let facade = AegixEngineFacade::with_workspace(&workspace).expect("valid workspace");
    let args = json!({ "path": "leak.py" }).as_object().cloned();
    let res = facade
        .call_tool("aegix_secrets", args)
        .await
        .expect("tool call returns Ok");

    assert!(
        res.is_error,
        "symlink escaping the workspace must be rejected"
    );
    assert!(text_of(&res).contains("outside the MCP workspace"));

    let _ = fs::remove_dir_all(workspace.parent().unwrap());
}

#[tokio::test]
async fn test_fix_requires_explicit_write_mode() {
    let (workspace, _outside) = setup("readonly");
    let vuln = workspace.join("vuln.py");
    let original = "import sqlite3\n\ndef get_user(db, user_id):\n    return db.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n";
    fs::write(&vuln, original).expect("write vulnerable file");

    let read_only = AegixEngineFacade::with_workspace(&workspace).expect("valid workspace");
    assert!(read_only.is_read_only());

    let args = json!({
        "path": "vuln.py",
        "auto_apply": true,
        "generate_tests": false
    })
    .as_object()
    .cloned();

    let res = read_only
        .call_tool("aegix_fix", args)
        .await
        .expect("tool call returns Ok");
    assert!(res.is_error, "writes must be rejected in read-only mode");
    assert!(text_of(&res).contains("read-only"));
    assert_eq!(
        fs::read_to_string(&vuln).expect("read file"),
        original,
        "read-only mode must not modify files"
    );

    let writable = AegixEngineFacade::with_workspace(&workspace)
        .expect("valid workspace")
        .with_read_only(false);
    let args = json!({
        "path": "vuln.py",
        "auto_apply": true,
        "generate_tests": false
    })
    .as_object()
    .cloned();

    let res = writable
        .call_tool("aegix_fix", args)
        .await
        .expect("tool call returns Ok");
    assert!(
        !res.is_error,
        "writable facade should apply patches: {}",
        text_of(&res)
    );
    assert_ne!(fs::read_to_string(&vuln).expect("read file"), original);

    let _ = fs::remove_dir_all(workspace.parent().unwrap());
}

#[tokio::test]
async fn test_auxiliary_paths_are_confined() {
    let (workspace, outside) = setup("aux");
    fs::write(workspace.join("app.py"), "def handler():\n    return 1\n").expect("write source");
    let baseline = outside.join("baseline.json");
    let sarif = outside.join("report.sarif");
    fs::write(&baseline, "{}").expect("write baseline");
    fs::write(&sarif, "{}").expect("write sarif");

    let facade = AegixEngineFacade::with_workspace(&workspace).expect("valid workspace");

    let scan_args = json!({
        "path": ".",
        "baseline": baseline.to_string_lossy()
    })
    .as_object()
    .cloned();
    let res = facade
        .call_tool("aegix_scan", scan_args)
        .await
        .expect("tool call returns Ok");
    assert!(res.is_error, "baseline outside workspace must be rejected");
    assert!(text_of(&res).contains("outside the MCP workspace"));

    let report_args = json!({
        "path": ".",
        "sarif_path": sarif.to_string_lossy()
    })
    .as_object()
    .cloned();
    let res = facade
        .call_tool("aegix_report", report_args)
        .await
        .expect("tool call returns Ok");
    assert!(res.is_error, "SARIF outside workspace must be rejected");
    assert!(text_of(&res).contains("outside the MCP workspace"));

    let _ = fs::remove_dir_all(workspace.parent().unwrap());
}

#[tokio::test]
async fn test_dist_manifest_is_confined() {
    let (workspace, outside) = setup("dist");
    let manifest = outside.join("release-manifest.json");
    fs::write(&manifest, "{}").expect("write manifest");

    let facade = AegixEngineFacade::with_workspace(&workspace).expect("valid workspace");
    let args = json!({
        "action": "verify",
        "manifest_path": manifest.to_string_lossy()
    })
    .as_object()
    .cloned();
    let res = facade
        .call_tool("aegix_dist", args)
        .await
        .expect("tool call returns Ok");

    assert!(res.is_error, "manifest outside workspace must be rejected");
    assert!(text_of(&res).contains("outside the MCP workspace"));

    let _ = fs::remove_dir_all(workspace.parent().unwrap());
}

#[test]
fn test_filesystem_root_workspace_is_rejected() {
    assert!(
        AegixEngineFacade::with_workspace("/").is_err(),
        "the filesystem root must never be accepted as an MCP workspace"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn test_fix_rejects_generated_test_symlink_escape() {
    let (workspace, outside) = setup("fix_symlink");
    let vuln = workspace.join("vuln.py");
    let original = "import sqlite3\n\ndef get_user(db, user_id):\n    return db.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n";
    fs::write(&vuln, original).expect("write vulnerable file");
    std::os::unix::fs::symlink(&outside, workspace.join("tests")).expect("create tests symlink");

    let facade = AegixEngineFacade::with_workspace(&workspace)
        .expect("valid workspace")
        .with_read_only(false);
    let args = json!({
        "path": "vuln.py",
        "auto_apply": true,
        "generate_tests": true
    })
    .as_object()
    .cloned();

    let res = facade
        .call_tool("aegix_fix", args)
        .await
        .expect("tool call returns Ok");

    assert!(
        res.is_error,
        "generated-test symlink escape must be rejected: {}",
        text_of(&res)
    );
    assert!(
        fs::read_dir(&outside)
            .expect("read outside directory")
            .next()
            .is_none(),
        "no generated test may be written outside the workspace"
    );

    let _ = fs::remove_dir_all(workspace.parent().unwrap());
}
