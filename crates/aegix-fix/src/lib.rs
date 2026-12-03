#![deny(unsafe_code)]

pub mod diff;
pub mod engine;
pub mod error;
pub mod models;
pub mod parser;
pub mod synthesizer;
pub mod taint;
pub mod test_gen;
pub mod traits;

pub use diff::{apply_patches_to_content, generate_unified_diff};
pub use engine::FixEngine;
pub use error::FixError;
pub use models::*;
pub use parser::MultiLanguageAstParser;
pub use synthesizer::DefaultPatchSynthesizer;
pub use taint::DefaultTaintAnalyzer;
pub use test_gen::DefaultTestGenerator;
pub use traits::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_language_detection() {
        assert_eq!(
            SourceLanguage::from_extension("py"),
            Some(SourceLanguage::Python)
        );
        assert_eq!(
            SourceLanguage::from_extension("js"),
            Some(SourceLanguage::JavaScript)
        );
        assert_eq!(
            SourceLanguage::from_extension("ts"),
            Some(SourceLanguage::TypeScript)
        );
        assert_eq!(
            SourceLanguage::from_extension("go"),
            Some(SourceLanguage::Go)
        );
        assert_eq!(
            SourceLanguage::from_extension("rs"),
            Some(SourceLanguage::Rust)
        );
        assert_eq!(SourceLanguage::from_extension("txt"), None);
    }

    #[test]
    fn test_sarif_fix_conversion() {
        let patch = SurgicalPatch {
            id: "fix-1".to_string(),
            rule_id: "CG-SQLI-001".to_string(),
            category: PatchCategory::SqlParameterization,
            file_path: PathBuf::from("src/db.py"),
            target_line_start: 10,
            target_line_end: 11,
            original_content: "cursor.execute(f'SELECT {id}')".to_string(),
            replacement_content: "cursor.execute('SELECT %s', (id,))".to_string(),
            required_imports: vec![],
            function_name: None,
            source_identifier: None,
            explanation: "Parameterize SQL query".to_string(),
            confidence: 0.95,
        };

        let sarif_fix = aegix_core::sarif::Fix::from(&patch);
        assert_eq!(sarif_fix.description.text, "Parameterize SQL query");
        assert_eq!(sarif_fix.artifact_changes.len(), 1);
        let change = &sarif_fix.artifact_changes[0];
        assert_eq!(change.artifact_location.uri, "src/db.py");
        assert_eq!(change.replacements.len(), 1);
        assert_eq!(change.replacements[0].deleted_region.start_line, 10);
    }

    #[test]
    fn test_python_ast_parsing_and_taint() {
        let code = r#"
import sqlite3
import os

API_KEY = "sk_live_94819a8f4c19284ba71e"

def get_user(user_id):
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    cursor.execute(query)

def ping_host(target):
    subprocess.run(f"ping -c 1 {target}", shell=True)
"#;
        let parser = MultiLanguageAstParser::new();
        let parsed = parser
            .parse(&PathBuf::from("app.py"), code, SourceLanguage::Python)
            .expect("parse python");

        assert_eq!(parsed.imports.len(), 2);
        assert_eq!(parsed.functions.len(), 2);
        assert_eq!(parsed.functions[0].name, "get_user");
        assert_eq!(parsed.functions[1].name, "ping_host");

        let analyzer = DefaultTaintAnalyzer::new();
        let flows = analyzer.analyze(&parsed).expect("analyze taint");

        assert!(flows.len() >= 3);
        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::HardcodedSecret));
        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::SqlExecution && !f.is_sanitized));
        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::CommandExecution && !f.is_sanitized));
    }

    #[test]
    fn test_javascript_ast_parsing_and_taint() {
        let code = r#"
const child_process = require('child_process');
const db = require('./db');

const STRIPE_SECRET = "sk_test_51Mz0FakeTokenSecret";

function runQuery(userId) {
    const q = `SELECT * FROM accounts WHERE id = '${userId}'`;
    db.query(q);
}

function executeCmd(cmd) {
    child_process.exec(`cat ${cmd}`);
}
"#;
        let parser = MultiLanguageAstParser::new();
        let parsed = parser
            .parse(&PathBuf::from("app.js"), code, SourceLanguage::JavaScript)
            .expect("parse js");

        assert_eq!(parsed.imports.len(), 2);
        assert_eq!(parsed.functions.len(), 2);

        let analyzer = DefaultTaintAnalyzer::new();
        let flows = analyzer.analyze(&parsed).expect("analyze taint");

        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::HardcodedSecret));
        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::SqlExecution));
        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::CommandExecution));
    }

    #[test]
    fn test_go_ast_parsing_and_taint() {
        let code = r#"
package main

import (
    "database/sql"
    "os/exec"
)

func HandleUser(userInput string) {
    query := "SELECT * FROM users WHERE name = " + userInput
    db.Query(query)
}

func ExecScript(scriptPath string) {
    exec.Command("sh", "-c", scriptPath)
}
"#;
        let parser = MultiLanguageAstParser::new();
        let parsed = parser
            .parse(&PathBuf::from("main.go"), code, SourceLanguage::Go)
            .expect("parse go");

        assert_eq!(parsed.imports.len(), 2);
        assert_eq!(parsed.functions.len(), 2);

        let analyzer = DefaultTaintAnalyzer::new();
        let flows = analyzer.analyze(&parsed).expect("analyze taint");

        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::SqlExecution));
        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::CommandExecution));
    }

    #[test]
    fn test_rust_ast_parsing_and_taint() {
        let code = r#"
use std::process::Command;
use std::fs::File;

pub fn read_file_untrusted(user_path: &str) {
    File::open(user_path).ok();
}

pub fn spawn_shell(cmd_arg: &str) {
    Command::new(cmd_arg);
}
"#;
        let parser = MultiLanguageAstParser::new();
        let parsed = parser
            .parse(&PathBuf::from("src/lib.rs"), code, SourceLanguage::Rust)
            .expect("parse rust");

        assert_eq!(parsed.imports.len(), 2);
        assert_eq!(parsed.functions.len(), 2);

        let analyzer = DefaultTaintAnalyzer::new();
        let flows = analyzer.analyze(&parsed).expect("analyze taint");

        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::PathTraversal));
        assert!(flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::CommandExecution));
    }

    #[test]
    fn test_surgical_patch_synthesis_and_application() {
        let code = r#"import sqlite3

API_KEY = "sk_live_94819a8f4c19284ba71e"

def run_query(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
"#;
        let parser = MultiLanguageAstParser::new();
        let parsed = parser
            .parse(&PathBuf::from("db.py"), code, SourceLanguage::Python)
            .expect("parse");

        let analyzer = DefaultTaintAnalyzer::new();
        let flows = analyzer.analyze(&parsed).expect("taint");

        let synthesizer = DefaultPatchSynthesizer::new();
        let mut patches = Vec::new();
        for flow in &flows {
            if let Some(patch) = synthesizer.synthesize(flow, &parsed).expect("synthesize") {
                patches.push(patch);
            }
        }

        assert_eq!(patches.len(), 2);

        // Apply patches bottom-to-top
        let lines: Vec<String> = code.lines().map(|s| s.to_string()).collect();
        let modified =
            apply_patches_to_content(&lines, &mut patches, SourceLanguage::Python).expect("apply");

        assert!(modified.contains("os.environ.get(\"API_KEY\""));
        assert!(modified.contains("WHERE id = ?\", (user_id,)"));

        // Generate unified diff
        let diff = generate_unified_diff(code, &modified, &PathBuf::from("db.py"));
        assert!(!diff.chunks.is_empty());
        assert!(diff.raw_diff.contains("--- a/db.py"));
        assert!(diff.raw_diff.contains("+++ b/db.py"));
        assert!(diff.raw_diff.contains("-API_KEY = "));
        assert!(diff.raw_diff.contains("+API_KEY = os.environ.get"));
    }

    #[tokio::test]
    async fn test_fix_engine_planning_and_test_generation() {
        let dir = std::env::temp_dir().join(format!("aegix_fix_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let py_file = dir.join("vulnerable.py");
        let code = r#"import sqlite3

API_KEY = "sk_live_1234567890abcdef"

def query_user(uid):
    cursor.execute(f"SELECT * FROM users WHERE id = '{uid}'")
"#;
        std::fs::write(&py_file, code).expect("write file");

        let engine = FixEngine::new();
        let options = FixScanOptions {
            generate_tests: true,
            ..Default::default()
        };

        let plan = engine.plan_path(&dir, &options).await.expect("plan path");

        assert_eq!(plan.total_vulnerabilities_detected, 2);
        assert_eq!(plan.patches.len(), 2);
        assert_eq!(plan.diffs.len(), 1);
        assert_eq!(plan.tests.len(), 2);

        assert!(plan.diffs[0].raw_diff.contains("--- a/"));
        assert!(plan.diffs[0].raw_diff.contains("+++ b/"));

        // Dry-run didn't modify file
        let read_back = std::fs::read_to_string(&py_file).expect("read");
        assert_eq!(read_back, code);

        // Now apply plan
        let result = engine.apply_plan(&plan).await.expect("apply plan");
        assert_eq!(result.applied_patches, 2);
        assert_eq!(result.modified_files.len(), 1);

        let modified_read_back = std::fs::read_to_string(&py_file).expect("read modified");
        assert!(modified_read_back.contains("os.environ.get(\"API_KEY\""));
        assert!(modified_read_back.contains("WHERE id = ?\", (uid,)"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn parse_source(path: &str, code: &str, language: SourceLanguage) -> ParsedSourceFile {
        MultiLanguageAstParser::new()
            .parse(&PathBuf::from(path), code, language)
            .expect("parse source")
    }

    fn flow(kind: TaintSinkKind, sink_line: usize, source: &str) -> TaintFlowPath {
        TaintFlowPath {
            source_kind: TaintSourceKind::HttpQueryParam,
            source_identifier: source.to_string(),
            source_line: 1,
            propagators: Vec::new(),
            sink_kind: kind,
            sink_call: String::new(),
            sink_line,
            is_sanitized: false,
            sanitizer_kind: None,
        }
    }

    #[test]
    fn test_h9_python_command_patch_uses_static_binary_and_argv() {
        let code = r#"import os

def ping(target):
    os.system("ping -c 1 " + target)
"#;
        let ast = parse_source("ping.py", code, SourceLanguage::Python);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"subprocess.run(["ping", "-c", "1", target], shell=False)"#
        );
        assert_eq!(patch.required_imports, vec!["subprocess".to_string()]);
        assert_eq!(patch.function_name.as_deref(), Some("ping"));
        assert_eq!(patch.source_identifier.as_deref(), Some("target"));
        assert!(!patch.replacement_content.contains("os.system"));
        assert!(!patch.replacement_content.contains("sh -c"));
    }

    #[test]
    fn test_h9_command_patch_refuses_attacker_chosen_binary() {
        let code = r#"import os

def run(user_cmd):
    os.system(user_cmd)
"#;
        let ast = parse_source("run.py", code, SourceLanguage::Python);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "user_cmd"),
            &ast,
        )
        .expect("synthesize");
        assert!(patch.is_none(), "tainted command must not become argv[0]");
    }

    #[test]
    fn test_h9_fstring_command_patch_removes_placeholder_literal() {
        let code = r#"import os

def ping(target):
    os.system(f"ping -c 1 {target}")
"#;
        let ast = parse_source("ping.py", code, SourceLanguage::Python);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"subprocess.run(["ping", "-c", "1", target], shell=False)"#
        );
        assert!(!patch.replacement_content.contains("{target}"));
    }

    #[test]
    fn test_h9_js_exec_patch_keeps_real_binary() {
        let code = r#"const child_process = require('child_process');
function run(cmd) {
    child_process.exec(`cat ${cmd}`);
}
"#;
        let ast = parse_source("run.js", code, SourceLanguage::JavaScript);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 3, "cmd"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"child_process.execFile("cat", [cmd]);"#
        );
        assert!(!patch.replacement_content.contains("${cmd}"));
        assert!(patch.required_imports.is_empty());
    }

    #[test]
    fn test_h9_js_exec_patch_refuses_dynamic_binary() {
        let code = r#"function run(cmd) {
    child_process.exec(cmd);
}
"#;
        let ast = parse_source("run.js", code, SourceLanguage::JavaScript);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 2, "cmd"),
            &ast,
        )
        .expect("synthesize");
        assert!(patch.is_none());
    }

    #[test]
    fn test_h9_go_shell_wrapper_is_not_rewritten_to_attacker_binary() {
        let code = r#"package main

import "os/exec"

func run(script string) {
    exec.Command("sh", "-c", script)
}
"#;
        let ast = parse_source("main.go", code, SourceLanguage::Go);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 6, "script"),
            &ast,
        )
        .expect("synthesize");
        assert!(patch.is_none());
    }

    #[test]
    fn test_h9_go_static_binary_uses_argv() {
        let code = r#"package main

import "os/exec"

func ping(target string) {
    exec.Command("ping", target)
}
"#;
        let ast = parse_source("main.go", code, SourceLanguage::Go);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 6, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"exec.Command("ping", target)"#
        );
        assert!(patch.required_imports.is_empty());
    }

    #[test]
    fn test_h9_sql_patch_uses_driver_placeholder_and_real_query() {
        let code = r#"import psycopg2

def lookup(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
"#;
        let ast = parse_source("db.py", code, SourceLanguage::Python);
        let patch = synthesizer::sql::synthesize_sql_patch(
            &flow(TaintSinkKind::SqlExecution, 4, "user_id"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))"#
        );
        assert!(patch.required_imports.is_empty());
        assert_eq!(patch.function_name.as_deref(), Some("lookup"));
    }

    #[test]
    fn test_h9_sql_patch_refuses_unknown_query() {
        let code = r#"def lookup(query):
    cursor.execute(query)
"#;
        let ast = parse_source("db.py", code, SourceLanguage::Python);
        let patch = synthesizer::sql::synthesize_sql_patch(
            &flow(TaintSinkKind::SqlExecution, 2, "query"),
            &ast,
        )
        .expect("synthesize");
        assert!(patch.is_none(), "cannot invent a replacement SQL query");
    }

    #[test]
    fn test_h9_js_sql_patch_preserves_query_shape() {
        let code = r#"function lookup(userId) {
    db.query(`SELECT * FROM accounts WHERE id = '${userId}'`);
}
"#;
        let ast = parse_source("db.js", code, SourceLanguage::JavaScript);
        let patch = synthesizer::sql::synthesize_sql_patch(
            &flow(TaintSinkKind::SqlExecution, 2, "userId"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"db.query("SELECT * FROM accounts WHERE id = ?", [userId]);"#
        );
        assert!(!patch.replacement_content.contains("${userId}"));
    }

    #[test]
    fn test_h9_generated_python_test_fails_closed_and_exercises_function() {
        let code = r#"import sqlite3

def lookup(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")
"#;
        let ast = parse_source("db.py", code, SourceLanguage::Python);
        let patch = synthesizer::sql::synthesize_sql_patch(
            &flow(TaintSinkKind::SqlExecution, 4, "user_id"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        let test = test_gen::python::generate_python_test(&patch).expect("test generation");
        assert!(test.test_code.contains("spec.loader.exec_module"));
        assert!(test.test_code.contains("pytest.fail"));
        assert!(test.test_code.contains("_assert_parameterized"));
        assert!(test.test_code.contains("SQL_CALLS"));
        assert!(test.test_code.contains("lookup"));
        assert!(test.test_code.contains("user_id"));
        assert!(!test.test_code.contains("except ImportError"));
        assert!(!test.test_code.contains("fixed_function = None"));
        assert!(!test.test_code.contains("Mimic the patched pattern"));
    }

    #[test]
    fn test_h9_import_injection_does_not_duplicate_existing_import() {
        let code = r#"import subprocess

def ping(target):
    os.system("ping " + target)
"#;
        let ast = parse_source("ping.py", code, SourceLanguage::Python);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");
        assert!(patch.required_imports.is_empty());

        let lines: Vec<String> = code.lines().map(|line| line.to_string()).collect();
        let mut patches = vec![patch];
        let modified =
            apply_patches_to_content(&lines, &mut patches, SourceLanguage::Python).expect("apply");
        assert_eq!(modified.matches("import subprocess").count(), 1);
    }

    #[test]
    fn test_h9_python_command_patch_preserves_assignment_and_kwargs() {
        let code = r#"import subprocess

def ping(target):
    result = subprocess.run("ping -c 1 " + target, shell=True, check=True)
    return result
"#;
        let ast = parse_source("ping.py", code, SourceLanguage::Python);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"result = subprocess.run(["ping", "-c", "1", target], shell=False, check=True)"#
        );
        assert!(!patch.replacement_content.contains("shell=True"));
    }

    #[test]
    fn test_h9_python_subprocess_alias_is_used() {
        let code = r#"import subprocess as sp
import os

def ping(target):
    os.system("ping " + target)
"#;
        let ast = parse_source("ping.py", code, SourceLanguage::Python);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 5, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"sp.run(["ping", target], shell=False)"#
        );
        assert!(patch.required_imports.is_empty());
    }

    #[test]
    fn test_h9_rust_command_patch_preserves_trailing_chain() {
        let code = r#"use std::process::Command;

fn run(target: &str) {
    Command::new("ping").arg("-c").arg("1").arg(target).spawn().unwrap();
}
"#;
        let ast = parse_source("run.rs", code, SourceLanguage::Rust);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content,
            "    std::process::Command::new(\"ping\")\n    .arg(\"-c\")\n    .arg(\"1\")\n    .arg(target).spawn().unwrap();"
        );
    }

    #[test]
    fn test_h9_rust_command_patch_refuses_interleaved_method_chain() {
        let code = r#"use std::process::Command;

fn run(target: &str) {
    Command::new("ping").env("LANG", "C").arg(target);
}
"#;
        let ast = parse_source("run.rs", code, SourceLanguage::Rust);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "target"),
            &ast,
        )
        .expect("synthesize");
        assert!(
            patch.is_none(),
            "dropping a non-.arg builder call would silently change behavior"
        );
    }

    #[test]
    fn test_h9_sql_patch_preserves_return_and_concatenated_query() {
        let code = r#"import sqlite3

def lookup(user_id):
    return db.execute("SELECT * FROM users WHERE id = '" + user_id + "'")
"#;
        let ast = parse_source("db.py", code, SourceLanguage::Python);
        let patch = synthesizer::sql::synthesize_sql_patch(
            &flow(TaintSinkKind::SqlExecution, 4, "user_id"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"return db.execute("SELECT * FROM users WHERE id = ?", (user_id,))"#
        );
    }

    #[test]
    fn test_h9_sql_patch_refuses_multiple_tainted_placeholders() {
        let code = r#"import sqlite3

def lookup(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}' OR owner = '{user_id}'")
"#;
        let ast = parse_source("db.py", code, SourceLanguage::Python);
        let patch = synthesizer::sql::synthesize_sql_patch(
            &flow(TaintSinkKind::SqlExecution, 4, "user_id"),
            &ast,
        )
        .expect("synthesize");
        assert!(
            patch.is_none(),
            "one bound value cannot replace multiple SQL placeholders"
        );
    }

    #[test]
    fn test_h9_js_named_import_requests_namespace_binding() {
        let code = r#"import { exec } from 'child_process';

function run(cmd) {
    exec(`cat ${cmd}`);
}
"#;
        let ast = parse_source("run.js", code, SourceLanguage::JavaScript);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 4, "cmd"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");

        assert_eq!(
            patch.replacement_content.trim(),
            r#"child_process.execFile("cat", [cmd]);"#
        );
        assert_eq!(patch.required_imports, vec!["child_process".to_string()]);
    }

    #[test]
    fn test_h9_go_single_import_is_not_duplicated() {
        let code = r#"package main

import "os/exec"

func ping(target string) {
    exec.Command("ping", target)
}
"#;
        let ast = parse_source("main.go", code, SourceLanguage::Go);
        let patch = synthesizer::command::synthesize_command_patch(
            &flow(TaintSinkKind::CommandExecution, 6, "target"),
            &ast,
        )
        .expect("synthesize")
        .expect("patch");
        assert!(patch.required_imports.is_empty());

        let lines: Vec<String> = code.lines().map(|line| line.to_string()).collect();
        let mut patches = vec![patch];
        let modified =
            apply_patches_to_content(&lines, &mut patches, SourceLanguage::Go).expect("apply");
        assert_eq!(modified.matches("\"os/exec\"").count(), 1);
    }

    #[tokio::test]
    async fn test_h9_engine_reports_unfixable_instead_of_zero_findings() {
        let dir = std::env::temp_dir().join(format!(
            "aegix_fix_unfixable_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("run.py");
        let code = r#"import os

def run(user_cmd):
    os.system(user_cmd)
"#;
        std::fs::write(&file, code).expect("write");

        let engine = FixEngine::new();
        let plan = engine
            .plan_path(&dir, &FixScanOptions::default())
            .await
            .expect("plan");

        assert_eq!(plan.total_vulnerabilities_detected, 1);
        assert_eq!(plan.patches.len(), 0);
        assert_eq!(plan.unfixable_count, 1);
        assert!(plan
            .warnings
            .iter()
            .any(|warning| warning.contains("No safe remediation")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
