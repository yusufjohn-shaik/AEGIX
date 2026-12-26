//! Integration and regression tests for `aegix-fix`.

use aegix_fix::diff::apply_patches_to_content;
use aegix_fix::error::FixError;
use aegix_fix::models::{PatchCategory, SourceLanguage, SurgicalPatch};
use aegix_fix::taint::rules::PATH_TRAVERSAL_RULE;
use std::path::PathBuf;

#[test]
fn fix_python_path_traversal_sink_matches_bare_open() {
    assert!(PATH_TRAVERSAL_RULE.sink_indicators.contains(&"open"));
}

#[test]
fn fix_diff_rejects_stale_original_content_and_preserves_rust_inner_attrs() {
    let lines = vec![
        "#![deny(unsafe_code)]".to_string(),
        "//! module docs".to_string(),
        "fn main() { let x = 1; }".to_string(),
    ];
    let mut stale = vec![SurgicalPatch {
        id: "p1".to_string(),
        rule_id: "CG-SQLI-001".to_string(),
        category: PatchCategory::SqlParameterization,
        file_path: PathBuf::from("src/main.rs"),
        target_line_start: 3,
        target_line_end: 3,
        original_content: "fn main() { let x = 999; }".to_string(),
        replacement_content: "fn main() { let x = 2; }".to_string(),
        required_imports: vec![],
        function_name: None,
        source_identifier: None,
        explanation: "test".to_string(),
        confidence: 0.9,
    }];
    assert!(matches!(
        apply_patches_to_content(&lines, &mut stale, SourceLanguage::Rust),
        Err(FixError::PatchConflict { .. })
    ));

    let mut valid = vec![SurgicalPatch {
        id: "p2".to_string(),
        rule_id: "CG-PATH-001".to_string(),
        category: PatchCategory::PathContainmentGuard,
        file_path: PathBuf::from("src/main.rs"),
        target_line_start: 3,
        target_line_end: 3,
        original_content: "fn main() { let x = 1; }".to_string(),
        replacement_content: "fn main() { let x = 2; }".to_string(),
        required_imports: vec!["std::path::Path".to_string()],
        function_name: None,
        source_identifier: None,
        explanation: "test".to_string(),
        confidence: 0.9,
    }];
    let patched = apply_patches_to_content(&lines, &mut valid, SourceLanguage::Rust).unwrap();
    let patched_lines: Vec<&str> = patched.lines().collect();
    assert_eq!(patched_lines[0], "#![deny(unsafe_code)]");
    assert_eq!(patched_lines[1], "//! module docs");
    assert_eq!(patched_lines[2], "use std::path::Path;");
}

#[test]
fn fix_python_parser_handles_line_offset_and_multibyte_utf8() {
    use aegix_fix::parser::python::parse_python;
    use std::path::Path;

    let src = "\n\n\n\n\ndef fetch(cursor, user_id):\n    label = \"café \\\"quoted\\\"\"\n    cursor.execute(\"SELECT * FROM t WHERE id = '\" + user_id + \"'\")\n    return label\n";
    let ast = parse_python(Path::new("app.py"), src).expect("UTF-8 Python parses cleanly");
    assert_eq!(ast.functions.len(), 1);
    let func = &ast.functions[0];
    assert_eq!(func.name, "fetch");
    assert_eq!(func.start_line, 6);
    assert!(
        func.end_line >= 8,
        "function must not terminate early on line 7 (end_line={})",
        func.end_line
    );
    assert_eq!(func.calls.len(), 1, "cursor.execute call must be captured");
}

#[test]
fn fix_taint_uses_identifier_boundaries_and_per_sink_sanitizers() {
    use aegix_fix::models::TaintSinkKind;
    use aegix_fix::parser::python::parse_python;
    use aegix_fix::taint::tracker::DefaultTaintAnalyzer;
    use aegix_fix::traits::TaintAnalyzer;
    use std::path::Path;

    let src = r#"
def handler(id):
    valid = check(width)
    safe_cmd = shlex.quote(id)
    cursor.execute("SELECT * FROM users WHERE name = '" + safe_cmd + "'")
    open(valid)
"#;
    let ast = parse_python(Path::new("handler.py"), src).unwrap();
    let flows = DefaultTaintAnalyzer::new().analyze(&ast).unwrap();
    assert!(
        flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::SqlExecution),
        "shlex.quote must NOT suppress SQL taint: {flows:?}"
    );
    assert!(
        !flows
            .iter()
            .any(|f| f.sink_kind == TaintSinkKind::PathTraversal),
        "param 'id' must NOT taint 'valid' via substring match: {flows:?}"
    );
}

#[test]
fn fix_secret_scan_ignores_labels_and_catches_real_literals() {
    use aegix_fix::models::TaintSinkKind;
    use aegix_fix::parser::python::parse_python;
    use aegix_fix::taint::tracker::DefaultTaintAnalyzer;
    use aegix_fix::traits::TaintAnalyzer;
    use std::path::Path;

    let src = r#"
PASSWORD_LABEL = "Enter your password"
TOKEN_HEADER = "Authorization"
DB_PASSWORD = "supersecretpassword99"
let mut admin_password = "rustsecretvalue99";
"#;
    let ast = parse_python(Path::new("cfg.py"), src).unwrap();
    let secret_flows: Vec<_> = DefaultTaintAnalyzer::new()
        .analyze(&ast)
        .unwrap()
        .into_iter()
        .filter(|f| f.sink_kind == TaintSinkKind::HardcodedSecret)
        .collect();
    assert_eq!(secret_flows.len(), 2, "got: {secret_flows:?}");
    assert_eq!(secret_flows[0].source_identifier, "DB_PASSWORD");
    assert_eq!(secret_flows[1].source_identifier, "let mut admin_password");
}
