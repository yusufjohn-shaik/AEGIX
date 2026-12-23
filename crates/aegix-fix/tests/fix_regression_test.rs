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
