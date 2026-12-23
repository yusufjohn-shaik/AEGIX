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

//! In-process Static Application Security Testing (SAST) rule execution engine.

use crate::context::ScanContext;
use crate::rules::{default_rules, SastRule, SeverityThreshold};
use crate::traits::SastAnalyzer;
use crate::walker::{collect_source_files_strict, is_supported_source};
use aegix_core::{read_to_string_bounded, AegixError, SarifResult, SuppressionMap};
use async_trait::async_trait;
use std::fs;

/// High-performance in-process SAST rule evaluation engine.
#[derive(Clone, Debug)]
pub struct NativeRuleEngine {
    rules: Vec<SastRule>,
}

impl Default for NativeRuleEngine {
    fn default() -> Self {
        Self {
            rules: default_rules(),
        }
    }
}

impl NativeRuleEngine {
    /// Create a new engine initialized with specific rules.
    pub fn new(rules: Vec<SastRule>) -> Self {
        Self { rules }
    }

    /// Access the registered rule suite.
    pub fn rules(&self) -> &[SastRule] {
        &self.rules
    }

    /// Scan string content of a file against all registered rules.
    ///
    /// Matching is line-scoped. Running a rule over the whole file lets a
    /// `SELECT` on one line and a `+` on another line combine into a false
    /// positive, so each line is evaluated independently. Built-in rules are
    /// single-line patterns; a future multi-line rule needs its own scanner.
    pub fn scan_file_content(&self, file_path: &str, content: &str) -> Vec<SarifResult> {
        let mut results = Vec::new();
        let suppressions = SuppressionMap::parse(content);

        for rule in &self.rules {
            for (line_index, line) in content.lines().enumerate() {
                let start_line = line_index + 1;
                for mat in rule.pattern.find_iter(line) {
                    let start_col = mat.start() + 1;
                    let end_col = mat.end() + 1;

                    // Skip relative module imports (e.g. `import x from '../utils'` or `require('../foo')`)
                    // so CG-PATH-001 does not flood JS/TS codebases with false positives.
                    if rule.id == "CG-PATH-001" && is_relative_import_line(line) {
                        continue;
                    }

                    // Skip if suppressed via inline comment directive
                    if suppressions.is_suppressed(start_line, &rule.id) {
                        continue;
                    }

                    let mut result = SarifResult::new(&rule.id, rule.severity, &rule.message);
                    result.add_location(
                        file_path,
                        start_line,
                        Some(start_col),
                        Some(start_line),
                        Some(end_col),
                    );

                    let mut props = serde_json::Map::new();
                    props.insert("cwe".to_string(), serde_json::json!(rule.cwe));
                    props.insert("cwes".to_string(), serde_json::json!([rule.cwe]));
                    props.insert("ruleName".to_string(), serde_json::json!(rule.name));
                    props.insert("helpUri".to_string(), serde_json::json!(rule.help_uri));
                    result.properties = Some(serde_json::Value::Object(props));
                    result.set_confidence(rule.confidence);

                    // Compute deterministic fingerprint based on rule_id and logical location
                    result.compute_deterministic_fingerprint();

                    results.push(result);
                }
            }
        }

        results
    }
}

impl NativeRuleEngine {
    /// Validate an explicit scan target before discovery.
    ///
    /// Direct file targets previously bypassed extension and size checks and
    /// could be symlinks pointing outside the workspace. Rejecting them here
    /// keeps `collect_source_files` infallible without hiding invalid targets.
    fn validate_scan_target(ctx: &ScanContext) -> Result<(), AegixError> {
        let target = &ctx.target_path;
        let meta = fs::symlink_metadata(target).map_err(|err| {
            AegixError::Validation(format!(
                "cannot access scan target '{}': {}",
                target.display(),
                err
            ))
        })?;

        let file_type = meta.file_type();
        if file_type.is_symlink() {
            return Err(AegixError::Validation(format!(
                "refusing to scan symlink target '{}'",
                target.display()
            )));
        }

        if file_type.is_file() {
            if !is_supported_source(target, &ctx.allowed_extensions) {
                return Err(AegixError::Validation(format!(
                    "unsupported source extension for target '{}'",
                    target.display()
                )));
            }
            if meta.len() > ctx.max_file_size_bytes {
                return Err(AegixError::Validation(format!(
                    "target '{}' is {} bytes, exceeding the {} byte limit",
                    target.display(),
                    meta.len(),
                    ctx.max_file_size_bytes
                )));
            }
        } else if !file_type.is_dir() {
            return Err(AegixError::Validation(format!(
                "scan target '{}' is not a regular file or directory",
                target.display()
            )));
        }

        Ok(())
    }
}

#[async_trait]
impl SastAnalyzer for NativeRuleEngine {
    fn name(&self) -> &str {
        "aegix-native-sast"
    }

    async fn analyze(&self, ctx: &ScanContext) -> Result<Vec<SarifResult>, AegixError> {
        Self::validate_scan_target(ctx)?;

        let source_files = collect_source_files_strict(ctx)?;
        let mut all_results = Vec::new();
        let mut unreadable: Vec<String> = Vec::new();

        for file_path in source_files {
            let path_str = file_path.to_string_lossy().to_string();
            match read_to_string_bounded(&file_path, ctx.max_file_size_bytes) {
                Ok(content) => {
                    let mut file_findings = self.scan_file_content(&path_str, &content);
                    all_results.append(&mut file_findings);
                }
                Err(err) => {
                    tracing::warn!(
                        path = %path_str,
                        error = %err,
                        "Source file could not be read"
                    );
                    unreadable.push(format!("{}: {}", path_str, err));
                }
            }
        }

        if !unreadable.is_empty() {
            // A skipped file is a coverage hole. Fail closed so a scan never
            // reports "clean" while silently omitting source.
            let shown: Vec<&str> = unreadable.iter().take(5).map(String::as_str).collect();
            return Err(AegixError::Validation(format!(
                "failed to read {} source file(s): {}",
                unreadable.len(),
                shown.join("; ")
            )));
        }

        // Apply minimum severity filtering if specified in context
        if let Some(ref min_sev) = ctx.min_severity {
            if let Some(threshold) = SeverityThreshold::parse(min_sev) {
                all_results.retain(|res| threshold.matches(&res.level));
            }
        }

        Ok(all_results)
    }
}

/// True for JS/TS/Rust/C module import/include lines using relative parent paths.
fn is_relative_import_line(line: &str) -> bool {
    let t = line.trim_start();
    (t.starts_with("import ") && t.contains("from"))
        || t.starts_with("export ") && t.contains("from")
        || t.contains("require(\"../")
        || t.contains("require('../")
        || t.contains("include \"../")
        || t.starts_with("from ..")
}
