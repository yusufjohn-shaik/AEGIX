use crate::diff::{apply_patches_to_content, generate_unified_diff};
use crate::error::FixError;
use crate::models::{
    FixScanOptions, ParsedSourceFile, RemediationExecutionResult, RemediationPlan, SourceLanguage,
    SurgicalPatch,
};
use crate::parser::MultiLanguageAstParser;
use crate::synthesizer::DefaultPatchSynthesizer;
use crate::taint::DefaultTaintAnalyzer;
use crate::test_gen::DefaultTestGenerator;
use crate::traits::{AstParser, PatchSynthesizer, RemediationEngine, TaintAnalyzer, TestGenerator};
use aegix_core::sarif::SarifLog;
use aegix_core::{read_to_string_bounded, write_file_within, DEFAULT_MAX_FILE_BYTES};
use aegix_sast::context::ScanContext;
use aegix_sast::walker::collect_source_files;
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct FixEngine {
    parser: Box<dyn AstParser>,
    taint_analyzer: Box<dyn TaintAnalyzer>,
    synthesizer: Box<dyn PatchSynthesizer>,
    test_generator: Box<dyn TestGenerator>,
}

impl Default for FixEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FixEngine {
    pub fn new() -> Self {
        Self {
            parser: Box::new(MultiLanguageAstParser::new()),
            taint_analyzer: Box::new(DefaultTaintAnalyzer::new()),
            synthesizer: Box::new(DefaultPatchSynthesizer::new()),
            test_generator: Box::new(DefaultTestGenerator::new()),
        }
    }

    pub fn with_components(
        parser: Box<dyn AstParser>,
        taint_analyzer: Box<dyn TaintAnalyzer>,
        synthesizer: Box<dyn PatchSynthesizer>,
        test_generator: Box<dyn TestGenerator>,
    ) -> Self {
        Self {
            parser,
            taint_analyzer,
            synthesizer,
            test_generator,
        }
    }
}

#[async_trait]
impl RemediationEngine for FixEngine {
    async fn plan_path(
        &self,
        target: &Path,
        options: &FixScanOptions,
    ) -> Result<RemediationPlan, FixError> {
        let target_meta = std::fs::symlink_metadata(target)
            .map_err(|_| FixError::TargetNotFound(target.to_path_buf()))?;
        if target_meta.file_type().is_symlink() {
            return Err(FixError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to follow symlink target '{}'", target.display()),
            )));
        }

        let mut all_patches = Vec::new();
        let mut all_diffs = Vec::new();
        let mut all_tests = Vec::new();
        let mut warnings = Vec::new();
        let mut considered_findings = 0usize;
        let mut unfixable_findings = 0usize;
        let mut detected_lang = SourceLanguage::Python;

        // If target is a single file, validate it explicitly: extension,
        // language override, and size must all be checkable up front.
        let files = if target_meta.file_type().is_file() {
            if options.language_override.is_none() {
                let ext = target.extension().and_then(|e| e.to_str()).unwrap_or("");
                if SourceLanguage::from_extension(ext).is_none() {
                    return Err(FixError::UnsupportedLanguage(ext.to_string()));
                }
            }
            vec![target.to_path_buf()]
        } else if target_meta.file_type().is_dir() {
            let scan_ctx = ScanContext::new(target.to_path_buf());
            collect_source_files(&scan_ctx)
        } else {
            return Err(FixError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "fix target '{}' is not a regular file or directory",
                    target.display()
                ),
            )));
        };

        for file_path in files {
            let ext = file_path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let lang = if let Some(opt_lang) = options.language_override {
                opt_lang
            } else if let Some(detected) = SourceLanguage::from_extension(ext) {
                detected
            } else {
                continue;
            };

            detected_lang = lang;

            let read_limit = if options.max_file_size > 0 {
                options.max_file_size
            } else {
                DEFAULT_MAX_FILE_BYTES
            };
            let content = match read_to_string_bounded(&file_path, read_limit) {
                Ok(content) => content,
                Err(err) => {
                    warnings.push(format!(
                        "File {} could not be read safely: {}",
                        file_path.display(),
                        err
                    ));
                    continue;
                }
            };

            let parsed: ParsedSourceFile = match self.parser.parse(&file_path, &content, lang) {
                Ok(p) => p,
                Err(e) => {
                    warnings.push(format!("Parse error in {}: {}", file_path.display(), e));
                    continue;
                }
            };

            let flows = match self.taint_analyzer.analyze(&parsed) {
                Ok(f) => f,
                Err(e) => {
                    warnings.push(format!("Taint error in {}: {}", file_path.display(), e));
                    continue;
                }
            };

            let mut file_patches = Vec::new();
            for flow in &flows {
                if flow.is_sanitized {
                    continue;
                }
                if let Some(rule_filters) = &options.rules_filter {
                    let rule_matches = match flow.sink_kind {
                        crate::models::TaintSinkKind::SqlExecution => {
                            rule_filters.contains(&"CG-SQLI-001".to_string())
                        }
                        crate::models::TaintSinkKind::CommandExecution => {
                            rule_filters.contains(&"CG-CMDI-001".to_string())
                        }
                        crate::models::TaintSinkKind::PathTraversal => {
                            rule_filters.contains(&"CG-PATH-001".to_string())
                        }
                        crate::models::TaintSinkKind::HardcodedSecret => {
                            rule_filters.contains(&"CG-SECR-001".to_string())
                        }
                    };
                    if !rule_matches {
                        continue;
                    }
                }

                considered_findings += 1;
                match self.synthesizer.synthesize(flow, &parsed)? {
                    Some(patch) => {
                        if options.generate_tests {
                            if let Ok(test) = self.test_generator.generate_test(&patch, lang) {
                                all_tests.push(test);
                            }
                        }
                        file_patches.push(patch);
                    }
                    None => {
                        unfixable_findings += 1;
                        warnings.push(format!(
                            "No safe remediation synthesized for {:?} at {}:{}",
                            flow.sink_kind,
                            file_path.display(),
                            flow.sink_line
                        ));
                    }
                }
            }

            if !file_patches.is_empty() {
                let lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
                let patch_count = file_patches.len();
                let mut patches_clone = file_patches.clone();
                match apply_patches_to_content(&lines, &mut patches_clone, lang) {
                    Ok(modified_content) => {
                        let diff = generate_unified_diff(&content, &modified_content, &file_path);
                        all_diffs.push(diff);
                        all_patches.extend(file_patches);
                    }
                    Err(e) => {
                        unfixable_findings += patch_count;
                        warnings.push(format!(
                            "Failed to generate diff for {}: {}",
                            file_path.display(),
                            e
                        ));
                    }
                }
            }
        }

        let total = all_patches.len();
        Ok(RemediationPlan {
            target_path: target.to_path_buf(),
            language: detected_lang,
            total_vulnerabilities_detected: considered_findings,
            remediated_count: total,
            unfixable_count: unfixable_findings,
            patches: all_patches,
            diffs: all_diffs,
            tests: all_tests,
            warnings,
        })
    }

    async fn plan_sarif(
        &self,
        target: &Path,
        sarif: &SarifLog,
        options: &FixScanOptions,
    ) -> Result<RemediationPlan, FixError> {
        let mut filtered_options = options.clone();
        let mut rules = Vec::new();
        for run in &sarif.runs {
            for result in &run.results {
                if !rules.contains(&result.rule_id) {
                    rules.push(result.rule_id.clone());
                }
            }
        }
        filtered_options.rules_filter = Some(rules);
        self.plan_path(target, &filtered_options).await
    }

    async fn apply_plan(
        &self,
        plan: &RemediationPlan,
    ) -> Result<RemediationExecutionResult, FixError> {
        let start = Instant::now();
        // Generated Rust tests live at the enclosing crate root, so the
        // containment check allows the target's ancestors while rejecting any
        // symlink that resolves outside that tree.
        let write_root = if plan.target_path.is_dir() {
            plan.target_path.clone()
        } else {
            plan.target_path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        };
        let mut applied_count = 0;
        let mut modified_files = Vec::new();
        let mut written_test_files = Vec::new();
        let mut failed_patches = Vec::new();

        // Group patches by file
        let mut patches_by_file: std::collections::HashMap<PathBuf, Vec<SurgicalPatch>> =
            std::collections::HashMap::new();
        for patch in &plan.patches {
            patches_by_file
                .entry(patch.file_path.clone())
                .or_default()
                .push(patch.clone());
        }

        for (file_path, mut patches) in patches_by_file {
            let content = match read_to_string_bounded(&file_path, DEFAULT_MAX_FILE_BYTES) {
                Ok(c) => c,
                Err(e) => {
                    failed_patches.push(format!("Read failure for {}: {}", file_path.display(), e));
                    continue;
                }
            };

            let lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
            match apply_patches_to_content(&lines, &mut patches, plan.language) {
                Ok(new_content) => {
                    if let Err(e) =
                        write_file_within(&write_root, &file_path, new_content.as_bytes())
                    {
                        failed_patches.push(format!(
                            "Write failure for {}: {}",
                            file_path.display(),
                            e
                        ));
                    } else {
                        applied_count += patches.len();
                        modified_files.push(file_path);
                    }
                }
                Err(e) => {
                    failed_patches.push(format!(
                        "Patch conflict in {}: {}",
                        file_path.display(),
                        e
                    ));
                }
            }
        }

        // Write generated tests if any. `write_file_within` refuses a symlink
        // that resolves outside the scan target and replaces a link at the
        // destination instead of writing through it.
        for test in &plan.tests {
            match write_file_within(&write_root, &test.test_file_path, test.test_code.as_bytes()) {
                Ok(()) => written_test_files.push(test.test_file_path.clone()),
                Err(e) => failed_patches.push(format!(
                    "Test write failure for {}: {}",
                    test.test_file_path.display(),
                    e
                )),
            }
        }

        Ok(RemediationExecutionResult {
            applied_patches: applied_count,
            modified_files,
            written_test_files,
            failed_patches,
            duration_ms: start.elapsed().as_millis() as u64,
        })
    }
}
