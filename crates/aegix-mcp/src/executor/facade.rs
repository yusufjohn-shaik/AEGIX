//! In-process facade bridging Aegix security scanning engines to MCP tools.

#![deny(unsafe_code)]

use crate::error::McpError;
use crate::executor::schemas::get_tool_catalog;
use crate::protocol::{CallToolResult, Tool};
use crate::traits::ToolExecutor;
use aegix_api::{ApiConfig, ApiEngine, ApiScanner};
use aegix_cloud::{CloudEngine, CloudScanner};
use aegix_container::{ContainerAuditReport, ContainerEngine, ContainerScanner};
use aegix_core::baseline::AegixBaseline;
use aegix_core::read_to_string_bounded;
use aegix_core::sanitize_markdown_cell;
use aegix_core::sarif::{SarifLevel, SarifLog, SarifResult};
use aegix_dast::{DastEngine, DastScanner, DastTarget};
use aegix_dist::{
    DefaultManifestEngine, DefaultPackageGenerator, PackageGenerator, PackageMetadata,
    ReleaseManifest, ReleaseVerifier, TargetTriple,
};
use aegix_fix::{FixEngine, FixScanOptions, PatchCategory, RemediationEngine, RemediationPlan};
use aegix_graph::{
    AttackGraph, ChokePointAnalyzer, GraphCorrelator, GraphExporter, JsonExporter, MermaidExporter,
    PathFinder, SarifExporter, StandardChokePointAnalyzer, StandardGraphCorrelator,
    StandardPathFinder, StandardTelemetryIngester, TelemetryIngester, TerminalExporter,
};
use aegix_iac::traits::IacScanner;
use aegix_iac::IacEngine;
use aegix_mobile::traits::MobileScanner;
use aegix_mobile::MobileEngine;
use aegix_net::{NetworkEngine, NetworkScanner, ScopeGate};
use aegix_pipeline::traits::PipelineScanner;
use aegix_pipeline::PipelineEngine;
use aegix_risk::{
    JsonExporter as RiskJsonExporter, RiskEngine, RiskExporter, RiskPrioritizer, RiskScanOptions,
    TerminalExporter as RiskTerminalExporter,
};
use aegix_sast::{NativeRuleEngine, SastAnalyzer, ScanContext};
use aegix_sca::{ScaAnalyzer, ScaEngine};
use aegix_secret::{SecretEngine, SecretScanner};
use aegix_threat::traits::ThreatScanner;
use aegix_threat::{MitreMatrixDomain, ThreatEngine, ThreatReportFormatter};
use aegix_ui::{
    DashboardRenderer, DefaultHtmlReportGenerator, DefaultMetricsAggregator,
    DefaultTerminalDashboard, ReportAggregator, ReportGenerator,
};
use async_trait::async_trait;
use std::path::{Component, Path, PathBuf};

/// Default finding limit to protect LLM context windows.
pub const DEFAULT_FINDINGS_LIMIT: usize = 50;

/// Hard ceiling on finding/path counts returned in a single MCP response.
pub const MAX_FINDINGS_LIMIT: usize = 500;

/// Hard ceiling on attack-path traversal depth accepted through MCP tools.
pub const MAX_GRAPH_DEPTH: usize = 32;

fn shared_secret_engine() -> &'static SecretEngine {
    static ENGINE: std::sync::OnceLock<SecretEngine> = std::sync::OnceLock::new();
    ENGINE.get_or_init(SecretEngine::default)
}

/// Redact credential patterns from text before sending it into LLM context.
fn redact_secrets_for_mcp(text: &str) -> String {
    shared_secret_engine().redact_text(text)
}

/// Strip ANSI escape sequences and control characters while keeping `\n` and `\t`.
fn strip_control_preserving_layout(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Return a backtick fence strictly longer than any backtick run in `content`.
fn markdown_fence_for(content: &str) -> String {
    let mut max_run = 0usize;
    let mut current = 0usize;
    for ch in content.chars() {
        if ch == '`' {
            current += 1;
            if current > max_run {
                max_run = current;
            }
        } else {
            current = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

/// Sanitize and redact a unified diff before embedding it in a Markdown fence.
fn redact_diff_for_mcp(raw_diff: &str, secret_lines: &std::collections::HashSet<&str>) -> String {
    let mut sanitized = String::with_capacity(raw_diff.len());
    for line in raw_diff.lines() {
        let cleaned_line = if let Some(removed) = line.strip_prefix('-') {
            if !line.starts_with("---") && secret_lines.contains(removed.trim()) {
                "-<redacted hardcoded secret line>".to_string()
            } else {
                redact_secrets_for_mcp(line)
            }
        } else {
            redact_secrets_for_mcp(line)
        };
        let stripped = strip_control_preserving_layout(&cleaned_line);
        sanitized.push_str(&stripped);
        sanitized.push('\n');
    }
    sanitized.trim_end().to_string()
}

/// Hard ceiling for SARIF and manifest files accepted through MCP tools.
pub const MAX_MCP_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Aegix in-process multi-engine facade executing MCP tool calls.
///
/// Every path argument is confined to `workspace_root`, and filesystem writes
/// are disabled unless the facade is explicitly constructed as writable.
#[derive(Clone)]
pub struct AegixEngineFacade {
    workspace_root: PathBuf,
    read_only: bool,
}

impl Default for AegixEngineFacade {
    fn default() -> Self {
        Self::new()
    }
}

impl AegixEngineFacade {
    /// Constructs a read-only facade confined to the current working directory.
    pub fn new() -> Self {
        let workspace_root = std::env::current_dir()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            workspace_root,
            read_only: true,
        }
    }

    /// Constructs a read-only facade confined to an explicit workspace root.
    pub fn with_workspace(root: impl AsRef<Path>) -> Result<Self, McpError> {
        let root = root.as_ref();
        let workspace_root = root.canonicalize().map_err(|e| {
            McpError::WorkspaceViolation(format!(
                "Workspace root '{}' cannot be resolved: {e}",
                root.display()
            ))
        })?;

        if !workspace_root.is_dir() {
            return Err(McpError::WorkspaceViolation(format!(
                "Workspace root '{}' is not a directory",
                workspace_root.display()
            )));
        }

        if workspace_root.parent().is_none() {
            return Err(McpError::WorkspaceViolation(
                "Refusing to use the filesystem root as the MCP workspace. Choose a project directory."
                    .to_string(),
            ));
        }

        Ok(Self {
            workspace_root,
            read_only: true,
        })
    }

    /// Enables or disables filesystem writes for remediation tools.
    #[must_use]
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Canonical workspace root that every tool path must stay within.
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Whether patch application is disabled.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Extract an optional integer limit argument, clamped to `[1, MAX_FINDINGS_LIMIT]`.
    fn extract_limit(args: &Option<serde_json::Map<String, serde_json::Value>>) -> usize {
        args.as_ref()
            .and_then(|m| m.get("limit"))
            .and_then(|v| v.as_u64())
            .map(|u| (u as usize).clamp(1, MAX_FINDINGS_LIMIT))
            .unwrap_or(DEFAULT_FINDINGS_LIMIT)
    }

    /// Resolve a user-supplied path and enforce workspace confinement.
    fn resolve_workspace_path(&self, raw: &str, label: &str) -> Result<PathBuf, CallToolResult> {
        let candidate = PathBuf::from(raw);
        let joined = if candidate.is_absolute() {
            candidate
        } else {
            self.workspace_root.join(&candidate)
        };

        let canonical = joined.canonicalize().map_err(|e| {
            CallToolResult::failure(format!(
                "Target {label} '{}' does not exist or cannot be resolved: {e}",
                raw
            ))
        })?;

        if !canonical.starts_with(&self.workspace_root) {
            return Err(CallToolResult::failure(format!(
                "Access denied: {label} '{}' resolves outside the MCP workspace '{}'. Restart the server with --workspace to authorize a different root.",
                raw,
                self.workspace_root.display()
            )));
        }

        Ok(canonical)
    }

    /// Extract a required string path argument confined to the workspace.
    fn extract_path(
        &self,
        args: &Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<PathBuf, CallToolResult> {
        let path_str = args
            .as_ref()
            .and_then(|m| m.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or(".");
        self.resolve_workspace_path(path_str, "path")
    }

    /// Extract an optional path argument confined to the workspace.
    fn extract_optional_path(
        &self,
        args: &Option<serde_json::Map<String, serde_json::Value>>,
        key: &str,
        label: &str,
    ) -> Result<Option<PathBuf>, CallToolResult> {
        match args
            .as_ref()
            .and_then(|m| m.get(key))
            .and_then(|v| v.as_str())
        {
            Some(raw) => self.resolve_workspace_path(raw, label).map(Some),
            None => Ok(None),
        }
    }

    /// Reject paths that traverse a symlink inside the workspace.
    ///
    /// `Path::starts_with` is lexical and a symlinked directory such as
    /// `workspace/tests -> /outside` passes it. Walk the components instead,
    /// rejecting `..` and any existing symlink before a write follows it.
    fn reject_symlinked_components(&self, path: &Path, label: &str) -> Result<(), String> {
        let relative = path.strip_prefix(&self.workspace_root).map_err(|_| {
            format!(
                "Refusing remediation: {label} '{}' is outside the MCP workspace '{}'.",
                path.display(),
                self.workspace_root.display()
            )
        })?;

        let mut current = self.workspace_root.clone();
        for component in relative.components() {
            match component {
                Component::Normal(part) => {
                    current.push(part);
                    if let Ok(meta) = std::fs::symlink_metadata(&current) {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "Refusing remediation: {label} '{}' traverses symlink '{}'.",
                                path.display(),
                                current.display()
                            ));
                        }
                    }
                }
                Component::CurDir => {}
                _ => {
                    return Err(format!(
                        "Refusing remediation: {label} '{}' contains a non-normal path component.",
                        path.display()
                    ));
                }
            }
        }

        Ok(())
    }

    /// Refuse remediation plans whose read or write targets escape the workspace.
    fn validate_remediation_plan(&self, plan: &RemediationPlan) -> Result<(), String> {
        for patch in &plan.patches {
            let canonical = patch.file_path.canonicalize().map_err(|e| {
                format!(
                    "Refusing remediation: cannot resolve patch target '{}': {e}",
                    patch.file_path.display()
                )
            })?;
            if !canonical.starts_with(&self.workspace_root) {
                return Err(format!(
                    "Refusing remediation: patch target '{}' resolves outside the MCP workspace '{}'.",
                    patch.file_path.display(),
                    self.workspace_root.display()
                ));
            }
        }

        for test in &plan.tests {
            self.reject_symlinked_components(&test.test_file_path, "generated test path")?;
            let canonical_target = test.target_file.canonicalize().map_err(|e| {
                format!(
                    "Refusing remediation: cannot resolve generated-test target '{}': {e}",
                    test.target_file.display()
                )
            })?;
            if !canonical_target.starts_with(&self.workspace_root)
                || !test.test_file_path.starts_with(&self.workspace_root)
            {
                return Err(format!(
                    "Refusing remediation: generated test path '{}' escapes the MCP workspace '{}'.",
                    test.test_file_path.display(),
                    self.workspace_root.display()
                ));
            }
        }

        Ok(())
    }

    /// Format a collection of SarifResults into structured Markdown telemetry.
    /// Sanitize untrusted text before embedding it in a Markdown report.
    fn sanitize_markdown(value: &str, max_chars: usize) -> String {
        aegix_core::sanitize_markdown_cell(value, max_chars)
    }

    fn format_sarif_results(
        results: &[SarifResult],
        target_path: &str,
        limit: usize,
        engine_failures: &[String],
    ) -> String {
        let total = results.len();
        let target = Self::sanitize_markdown(target_path, 300);

        if total == 0 && engine_failures.is_empty() {
            return format!(
                "✅ **No security vulnerabilities detected** in target: `{}`\n",
                target
            );
        }

        let mut out = String::new();

        if !engine_failures.is_empty() {
            out.push_str("### ⚠️ Aegix Scan Incomplete\n\n");
            out.push_str(&format!(
                "**{} engine(s) failed.** Findings below are partial; an empty findings list does **not** establish that the target is clean.\n\n",
                engine_failures.len()
            ));
            for failure in engine_failures.iter().take(10) {
                out.push_str(&format!("- {}\n", Self::sanitize_markdown(failure, 500)));
            }
            if engine_failures.len() > 10 {
                out.push_str(&format!(
                    "- …and {} more engine failure(s)\n",
                    engine_failures.len() - 10
                ));
            }
            out.push('\n');
        }

        if total == 0 {
            out.push_str(&format!(
                "### 🛡️ Aegix Scan Report (partial): `{}`\n\nNo findings were produced by the engines that completed.\n",
                target
            ));
            return out;
        }

        let errors = results
            .iter()
            .filter(|r| r.level == SarifLevel::Error)
            .count();
        let warnings = results
            .iter()
            .filter(|r| r.level == SarifLevel::Warning)
            .count();
        let notes = results
            .iter()
            .filter(|r| r.level == SarifLevel::Note || r.level == SarifLevel::None)
            .count();

        let header = if engine_failures.is_empty() {
            format!("### 🛡️ Aegix Scan Report: `{}`\n\n", target)
        } else {
            format!("### 🛡️ Aegix Scan Report (partial): `{}`\n\n", target)
        };
        out.push_str(&header);
        out.push_str(&format!(
            "**Total Findings:** {} (🔴 Errors: {}, 🟡 Warnings: {}, 🔵 Notes/Info: {})\n\n",
            total, errors, warnings, notes
        ));
        out.push_str("| # | Severity | Rule ID | Location | Message |\n");
        out.push_str("|---|----------|---------|----------|---------|\n");

        let slice = if results.len() > limit {
            &results[..limit]
        } else {
            results
        };

        for (idx, res) in slice.iter().enumerate() {
            let sev_tag = match res.level {
                SarifLevel::Error => "🔴 Error",
                SarifLevel::Warning => "🟡 Warning",
                SarifLevel::Note => "🔵 Note",
                SarifLevel::None => "⚪ Info",
            };

            let loc_str = res
                .locations
                .first()
                .and_then(|l| {
                    l.physical_location.as_ref().map(|p| {
                        if let Some(r) = &p.region {
                            format!("{}:{}", p.artifact_location.uri, r.start_line)
                        } else {
                            p.artifact_location.uri.clone()
                        }
                    })
                })
                .unwrap_or_else(|| "-".to_string());

            out.push_str(&format!(
                "| {} | {} | `{}` | `{}` | {} |\n",
                idx + 1,
                sev_tag,
                Self::sanitize_markdown(&res.rule_id, 200),
                Self::sanitize_markdown(&loc_str, 300),
                Self::sanitize_markdown(&res.message.text, 2000)
            ));
        }

        if total > limit {
            out.push_str(&format!(
                "\n*⚠️ Notice: Displaying first {} of {} findings to protect context window. Specify `\"limit\": {}` to view all.*",
                limit, total, total
            ));
        }

        out
    }

    /// Execute multi-engine scan across SAST, Secrets, SCA, IaC, Pipeline, Container.
    async fn run_aegix_scan(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&args);
        let path_str = path.to_string_lossy().to_string();
        let is_dir = path.is_dir();

        let mut all_findings = Vec::new();
        let mut engine_failures: Vec<String> = Vec::new();

        // 1. SAST
        let sast_engine = NativeRuleEngine::default();
        let ctx = ScanContext::new(&path);
        let mut sast_findings = Vec::new();
        match sast_engine.analyze(&ctx).await {
            Ok(findings) => sast_findings = findings,
            Err(err) => engine_failures.push(format!("SAST: {err}")),
        }

        // 2. Secrets
        let secret_engine = SecretEngine::default();
        let mut secret_findings = Vec::new();
        match secret_engine.scan_path(&path).await {
            Ok(raw_secrets) => secret_findings = secret_engine.to_sarif(&raw_secrets),
            Err(err) => engine_failures.push(format!("Secrets: {err}")),
        }

        // Deduplicate SAST's CG-SECR-001 against the dedicated secret engine
        // when both succeed on the same location, keeping the richer CG-SEC-* alert.
        if !secret_findings.is_empty() {
            let secret_locations: std::collections::HashSet<(String, usize)> = secret_findings
                .iter()
                .filter_map(|finding| {
                    let loc = finding.locations.first()?.physical_location.as_ref()?;
                    let line = loc.region.as_ref()?.start_line;
                    Some((loc.artifact_location.uri.clone(), line))
                })
                .collect();
            sast_findings.retain(|finding| {
                if finding.rule_id != "CG-SECR-001" {
                    return true;
                }
                let Some(loc) = finding
                    .locations
                    .first()
                    .and_then(|l| l.physical_location.as_ref())
                else {
                    return true;
                };
                let Some(line) = loc.region.as_ref().map(|r| r.start_line) else {
                    return true;
                };
                !secret_locations.contains(&(loc.artifact_location.uri.clone(), line))
            });
        }

        all_findings.extend(sast_findings);
        all_findings.extend(secret_findings);

        // 3. SCA (Dependencies) — only for lockfiles or directory trees.
        let sca_engine = ScaEngine::new();
        if is_dir || sca_engine.can_parse(&path) {
            match sca_engine.scan(&path).await {
                Ok(report) => {
                    let sarif = sca_engine.to_sarif_log(&report);
                    for run in sarif.runs {
                        all_findings.extend(run.results);
                    }
                }
                Err(err) => engine_failures.push(format!("SCA: {err}")),
            }
        }

        // 4. IaC (Kubernetes, Terraform)
        let iac_engine = IacEngine::new();
        let iac_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let iac_applicable = is_dir
            || path_str.ends_with(".tf.json")
            || matches!(iac_ext.as_str(), "yaml" | "yml" | "json" | "tf");
        if iac_applicable {
            match iac_engine.scan_file(&path).await {
                Ok(report) => {
                    let sarif = iac_engine.to_sarif(&report, &path, None);
                    for run in sarif.runs {
                        all_findings.extend(run.results);
                    }
                }
                Err(err) => engine_failures.push(format!("IaC: {err}")),
            }
        }

        // 5. CI/CD Pipelines
        let pipeline_engine = PipelineEngine::new();
        let pipeline_applicable = is_dir || matches!(iac_ext.as_str(), "yaml" | "yml" | "json");
        if pipeline_applicable {
            let pipe_res = if is_dir {
                pipeline_engine.scan_directory(&path).await
            } else {
                pipeline_engine.scan_file(&path, None).await
            };
            match pipe_res {
                Ok(report) => match pipeline_engine.to_sarif(&report) {
                    Ok(sarif) => {
                        for run in sarif.runs {
                            all_findings.extend(run.results);
                        }
                    }
                    Err(err) => engine_failures.push(format!("Pipeline SARIF: {err}")),
                },
                Err(err) => engine_failures.push(format!("Pipeline: {err}")),
            }
        }

        // 6. Mobile manifests
        let mobile_engine = MobileEngine::new(false);
        let mobile_applicable = is_dir || MobileEngine::is_candidate_path(&path);
        if mobile_applicable {
            let mob_res = if is_dir {
                mobile_engine.scan_directory(&path).await
            } else {
                mobile_engine.scan_file(&path).await
            };
            match mob_res {
                Ok(report) => match mobile_engine.to_sarif(&report) {
                    Ok(sarif) => {
                        for run in sarif.runs {
                            all_findings.extend(run.results);
                        }
                    }
                    Err(err) => engine_failures.push(format!("Mobile SARIF: {err}")),
                },
                Err(err) => engine_failures.push(format!("Mobile: {err}")),
            }
        }

        // 7. Containers (Dockerfiles)
        let container_engine = ContainerEngine::new();
        let container_applicable = is_dir
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(ContainerEngine::is_dockerfile);
        if container_applicable {
            match container_engine.scan_dockerfile(&path).await {
                Ok(df_findings) => {
                    let report = ContainerAuditReport {
                        dockerfile_findings: df_findings,
                        packages: Vec::new(),
                        warnings: Vec::new(),
                    };
                    all_findings.extend(container_engine.to_sarif(&report));
                }
                Err(err) => engine_failures.push(format!("Container: {err}")),
            }
        }

        // Apply baseline filtering if provided. A missing or invalid baseline
        // is a scan failure, not a silent no-op.
        let baseline_path = match self.extract_optional_path(&args, "baseline", "baseline") {
            Ok(p) => p,
            Err(fail) => return fail,
        };

        let mut suppressed = 0;
        if let Some(base_file) = baseline_path {
            match AegixBaseline::load_from_path(&base_file) {
                Ok(baseline) => suppressed = baseline.filter_results(&mut all_findings),
                Err(err) => engine_failures.push(format!("Baseline: {err}")),
            }
        }

        let mut text =
            Self::format_sarif_results(&all_findings, &path_str, limit, &engine_failures);
        if suppressed > 0 {
            text.push_str(&format!(
                "\n*🛡️ Baseline suppression: {} known finding(s) filtered out.*",
                suppressed
            ));
        }

        CallToolResult::success(text)
    }

    /// Execute SAST engine.
    async fn run_aegix_sast(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&args);
        let min_sev = args
            .as_ref()
            .and_then(|m| m.get("min_severity"))
            .and_then(|v| v.as_str());

        let sast_engine = NativeRuleEngine::default();
        let mut ctx = ScanContext::new(&path);
        if let Some(sev) = min_sev {
            ctx = ctx.with_min_severity(Some(sev.to_string()));
        }

        match sast_engine.analyze(&ctx).await {
            Ok(findings) => {
                let text =
                    Self::format_sarif_results(&findings, &path.to_string_lossy(), limit, &[]);
                CallToolResult::success(text)
            }
            Err(e) => CallToolResult::failure(format!("SAST analysis failed: {}", e)),
        }
    }

    /// Execute Secrets engine.
    async fn run_aegix_secrets(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&args);

        let secret_engine = SecretEngine::default();
        match secret_engine.scan_path(&path).await {
            Ok(raw_secrets) => {
                let findings = secret_engine.to_sarif(&raw_secrets);
                let text =
                    Self::format_sarif_results(&findings, &path.to_string_lossy(), limit, &[]);
                CallToolResult::success(text)
            }
            Err(e) => CallToolResult::failure(format!("Secret detection failed: {}", e)),
        }
    }

    /// Execute SCA engine.
    async fn run_aegix_sca(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&args);

        let sca_engine = ScaEngine::new();
        match sca_engine.scan(&path).await {
            Ok(report) => {
                let sarif = sca_engine.to_sarif_log(&report);
                let findings: Vec<SarifResult> =
                    sarif.runs.into_iter().flat_map(|r| r.results).collect();
                let text =
                    Self::format_sarif_results(&findings, &path.to_string_lossy(), limit, &[]);
                CallToolResult::success(text)
            }
            Err(e) => CallToolResult::failure(format!("SCA analysis failed: {}", e)),
        }
    }

    /// Execute IaC engine.
    async fn run_aegix_iac(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&args);

        let iac_engine = IacEngine::new();
        match iac_engine.scan_file(&path).await {
            Ok(report) => {
                let sarif = iac_engine.to_sarif(&report, &path, None);
                let findings: Vec<SarifResult> =
                    sarif.runs.into_iter().flat_map(|r| r.results).collect();
                let text =
                    Self::format_sarif_results(&findings, &path.to_string_lossy(), limit, &[]);
                CallToolResult::success(text)
            }
            Err(e) => CallToolResult::failure(format!("IaC analysis failed: {}", e)),
        }
    }

    /// Execute Pipeline engine.
    async fn run_aegix_pipeline(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&args);

        let mut pipeline_engine = PipelineEngine::new();
        if let Some(keyring_arg) = args
            .as_ref()
            .and_then(|m| m.get("trusted_keyring"))
            .and_then(|v| v.as_str())
        {
            let keyring_path = match self.resolve_workspace_path(keyring_arg, "trusted keyring") {
                Ok(path) => path,
                Err(fail) => return fail,
            };
            pipeline_engine = match pipeline_engine.with_trusted_keyring_file(&keyring_path) {
                Ok(engine) => engine,
                Err(e) => {
                    return CallToolResult::failure(format!(
                        "Failed to load trusted builder keyring: {}",
                        e
                    ))
                }
            };
        }

        let pipe_res = if path.is_dir() {
            pipeline_engine.scan_directory(&path).await
        } else {
            pipeline_engine.scan_file(&path, None).await
        };

        match pipe_res {
            Ok(report) => match pipeline_engine.to_sarif(&report) {
                Ok(sarif) => {
                    let findings: Vec<SarifResult> =
                        sarif.runs.into_iter().flat_map(|r| r.results).collect();
                    let text =
                        Self::format_sarif_results(&findings, &path.to_string_lossy(), limit, &[]);
                    CallToolResult::success(text)
                }
                Err(e) => {
                    CallToolResult::failure(format!("Pipeline SARIF conversion failed: {}", e))
                }
            },
            Err(e) => CallToolResult::failure(format!("Pipeline analysis failed: {}", e)),
        }
    }

    /// Execute Mobile engine.
    async fn run_aegix_mobile(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&args);
        let release = args
            .as_ref()
            .and_then(|m| m.get("release"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let mobile_engine = MobileEngine::new(release);
        let mob_res = if path.is_dir() {
            mobile_engine.scan_directory(&path).await
        } else {
            mobile_engine.scan_file(&path).await
        };

        match mob_res {
            Ok(report) => match mobile_engine.to_sarif(&report) {
                Ok(sarif) => {
                    let findings: Vec<SarifResult> =
                        sarif.runs.into_iter().flat_map(|r| r.results).collect();
                    let text =
                        Self::format_sarif_results(&findings, &path.to_string_lossy(), limit, &[]);
                    CallToolResult::success(text)
                }
                Err(e) => CallToolResult::failure(format!("Mobile SARIF conversion failed: {}", e)),
            },
            Err(e) => CallToolResult::failure(format!("Mobile audit failed: {}", e)),
        }
    }

    /// Execute Threat Modeling engine.
    async fn run_aegix_threat(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let domain_str = args
            .as_ref()
            .and_then(|m| m.get("domain"))
            .and_then(|v| v.as_str())
            .unwrap_or("enterprise");

        let domain = MitreMatrixDomain::from_str_loose(domain_str)
            .unwrap_or(MitreMatrixDomain::EnterpriseAttack);

        let engine = ThreatEngine::new().with_domain(domain);

        let report_res = if path.is_file() {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext == "json" || ext == "sarif" {
                engine.scan_file(&path).await
            } else {
                let sast_engine = NativeRuleEngine::default();
                let ctx = ScanContext::new(&path);
                let findings = sast_engine.analyze(&ctx).await.unwrap_or_default();
                let mut sarif_log =
                    SarifLog::new("Aegix Threat Evaluation", env!("CARGO_PKG_VERSION"));
                for f in findings {
                    sarif_log.add_result(f);
                }
                engine.scan_sarif_log(&sarif_log).await
            }
        } else {
            // Scan directory with SAST & Secrets to build a combined SARIF log
            let sast_engine = NativeRuleEngine::default();
            let ctx = ScanContext::new(&path);
            let mut findings = sast_engine.analyze(&ctx).await.unwrap_or_default();

            let secret_engine = SecretEngine::default();
            if let Ok(raw_secrets) = secret_engine.scan_path(&path).await {
                findings.extend(secret_engine.to_sarif(&raw_secrets));
            }

            let mut sarif_log = SarifLog::new("Aegix Threat Evaluation", env!("CARGO_PKG_VERSION"));
            for f in findings {
                sarif_log.add_result(f);
            }
            engine.scan_sarif_log(&sarif_log).await
        };

        match report_res {
            Ok(report) => {
                let terminal_view =
                    ThreatReportFormatter::render_terminal(&report, engine.catalog());
                CallToolResult::success(strip_control_preserving_layout(&redact_secrets_for_mcp(
                    &terminal_view,
                )))
            }
            Err(e) => CallToolResult::failure(format!("Threat modeling failed: {}", e)),
        }
    }

    /// Explain rule ID with security details and remediation advice.
    fn run_aegix_explain(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let rule_id = match args
            .as_ref()
            .and_then(|m| m.get("rule_id"))
            .and_then(|v| v.as_str())
        {
            Some(r) => r.trim(),
            None => {
                return CallToolResult::failure("Missing required argument 'rule_id'.".to_string())
            }
        };

        let explanation = match rule_id {
            "CG-SQLI-001" => {
                r#"## Rule Explanation: CG-SQLI-001
**Name:** SQL Injection via Unsanitized Formatting  
**Severity:** 🔴 Error (High Impact)  
**Standard:** CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)

### Vulnerability Mechanism
Untrusted user inputs are formatted or concatenated directly into SQL command strings (e.g. `SELECT * FROM users WHERE id = ` + user_input). An attacker can inject quotes or SQL syntax (`' OR '1'='1`) to bypass authentication, dump sensitive database tables, or execute remote commands.

### Remediation Guidance
Always use parameterized queries, prepared statements, or ORMs that bind query parameters separately from the SQL statement grammar:
```rust
// Secure Parameterized Query:
sqlx::query!("SELECT * FROM users WHERE id = $1", user_id).fetch_one(&pool).await?;
```
"#
            }
            "CG-CMDI-001" => {
                r#"## Rule Explanation: CG-CMDI-001
**Name:** OS Command Injection via Shell Invocation  
**Severity:** 🔴 Error (Critical Impact)  
**Standard:** CWE-78 (Improper Neutralization of Special Elements used in an OS Command)

### Vulnerability Mechanism
User-supplied data is concatenated into arguments passed to a system shell (`system()`, `popen()`, `exec()`, `sh -c`). Attackers inject shell metacharacters (`;`, `&`, `|`, `$()`, backticks) to execute arbitrary commands with the privileges of the running application.

### Remediation Guidance
Avoid invoking raw shells. Pass arguments as discrete string vectors directly to the process execution API:
```rust
// Secure Executable Invocation:
std::process::Command::new("/usr/bin/git")
    .args(["checkout", &branch_name])
    .output()?;
```
"#
            }
            "CG-SECR-001" => {
                r#"## Rule Explanation: CG-SECR-001
**Name:** Hardcoded Cryptographic Secret or API Token  
**Severity:** 🔴 Error (High Impact)  
**Standard:** CWE-798 (Use of Hard-coded Credentials)

### Vulnerability Mechanism
Private keys, AWS tokens, GitHub PATs, database passwords, or cryptographic secrets are committed directly in source code. Any party with read access to the repository can extract and abuse these credentials.

### Remediation Guidance
1. Immediately revoke and rotate the exposed secret.
2. Load credentials at runtime from environment variables or a secure vault (e.g. HashiCorp Vault, AWS Secrets Manager).
"#
            }
            "CG-PATH-001" => {
                r#"## Rule Explanation: CG-PATH-001
**Name:** Path Traversal via Unvalidated Relative Path Sequence  
**Severity:** 🟡 Warning (Medium Impact)  
**Standard:** CWE-22 (Improper Limitation of a Pathname to a Restricted Directory)

### Vulnerability Mechanism
The application constructs filesystem paths using unvalidated user input containing `../` or `..\` sequences, allowing attackers to access files outside the intended root directory.

### Remediation Guidance
Canonicalize the requested path using `std::fs::canonicalize` and verify that the resolved path starts with the allowed base directory:
```rust
let resolved = target_dir.join(user_path).canonicalize()?;
if !resolved.starts_with(&target_dir) {
    return Err("Access Denied: Path Traversal Detected");
}
```
"#
            }
            "CG-SSRF-001" => {
                r#"## Rule Explanation: CG-SSRF-001
**Name:** Server-Side Request Forgery via Dynamic URL Formulation  
**Severity:** 🔴 Error (High Impact)  
**Standard:** CWE-918 (Server-Side Request Forgery)

### Vulnerability Mechanism
The backend issues outbound network requests to URLs supplied or influenced by users without validating destination IP addresses. Attackers exploit this to target internal infrastructure (e.g. AWS IMDS `169.254.169.254` or private VPC services).

### Remediation Guidance
Validate URLs against an allowlist of trusted domains and enforce DNS resolution checks that reject private/loopback IP address ranges (RFC 1918).
"#
            }
            "CG-XSS-001" => {
                r#"## Rule Explanation: CG-XSS-001
**Name:** Cross-Site Scripting via Unsanitized DOM Insertion  
**Severity:** 🔴 Error (High Impact)  
**Standard:** CWE-79 (Improper Neutralization of Input During Web Page Generation)

### Vulnerability Mechanism
Unsanitized user data is inserted into HTML or DOM sinks (`innerHTML`, `dangerouslySetInnerHTML`), allowing attackers to execute arbitrary JavaScript in victim browsers.

### Remediation Guidance
Use safe DOM text assignment (`textContent`) or sanitize HTML with an audited library like DOMPurify before rendering.
"#
            }
            "IAC-K8S-001" => {
                r#"## Rule Explanation: IAC-K8S-001
**Name:** Privileged Container Escalation Allowed  
**Severity:** 🔴 Error (Critical Impact)  
**Standard:** CIS Kubernetes Benchmark 5.2.1

### Vulnerability Mechanism
Container is configured with `securityContext.privileged: true`. Privileged containers share host root capabilities and can easily escape container confinement to compromise the host node.

### Remediation Guidance
Set `privileged: false` and explicitly drop all unused Linux capabilities (`drop: ["ALL"]`).
"#
            }
            "PIPELINE-GHA-001" => {
                r#"## Rule Explanation: PIPELINE-GHA-001
**Name:** Script Injection via Untrusted Pull Request Context  
**Severity:** 🔴 Error (Critical Impact)  
**Standard:** OWASP CI/CD Top 10 - CICD-SEC-1

### Vulnerability Mechanism
Inline `run:` shell commands embed untrusted GitHub context values (such as `${{ github.event.pull_request.title }}`). An attacker opening a pull request with backticks or semicolons can execute arbitrary commands in the CI runner.

### Remediation Guidance
Pass context variables into the action environment rather than formatting them into the script body:
```yaml
- name: Echo PR Title
  env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: echo "$PR_TITLE"
```
"#
            }
            "MOB-ANDR-001" => {
                r#"## Rule Explanation: MOB-ANDR-001
**Name:** Cleartext HTTP Traffic Permitted  
**Severity:** 🔴 Error (High Impact)  
**Standard:** OWASP Mobile Top 10 - M3 (Insecure Communication)

### Vulnerability Mechanism
The application configures `android:usesCleartextTraffic="true"` or permits insecure HTTP in `network_security_config.xml`, exposing network traffic to man-in-the-middle interception.

### Remediation Guidance
Set `android:usesCleartextTraffic="false"` and enforce TLS 1.3 across all network communication.
"#
            }
            "CG-DOCKER-001" => {
                r#"## Rule Explanation: CG-DOCKER-001
**Name:** Container Runs as Root  
**Severity:** 🟡 Warning (Medium Impact)  
**Standard:** CIS Docker Benchmark 4.1

### Vulnerability Mechanism
Dockerfile lacks a `USER` instruction, causing container processes to run as root (`UID 0`). If a vulnerability occurs, attackers obtain root privileges inside the container.

### Remediation Guidance
Create and switch to a non-privileged user before executing application binaries:
```dockerfile
RUN groupadd -r appuser && useradd -r -g appuser appuser
USER appuser
```
"#
            }
            other => {
                let safe_id = sanitize_markdown_cell(other, 128);
                return CallToolResult::success(format!(
                    "## Rule Information: {safe_id}\n\nNo built-in explanation is available for rule ID `{safe_id}`. It may be a custom rule, an external advisory ID, or an unrecognized identifier. Inspect the SARIF telemetry output or run `aegix scan` for details."
                ));
            }
        };

        CallToolResult::success(explanation.to_string())
    }

    /// Execute the Attack Path Engine over project findings or SARIF reports.
    async fn run_aegix_graph(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };

        let max_depth = args
            .as_ref()
            .and_then(|m| m.get("max_depth"))
            .and_then(|v| v.as_u64())
            .map(|u| (u as usize).clamp(1, MAX_GRAPH_DEPTH))
            .unwrap_or(10);

        let min_risk = args
            .as_ref()
            .and_then(|m| m.get("min_risk"))
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite())
            .unwrap_or(0.0);

        let limit = args
            .as_ref()
            .and_then(|m| m.get("limit"))
            .and_then(|v| v.as_u64())
            .map(|u| (u as usize).clamp(1, MAX_FINDINGS_LIMIT))
            .unwrap_or(10);

        let format_choice = args
            .as_ref()
            .and_then(|m| m.get("format"))
            .and_then(|v| v.as_str())
            .unwrap_or("markdown");

        let mut graph = AttackGraph::new();
        let ingester = StandardTelemetryIngester::new();

        // If target is a SARIF/JSON file, load directly
        if path.is_file() {
            if let Ok(content) = read_to_string_bounded(&path, MAX_MCP_INPUT_BYTES) {
                if let Ok(sarif) = serde_json::from_str::<SarifLog>(&content) {
                    let _ = ingester.ingest_sarif(&mut graph, &sarif);
                }
            }
        }

        // If graph is empty (e.g. scanning a directory), gather findings via multi-engine scan
        if graph.node_count() == 0 {
            let mut sarif_log = SarifLog::new("aegix-mcp", "0.9.0");

            let sast_engine = NativeRuleEngine::default();
            let ctx = ScanContext::new(&path);
            if let Ok(findings) = sast_engine.analyze(&ctx).await {
                for f in findings {
                    sarif_log.add_result(f);
                }
            }

            let secret_engine = SecretEngine::default();
            if let Ok(raw_secrets) = secret_engine.scan_path(&path).await {
                for s in secret_engine.to_sarif(&raw_secrets) {
                    sarif_log.add_result(s);
                }
            }

            let _ = ingester.ingest_sarif(&mut graph, &sarif_log);
        }

        let correlator = StandardGraphCorrelator::new();
        if let Err(e) = correlator.correlate(&mut graph) {
            return CallToolResult::failure(format!("Correlation error: {}", e));
        }

        let path_finder = StandardPathFinder::new();
        let paths = match path_finder.find_paths(&graph, max_depth, limit, min_risk) {
            Ok(p) => p,
            Err(e) => return CallToolResult::failure(format!("Traversal error: {}", e)),
        };

        let analyzer = StandardChokePointAnalyzer::new();
        let choke_points = match analyzer.analyze_choke_points(&graph, &paths) {
            Ok(cp) => cp,
            Err(e) => return CallToolResult::failure(format!("Choke-point analysis error: {}", e)),
        };

        match format_choice {
            "mermaid" => {
                let exporter = MermaidExporter::new();
                match exporter.export(&graph, &paths, &choke_points) {
                    Ok(rendered) => CallToolResult::success(strip_control_preserving_layout(
                        &redact_secrets_for_mcp(&rendered),
                    )),
                    Err(e) => CallToolResult::failure(format!("Mermaid export error: {}", e)),
                }
            }
            "json" => {
                let exporter = JsonExporter::new();
                match exporter.export(&graph, &paths, &choke_points) {
                    Ok(rendered) => CallToolResult::success(redact_secrets_for_mcp(&rendered)),
                    Err(e) => CallToolResult::failure(format!("JSON export error: {}", e)),
                }
            }
            "sarif" => {
                let exporter = SarifExporter::new();
                match exporter.export(&graph, &paths, &choke_points) {
                    Ok(rendered) => CallToolResult::success(redact_secrets_for_mcp(&rendered)),
                    Err(e) => CallToolResult::failure(format!("SARIF export error: {}", e)),
                }
            }
            _ => {
                let exporter = TerminalExporter::new(false);
                match exporter.export(&graph, &paths, &choke_points) {
                    Ok(rendered) => CallToolResult::success(strip_control_preserving_layout(
                        &redact_secrets_for_mcp(&rendered),
                    )),
                    Err(e) => CallToolResult::failure(format!("Export error: {}", e)),
                }
            }
        }
    }

    /// Execute the Tri-Factor Prioritizer (`aegix-risk`) on a workspace or SARIF file.
    async fn run_aegix_risk(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };

        // Confine relative traversal and verify canonical path
        let canonical = match std::fs::canonicalize(&path) {
            Ok(c) => c,
            Err(e) => {
                return CallToolResult::failure(format!(
                    "Failed to resolve target path '{}': {}",
                    path.display(),
                    e
                ))
            }
        };

        let min_score = args
            .as_ref()
            .and_then(|m| m.get("min_score"))
            .and_then(|v| v.as_f64())
            .filter(|v| v.is_finite())
            .unwrap_or(0.0);

        let show_suppressed = args
            .as_ref()
            .and_then(|m| m.get("show_suppressed"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let no_cargo_metadata = args
            .as_ref()
            .and_then(|m| m.get("no_cargo_metadata"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let limit = Self::extract_limit(&args);
        let format_choice = args
            .as_ref()
            .and_then(|m| m.get("format"))
            .and_then(|v| v.as_str())
            .unwrap_or("markdown");

        let options = RiskScanOptions {
            min_score,
            show_suppressed,
            use_cargo_metadata: !no_cargo_metadata,
            external_epss_db: None,
        };

        let engine = RiskEngine::new();
        let report_res = if canonical.is_file()
            && canonical
                .extension()
                .is_some_and(|ext| ext == "json" || ext == "sarif")
        {
            match read_to_string_bounded(&canonical, MAX_MCP_INPUT_BYTES) {
                Ok(content) => match serde_json::from_str::<SarifLog>(&content) {
                    Ok(sarif) => {
                        let parent = canonical.parent().unwrap_or(&canonical);
                        engine.prioritize_sarif(parent, &sarif, &options).await
                    }
                    Err(e) => {
                        return CallToolResult::failure(format!("Malformed SARIF file: {}", e))
                    }
                },
                Err(e) => {
                    return CallToolResult::failure(format!("Failed to read SARIF file: {}", e))
                }
            }
        } else {
            engine.prioritize_path(&canonical, &options).await
        };

        let mut report = match report_res {
            Ok(r) => r,
            Err(e) => return CallToolResult::failure(format!("Tri-Factor analysis failed: {}", e)),
        };

        if report.findings.len() > limit {
            report.findings.truncate(limit);
        }

        if format_choice == "json" {
            let exporter = RiskJsonExporter::new();
            match exporter.export(&report) {
                Ok(rendered) => CallToolResult::success(redact_secrets_for_mcp(&rendered)),
                Err(e) => CallToolResult::failure(format!("JSON export error: {}", e)),
            }
        } else {
            let exporter = RiskTerminalExporter::new(false);
            match exporter.export(&report) {
                Ok(rendered) => CallToolResult::success(strip_control_preserving_layout(
                    &redact_secrets_for_mcp(&rendered),
                )),
                Err(e) => CallToolResult::failure(format!("Terminal export error: {}", e)),
            }
        }
    }

    /// Execute the Deterministic AST & Autonomous Remediation Engine (`aegix-fix`).
    async fn run_aegix_fix(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };

        let canonical = match std::fs::canonicalize(&path) {
            Ok(c) => c,
            Err(e) => {
                return CallToolResult::failure(format!(
                    "Failed to resolve target path '{}': {}",
                    path.display(),
                    e
                ))
            }
        };

        let auto_apply = args
            .as_ref()
            .and_then(|m| m.get("auto_apply"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        if auto_apply && self.read_only {
            return CallToolResult::failure(
                "Refusing to write patches: the MCP server is read-only by default. Restart it with `aegix mcp --allow-write` to permit remediation writes."
                    .to_string(),
            );
        }

        let generate_tests = args
            .as_ref()
            .and_then(|m| m.get("generate_tests"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let rules_filter = args
            .as_ref()
            .and_then(|m| m.get("rules"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|val| val.as_str().map(|s| s.to_string()))
                    .collect::<Vec<String>>()
            });

        let sarif_path = match self.extract_optional_path(&args, "sarif_path", "SARIF report") {
            Ok(p) => p,
            Err(fail) => return fail,
        };

        let options = FixScanOptions {
            sarif_path: sarif_path.clone(),
            rules_filter,
            language_override: None,
            generate_tests,
            max_file_size: 10 * 1024 * 1024,
        };

        let engine = FixEngine::new();
        let plan_res = if let Some(ref sp) = sarif_path {
            match read_to_string_bounded(sp, MAX_MCP_INPUT_BYTES) {
                Ok(content) => match serde_json::from_str::<SarifLog>(&content) {
                    Ok(sarif) => engine.plan_sarif(&canonical, &sarif, &options).await,
                    Err(e) => {
                        return CallToolResult::failure(format!("Malformed SARIF file: {}", e))
                    }
                },
                Err(e) => {
                    return CallToolResult::failure(format!("Failed to read SARIF file: {}", e))
                }
            }
        } else {
            engine.plan_path(&canonical, &options).await
        };

        let plan = match plan_res {
            Ok(p) => p,
            Err(e) => {
                return CallToolResult::failure(format!("Remediation planning failed: {}", e))
            }
        };

        if let Err(msg) = self.validate_remediation_plan(&plan) {
            return CallToolResult::failure(msg);
        }

        let mut out = String::new();
        out.push_str(&format!(
            "### 🛠️ Aegix AST Remediation Report: `{}`\n\n",
            sanitize_markdown_cell(&canonical.display().to_string(), 500)
        ));
        out.push_str(&format!(
            "- **Vulnerabilities Detected:** {}\n- **Surgical Patches Planned:** {}\n- **Unfixable Findings:** {}\n- **Eradication Tests Planned:** {}\n\n",
            plan.total_vulnerabilities_detected,
            plan.patches.len(),
            plan.unfixable_count,
            plan.tests.len()
        ));

        if plan.patches.is_empty() {
            out.push_str("✅ **No remediable vulnerabilities detected or no patches required.**\n");
            return CallToolResult::success(out);
        }

        if auto_apply {
            match engine.apply_plan(&plan).await {
                Ok(res) => {
                    out.push_str(&format!(
                        "✨ **Successfully applied {} patch(es) across {} file(s)** in {}ms.\n\n",
                        res.applied_patches,
                        res.modified_files.len(),
                        res.duration_ms
                    ));
                    out.push_str("#### Modified Files\n");
                    for f in &res.modified_files {
                        out.push_str(&format!(
                            "- `{}`\n",
                            sanitize_markdown_cell(&f.display().to_string(), 500)
                        ));
                    }
                    if !res.written_test_files.is_empty() {
                        out.push_str("\n#### Generated Eradication Tests\n");
                        for t in &res.written_test_files {
                            out.push_str(&format!(
                                "- `{}`\n",
                                sanitize_markdown_cell(&t.display().to_string(), 500)
                            ));
                        }
                    }
                }
                Err(e) => {
                    return CallToolResult::failure(format!(
                        "Failed to apply surgical patches: {}",
                        e
                    ))
                }
            }
        } else {
            let secret_lines: std::collections::HashSet<&str> = plan
                .patches
                .iter()
                .filter(|patch| patch.category == PatchCategory::EnvVarSecretExtraction)
                .map(|patch| patch.original_content.trim())
                .collect();
            out.push_str("#### Proposed Unified Diffs (Dry-Run Preview)\n\n");
            for diff in &plan.diffs {
                let redacted = redact_diff_for_mcp(&diff.raw_diff, &secret_lines);
                let fence = markdown_fence_for(&redacted);
                out.push_str(&format!("{fence}diff\n{redacted}\n{fence}\n\n"));
            }
            out.push_str("> 💡 *Dry-run mode active. Set `auto_apply: true` to atomically write these patches to disk.*\n");
        }

        CallToolResult::success(out)
    }

    /// Execute Executive Security Reporting & Metrics Aggregation (`aegix-ui`).
    async fn run_aegix_report(
        &self,
        args: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let path = match self.extract_path(&args) {
            Ok(p) => p,
            Err(fail) => return fail,
        };

        let format_choice = args
            .as_ref()
            .and_then(|m| m.get("format"))
            .and_then(|v| v.as_str())
            .unwrap_or("summary");

        let sarif_path = match self.extract_optional_path(&args, "sarif_path", "SARIF report") {
            Ok(p) => p,
            Err(fail) => return fail,
        };

        let (sarif_log, target_str) = if let Some(ref sp) = sarif_path {
            match read_to_string_bounded(sp, MAX_MCP_INPUT_BYTES) {
                Ok(content) => match serde_json::from_str::<SarifLog>(&content) {
                    Ok(sarif) => (sarif, sp.to_string_lossy().to_string()),
                    Err(e) => {
                        return CallToolResult::failure(format!("Malformed SARIF file: {}", e))
                    }
                },
                Err(e) => {
                    return CallToolResult::failure(format!("Failed to read SARIF file: {}", e))
                }
            }
        } else if path.is_file()
            && path
                .extension()
                .is_some_and(|ext| ext == "json" || ext == "sarif")
        {
            match read_to_string_bounded(&path, MAX_MCP_INPUT_BYTES) {
                Ok(content) => match serde_json::from_str::<SarifLog>(&content) {
                    Ok(sarif) => (sarif, path.to_string_lossy().to_string()),
                    Err(e) => {
                        return CallToolResult::failure(format!("Malformed SARIF file: {}", e))
                    }
                },
                Err(e) => {
                    return CallToolResult::failure(format!("Failed to read SARIF file: {}", e))
                }
            }
        } else {
            let sast_engine = NativeRuleEngine::default();
            let ctx = ScanContext::new(&path);
            let sast_findings = sast_engine.analyze(&ctx).await.unwrap_or_default();

            let secret_engine = SecretEngine::default();
            let raw_secrets = secret_engine.scan_path(&path).await.unwrap_or_default();
            let secret_findings = secret_engine.to_sarif(&raw_secrets);

            let mut log = SarifLog::new("Aegix Engine", env!("CARGO_PKG_VERSION"));
            for f in sast_findings.into_iter().chain(secret_findings) {
                log.add_result(f);
            }
            (log, path.to_string_lossy().to_string())
        };

        let aggregator = DefaultMetricsAggregator::new();
        let report = match aggregator.aggregate_sarif(&sarif_log, &target_str) {
            Ok(r) => r,
            Err(e) => return CallToolResult::failure(format!("Aggregation failed: {}", e)),
        };

        match format_choice {
            "html" => {
                let generator = DefaultHtmlReportGenerator::new();
                match generator.generate_html(&report) {
                    Ok(html) => CallToolResult::success(redact_secrets_for_mcp(&html)),
                    Err(e) => CallToolResult::failure(format!("HTML generation failed: {}", e)),
                }
            }
            "json" => match serde_json::to_string_pretty(&report) {
                Ok(json_str) => {
                    let redacted = redact_secrets_for_mcp(&json_str);
                    let structured = serde_json::from_str(&redacted).ok();
                    match structured {
                        Some(val) => CallToolResult::success_with_structured(redacted, val),
                        None => CallToolResult::success(redacted),
                    }
                }
                Err(e) => CallToolResult::failure(format!("JSON serialization failed: {}", e)),
            },
            _ => {
                let dashboard = DefaultTerminalDashboard::new(false);
                match dashboard.render_dashboard(&report) {
                    Ok(rendered) => CallToolResult::success(strip_control_preserving_layout(
                        &redact_secrets_for_mcp(&rendered),
                    )),
                    Err(e) => CallToolResult::failure(format!("Dashboard rendering failed: {}", e)),
                }
            }
        }
    }

    async fn run_aegix_dist(
        &self,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let args = arguments.unwrap_or_default();
        let action = args
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("status");

        match action {
            "status" => {
                let current_exe =
                    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("aegix"));
                let target_triple = TargetTriple::current()
                    .map(|t| t.to_string())
                    .unwrap_or_else(|e| e.to_string());
                let container_env = Path::new("/.dockerenv").exists();
                let status_json = serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "current_exe": current_exe.display().to_string(),
                    "host_target_triple": target_triple,
                    "container_environment": container_env,
                });
                CallToolResult::success_with_structured(
                    serde_json::to_string_pretty(&status_json).unwrap_or_default(),
                    status_json,
                )
            }
            "verify" => {
                let manifest_path_str = match args.get("manifest_path").and_then(|v| v.as_str()) {
                    Some(p) => p,
                    None => {
                        return CallToolResult::failure(
                            "Missing required parameter 'manifest_path' for verify action"
                                .to_string(),
                        )
                    }
                };
                let manifest_path = match self.resolve_workspace_path(manifest_path_str, "manifest")
                {
                    Ok(p) => p,
                    Err(fail) => return fail,
                };
                let target_dir_str = args
                    .get("target_dir")
                    .and_then(|v| v.as_str())
                    .unwrap_or(".");
                let target_dir =
                    match self.resolve_workspace_path(target_dir_str, "target directory") {
                        Ok(p) => p,
                        Err(fail) => return fail,
                    };
                let manifest_content =
                    match read_to_string_bounded(&manifest_path, MAX_MCP_INPUT_BYTES) {
                        Ok(c) => c,
                        Err(e) => {
                            return CallToolResult::failure(format!(
                                "Failed to read manifest file: {}",
                                e
                            ))
                        }
                    };
                let manifest: ReleaseManifest = match serde_json::from_str(&manifest_content) {
                    Ok(m) => m,
                    Err(e) => {
                        return CallToolResult::failure(format!(
                            "Failed to parse release manifest JSON: {}",
                            e
                        ))
                    }
                };
                let verifier = DefaultManifestEngine;
                match verifier.verify_manifest_assets(&manifest, &target_dir) {
                    Ok(verified) => {
                        let res = serde_json::json!({
                            "status": "verified",
                            "manifest_version": manifest.platform_version,
                            "verified_assets": verified,
                        });
                        CallToolResult::success_with_structured(
                            serde_json::to_string_pretty(&res).unwrap_or_default(),
                            res,
                        )
                    }
                    Err(e) => {
                        CallToolResult::failure(format!("Manifest verification failed: {}", e))
                    }
                }
            }
            "package" => {
                let format_type = args
                    .get("package_format")
                    .and_then(|v| v.as_str())
                    .unwrap_or("homebrew");
                let gen = DefaultPackageGenerator;
                let meta = PackageMetadata {
                    name: "aegix".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    description: "Autonomous Vulnerability Intelligence & Remediation Platform"
                        .to_string(),
                    homepage: "https://github.com/yusufjohn-shaik/AEGIX".to_string(),
                    license: "Apache-2.0".to_string(),
                    maintainer: "Shaik Yusuf John <yusufjohn252007@gmail.com>".to_string(),
                    target_triple: TargetTriple::current()
                        .unwrap_or(TargetTriple::X86_64UnknownLinuxMusl),
                    archive_sha256:
                        "0000000000000000000000000000000000000000000000000000000000000000"
                            .to_string(),
                    archive_url: format!(
                        "https://github.com/yusufjohn-shaik/AEGIX/releases/download/v{}/aegix-v{}.tar.gz",
                        env!("CARGO_PKG_VERSION"),
                        env!("CARGO_PKG_VERSION")
                    ),
                };
                let rendered = match format_type {
                    "homebrew" => gen.generate_homebrew(&meta),
                    "debian" => gen.generate_debian_control(&meta),
                    "rpm" => gen.generate_rpm_spec(&meta),
                    "dockerfile" => gen.generate_hardened_dockerfile("aegix"),
                    other => {
                        return CallToolResult::failure(format!(
                            "Unsupported packaging format '{}'. Choose 'homebrew', 'debian', 'rpm', or 'dockerfile'.",
                            other
                        ))
                    }
                };
                CallToolResult::success(rendered)
            }
            unknown => CallToolResult::failure(format!(
                "Unknown aegix_dist action: '{}'. Choose 'status', 'verify', or 'package'.",
                unknown
            )),
        }
    }

    fn load_verified_scope_gate(
        &self,
        args: &Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<ScopeGate, CallToolResult> {
        let scope_raw = args
            .as_ref()
            .and_then(|m| m.get("scope_file"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                CallToolResult::failure(
                    "Missing required parameter 'scope_file'. Network/DAST tools require a signed Scope YAML file inside the workspace.".to_string(),
                )
            })?;
        let scope_path = self.resolve_workspace_path(scope_raw, "scope_file")?;
        let key = std::env::var("AEGIX_SCOPE_KEY").map_err(|_| {
            CallToolResult::failure(
                "AEGIX_SCOPE_KEY environment variable is required to verify signed scope files for active network/DAST MCP tools.".to_string(),
            )
        })?;
        if key.trim().is_empty() {
            return Err(CallToolResult::failure(
                "AEGIX_SCOPE_KEY must not be empty.".to_string(),
            ));
        }
        ScopeGate::from_file_verified(&scope_path, key.as_bytes())
            .map_err(|e| CallToolResult::failure(format!("Scope verification failed: {e}")))
    }

    async fn run_aegix_cloud(
        &self,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let target_path = match self.extract_path(&arguments) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&arguments);
        let engine = CloudEngine::default();
        let report = match engine.scan_file(&target_path).await {
            Ok(r) => r,
            Err(e) => return CallToolResult::failure(format!("Cloud posture scan failed: {e}")),
        };
        let sarif = engine.to_sarif(&report, &target_path, None);
        let results: Vec<SarifResult> = sarif.runs.into_iter().flat_map(|r| r.results).collect();
        let text =
            Self::format_sarif_results(&results, &target_path.display().to_string(), limit, &[]);
        let structured = serde_json::json!({
            "provider": report.provider.to_string(),
            "total_resources_evaluated": report.total_resources_evaluated,
            "total_policies_evaluated": report.total_policies_evaluated,
            "total_findings": report.findings.len(),
            "truncated": report.findings.len() > limit,
        });
        CallToolResult::success_with_structured(text, structured)
    }

    async fn run_aegix_api(
        &self,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let target_path = match self.extract_path(&arguments) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&arguments);
        let config = ApiConfig {
            spec_path: target_path.clone(),
            target: None,
            fuzz: false,
            allow_destructive: false,
            dry_run: true,
            scope_path: None,
            scope_key: None,
            allow_localhost_unverified: false,
            max_rps: 5,
            timeout_ms: 5000,
            headers: Vec::new(),
            insecure: false,
            schemathesis: false,
            baseline_path: None,
            format: "sarif".to_string(),
        };
        let engine = ApiEngine::new();
        let report = match engine.scan(&config).await {
            Ok(r) => r,
            Err(e) => return CallToolResult::failure(format!("API spec lint failed: {e}")),
        };
        let sarif = engine.generate_sarif(&report);
        let results: Vec<SarifResult> = sarif.runs.into_iter().flat_map(|r| r.results).collect();
        let text =
            Self::format_sarif_results(&results, &target_path.display().to_string(), limit, &[]);
        let structured = serde_json::json!({
            "spec_path": report.spec_path,
            "operations_count": report.operations_count,
            "total_findings": report.findings.len(),
            "truncated": report.findings.len() > limit,
        });
        CallToolResult::success_with_structured(text, structured)
    }

    async fn run_aegix_container(
        &self,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let target_path = match self.extract_path(&arguments) {
            Ok(p) => p,
            Err(fail) => return fail,
        };
        let limit = Self::extract_limit(&arguments);
        let engine = ContainerEngine::new();
        let path_str = target_path.to_string_lossy();
        let report = if path_str.ends_with(".tar")
            || path_str.ends_with(".tar.gz")
            || path_str.ends_with(".tgz")
        {
            match engine.scan_image_archive(&target_path).await {
                Ok(r) => r,
                Err(e) => {
                    return CallToolResult::failure(format!("Container archive scan failed: {e}"))
                }
            }
        } else {
            match engine.scan_dockerfile(&target_path).await {
                Ok(dockerfile_findings) => ContainerAuditReport {
                    dockerfile_findings,
                    packages: Vec::new(),
                    warnings: Vec::new(),
                },
                Err(e) => return CallToolResult::failure(format!("Dockerfile scan failed: {e}")),
            }
        };
        let results = engine.to_sarif(&report);
        let mut text = if !results.is_empty() || report.packages.is_empty() {
            Self::format_sarif_results(&results, &target_path.display().to_string(), limit, &[])
        } else {
            format!(
                "Inspected container image '{}': discovered {} OS package(s), 0 Dockerfile lint findings.",
                sanitize_markdown_cell(&target_path.display().to_string(), 300),
                report.packages.len()
            )
        };
        if !report.warnings.is_empty() {
            text.push_str("\n\nCoverage warnings:\n");
            for warning in &report.warnings {
                text.push_str(&format!("- {}\n", sanitize_markdown_cell(warning, 300)));
            }
        }
        let structured = serde_json::json!({
            "dockerfile_findings": report.dockerfile_findings.len(),
            "packages_discovered": report.packages.len(),
            "warnings": report.warnings,
            "truncated": report.dockerfile_findings.len() > limit,
        });
        CallToolResult::success_with_structured(text, structured)
    }

    async fn run_aegix_dast(
        &self,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let scope = match self.load_verified_scope_gate(&arguments) {
            Ok(s) => s,
            Err(fail) => return fail,
        };
        let target_raw = match arguments
            .as_ref()
            .and_then(|m| m.get("target_url"))
            .and_then(|v| v.as_str())
        {
            Some(u) => u,
            None => {
                return CallToolResult::failure(
                    "Missing required parameter 'target_url'.".to_string(),
                )
            }
        };
        let url = match url::Url::parse(target_raw) {
            Ok(u) if matches!(u.scheme(), "http" | "https") => u,
            _ => {
                return CallToolResult::failure(
                    "Parameter 'target_url' must be a valid http:// or https:// URL.".to_string(),
                )
            }
        };
        let target = DastTarget::new(url);
        let engine = DastEngine::new();
        let report = match engine.scan(&target, &scope).await {
            Ok(r) => r,
            Err(e) => return CallToolResult::failure(format!("DAST scan failed: {e}")),
        };
        let results: Vec<SarifResult> = report
            .sarif_log
            .runs
            .into_iter()
            .flat_map(|r| r.results)
            .collect();
        let text =
            Self::format_sarif_results(&results, &report.target, DEFAULT_FINDINGS_LIMIT, &[]);
        let structured = serde_json::json!({
            "target": report.target,
            "tested_endpoints_count": report.tested_endpoints_count,
            "total_findings": report.findings.len(),
        });
        CallToolResult::success_with_structured(text, structured)
    }

    async fn run_aegix_net(
        &self,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> CallToolResult {
        let scope = match self.load_verified_scope_gate(&arguments) {
            Ok(s) => s,
            Err(fail) => return fail,
        };
        let target = match arguments
            .as_ref()
            .and_then(|m| m.get("target"))
            .and_then(|v| v.as_str())
        {
            Some(t) if !t.trim().is_empty() => t.trim(),
            _ => {
                return CallToolResult::failure("Missing required parameter 'target'.".to_string())
            }
        };
        let ports: Vec<u16> = arguments
            .as_ref()
            .and_then(|m| m.get("ports"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|p| p.as_u64().and_then(|n| u16::try_from(n).ok()))
                    .filter(|&p| p > 0)
                    .take(1024)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![80, 443]);

        let engine = NetworkEngine::new(scope);
        let report = match engine.scan(target, &ports).await {
            Ok(r) => r,
            Err(e) => return CallToolResult::failure(format!("Network scan failed: {e}")),
        };
        let sarif = report.sarif.unwrap_or_else(|| {
            engine.generate_sarif(&report.target, &report.pinned_ip, &report.findings)
        });
        let results: Vec<SarifResult> = sarif.runs.into_iter().flat_map(|r| r.results).collect();
        let text =
            Self::format_sarif_results(&results, &report.target, DEFAULT_FINDINGS_LIMIT, &[]);
        let structured = serde_json::json!({
            "target": report.target,
            "pinned_ip": report.pinned_ip,
            "open_ports": report.open_ports,
            "total_findings": report.findings.len(),
        });
        CallToolResult::success_with_structured(text, structured)
    }
}

#[async_trait]
impl ToolExecutor for AegixEngineFacade {
    fn list_tools(&self) -> Vec<Tool> {
        get_tool_catalog()
    }

    async fn call_tool(
        &self,
        name: &str,
        arguments: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<CallToolResult, McpError> {
        let started = std::time::Instant::now();
        let result = match name {
            "aegix_scan" => self.run_aegix_scan(arguments).await,
            "aegix_sast" => self.run_aegix_sast(arguments).await,
            "aegix_secrets" => self.run_aegix_secrets(arguments).await,
            "aegix_sca" => self.run_aegix_sca(arguments).await,
            "aegix_iac" => self.run_aegix_iac(arguments).await,
            "aegix_pipeline" => self.run_aegix_pipeline(arguments).await,
            "aegix_mobile" => self.run_aegix_mobile(arguments).await,
            "aegix_threat" => self.run_aegix_threat(arguments).await,
            "aegix_graph" => self.run_aegix_graph(arguments).await,
            "aegix_risk" => self.run_aegix_risk(arguments).await,
            "aegix_fix" => self.run_aegix_fix(arguments).await,
            "aegix_report" => self.run_aegix_report(arguments).await,
            "aegix_dist" => self.run_aegix_dist(arguments).await,
            "aegix_cloud" => self.run_aegix_cloud(arguments).await,
            "aegix_api" => self.run_aegix_api(arguments).await,
            "aegix_container" => self.run_aegix_container(arguments).await,
            "aegix_dast" => self.run_aegix_dast(arguments).await,
            "aegix_net" => self.run_aegix_net(arguments).await,
            "aegix_explain" => self.run_aegix_explain(arguments),
            unknown => CallToolResult::failure(format!("Unknown Aegix tool: '{}'", unknown)),
        };

        tracing::info!(
            target: "aegix_mcp::audit",
            tool = %name,
            read_only = self.read_only,
            is_error = result.is_error,
            duration_ms = started.elapsed().as_millis() as u64,
            "mcp_tool_call"
        );

        Ok(result)
    }
}

#[cfg(test)]
mod p1_hardening_tests {
    use super::*;
    use aegix_core::sarif::SarifLevel;

    #[test]
    fn partial_scan_never_claims_clean() {
        let out = AegixEngineFacade::format_sarif_results(
            &[],
            "src",
            10,
            &["SAST: unreadable source file".to_string()],
        );
        assert!(out.contains("Scan Incomplete"));
        assert!(out.contains("partial"));
        assert!(!out.contains("No security vulnerabilities detected"));
    }

    #[test]
    fn zero_findings_without_failures_is_clean() {
        let out = AegixEngineFacade::format_sarif_results(&[], "src", 10, &[]);
        assert!(out.contains("No security vulnerabilities detected"));
        assert!(!out.contains("Incomplete"));
    }

    #[test]
    fn report_sanitizes_untrusted_markdown_and_ansi() {
        let mut res = SarifResult::new(
            "CG-TEST\n| injected",
            SarifLevel::Error,
            "message `with` | pipes\nand newlines",
        );
        res.add_location("src/a.rs\n| injected", 3, Some(1), None, None);

        let out = AegixEngineFacade::format_sarif_results(
            &[res],
            "target\u{1b}[31m\n| injected",
            10,
            &[],
        );

        assert!(!out.contains('\u{1b}'), "ANSI escape leaked: {out:?}");
        assert!(!out.contains("CG-TEST\n| injected"));
        assert!(out.contains("CG-TEST \\| injected"));
    }
}
