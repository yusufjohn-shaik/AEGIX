use crate::error::PipelineError;
use crate::models::{
    GitLabCiDefinition, PipelineFinding, PipelineRuleId, WorkflowDefinition, WorkflowStep,
};
use crate::parser::PipelineParser;
use crate::traits::WorkflowAuditor;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

static INLINE_ENV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\$\{\{\s*env\.[A-Za-z0-9_]+\s*\}\}"#).expect("valid inline env regex")
});

static SECRET_REGEXES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "GitHub Personal Access Token",
            Regex::new(r"ghp_[A-Za-z0-9_]{36}").expect("valid ghp regex"),
        ),
        (
            "GitHub OAuth Token",
            Regex::new(r"gho_[A-Za-z0-9_]{36}").expect("valid gho regex"),
        ),
        (
            "AWS Access Key ID",
            Regex::new(r"\b(AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16}\b").expect("valid aws regex"),
        ),
        (
            "Slack Bot Token",
            Regex::new(r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*")
                .expect("valid slack regex"),
        ),
        (
            "Private Key Header",
            Regex::new(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
                .expect("valid pem regex"),
        ),
    ]
});

static GITLAB_UNTRUSTED_EXEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(eval|sh\s+-c|bash\s+-c)[^\n]*(\$CI_MERGE_REQUEST_TITLE|\$CI_MERGE_REQUEST_DESCRIPTION|\$CI_COMMIT_TITLE|\$CI_COMMIT_MESSAGE|\$CI_COMMIT_REF_NAME|\$\{CI_MERGE_REQUEST_TITLE\}|\$\{CI_COMMIT_MESSAGE\})")
        .expect("valid gitlab injection regex")
});

pub struct DefaultWorkflowAuditor;

impl WorkflowAuditor for DefaultWorkflowAuditor {
    fn audit_workflow(
        &self,
        workflow: &WorkflowDefinition,
        file_path: &str,
        raw_content: &str,
    ) -> Result<Vec<PipelineFinding>, PipelineError> {
        let mut findings = Vec::new();

        // --------------------------------------------------------------------
        // CG-PIPE-003: Excessive GITHUB_TOKEN Permissions (Top-level)
        // --------------------------------------------------------------------
        match &workflow.permissions {
            None => {
                let (line, col) = PipelineParser::calculate_line_hint(raw_content, "name:");
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe003,
                    file_path,
                    line,
                    col,
                    "/permissions",
                    "Workflow omits top-level `permissions` block, defaulting to repository-wide permissions (potential write access).".to_string(),
                    "Add explicit `permissions: read-all` (or `permissions: {}`) at the top level of the workflow.".to_string(),
                ));
            }
            Some(perms) => {
                if perms.is_write_all() {
                    let (line, col) = PipelineParser::calculate_line_hint(raw_content, "write-all");
                    findings.push(Self::build_finding(
                        PipelineRuleId::CgPipe003,
                        file_path,
                        line,
                        col,
                        "/permissions",
                        "Workflow grants broad `permissions: write-all` at the top level, violating least privilege.".to_string(),
                        "Replace `permissions: write-all` with `permissions: read-all` and specify write permissions only on necessary jobs.".to_string(),
                    ));
                }
            }
        }

        // --------------------------------------------------------------------
        // CG-PIPE-004: Dangerous pull_request_target Trigger
        // --------------------------------------------------------------------
        let has_pr_target = workflow.on.contains_event("pull_request_target");
        let mut publishes_release = false;
        let mut generates_provenance = false;

        // Inspect jobs and steps
        for (job_id, job) in &workflow.jobs {
            // Check job-level permissions
            if let Some(perms) = &job.permissions {
                if perms.is_write_all() {
                    let (line, col) =
                        PipelineParser::calculate_step_line_hint(raw_content, job_id, "write-all");
                    findings.push(Self::build_finding(
                        PipelineRuleId::CgPipe003,
                        file_path,
                        line,
                        col,
                        format!("/jobs/{}/permissions", job_id),
                        format!("Job '{}' defines broad `permissions: write-all`.", job_id),
                        "Grant only specific necessary scopes (e.g. `contents: read`) to this job."
                            .to_string(),
                    ));
                }
            }

            // ----------------------------------------------------------------
            // CG-PIPE-006: Insecure Self-Hosted Runner
            // ----------------------------------------------------------------
            if job.runs_on.is_self_hosted() {
                let is_untrusted_trigger = workflow.on.contains_event("pull_request")
                    || workflow.on.contains_event("pull_request_target")
                    || workflow.on.contains_event("issues")
                    || workflow.on.contains_event("issue_comment")
                    || workflow.on.contains_event("fork");

                let has_env_gate = job.environment.is_some();

                if is_untrusted_trigger || !has_env_gate {
                    let (line, col) = PipelineParser::calculate_step_line_hint(
                        raw_content,
                        job_id,
                        "self-hosted",
                    );
                    findings.push(Self::build_finding(
                        PipelineRuleId::CgPipe006,
                        file_path,
                        line,
                        col,
                        format!("/jobs/{}/runs-on", job_id),
                        format!(
                            "Job '{}' uses `runs-on: self-hosted` on workflows accessible to external triggers without environment approval.",
                            job_id
                        ),
                        "Do not run self-hosted runners on workflows triggered by PRs. Use ephemeral GitHub-hosted runners or require an environment protection rule.".to_string(),
                    ));
                }
            }

            for (step_idx, step) in job.steps.iter().enumerate() {
                let step_loc = format!("/jobs/{}/steps/{}", job_id, step_idx);

                // ------------------------------------------------------------
                // CG-PIPE-001: Unpinned 3rd-Party Action
                // ------------------------------------------------------------
                if let Some(uses) = &step.uses {
                    let uses_lower = uses.to_ascii_lowercase();
                    if uses_lower.contains("action-gh-release")
                        || uses_lower.contains("actions/create-release")
                    {
                        publishes_release = true;
                    }
                    if uses_lower.contains("attest-build-provenance")
                        || uses_lower.contains("slsa-github-generator")
                        || uses_lower.contains("sigstore/cosign-installer")
                    {
                        generates_provenance = true;
                    }
                    if !uses.starts_with("./") && !uses.starts_with("docker://") {
                        if let Some(at_pos) = uses.find('@') {
                            let version = &uses[at_pos + 1..];
                            let is_sha1 = version.len() == 40
                                && version.chars().all(|c| c.is_ascii_hexdigit());

                            if !is_sha1 {
                                let (line, col) = PipelineParser::calculate_step_line_hint(
                                    raw_content,
                                    job_id,
                                    uses,
                                );
                                findings.push(Self::build_finding(
                                    PipelineRuleId::CgPipe001,
                                    file_path,
                                    line,
                                    col,
                                    format!("{}/uses", step_loc),
                                    format!(
                                        "Action '{}' is pinned to mutable ref '{}' instead of an immutable 40-character commit SHA.",
                                        uses, version
                                    ),
                                    "Pin the action to an immutable commit hash (e.g. `actions/checkout@2541b1294d2704b0964813337f33b291d3f8596b`).".to_string(),
                                ));
                            }
                        } else {
                            // Missing @ version tag entirely
                            let (line, col) =
                                PipelineParser::calculate_step_line_hint(raw_content, job_id, uses);
                            findings.push(Self::build_finding(
                                PipelineRuleId::CgPipe001,
                                file_path,
                                line,
                                col,
                                format!("{}/uses", step_loc),
                                format!(
                                    "Action '{}' has no version or commit SHA specified.",
                                    uses
                                ),
                                "Pin the action to an immutable 40-character commit SHA."
                                    .to_string(),
                            ));
                        }
                    }

                    // CG-PIPE-004 checkout check under pull_request_target
                    if has_pr_target && uses.contains("actions/checkout") {
                        if let Some(ref_val) = step.with.get("ref").and_then(|v| v.as_str()) {
                            let lower_ref = ref_val.to_ascii_lowercase();
                            if lower_ref.contains("github.event.pull_request.head.sha")
                                || lower_ref.contains("github.event.pull_request.head.ref")
                                || lower_ref.contains("github.head_ref")
                                || lower_ref.contains("pull_request.head")
                            {
                                let (line, col) = PipelineParser::calculate_step_line_hint(
                                    raw_content,
                                    job_id,
                                    "actions/checkout",
                                );
                                findings.push(Self::build_finding(
                                    PipelineRuleId::CgPipe004,
                                    file_path,
                                    line,
                                    col,
                                    format!("{}/with/ref", step_loc),
                                    "Workflow triggers on `pull_request_target` AND checks out untrusted PR head commit (critical RCE / secret leak risk).".to_string(),
                                    "Do not check out untrusted PR code in `pull_request_target`. Use `pull_request` trigger or a two-stage unprivileged workflow.".to_string(),
                                ));
                            }
                        }
                    }
                }

                // ------------------------------------------------------------
                // CG-PIPE-002: Script Injection via Untrusted Context
                // ------------------------------------------------------------
                if let Some(run_script) = &step.run {
                    if run_script.contains("gh release create")
                        || run_script.contains("gh release upload")
                    {
                        publishes_release = true;
                    }
                    if run_script.contains("cosign sign") || run_script.contains("slsa-verifier") {
                        generates_provenance = true;
                    }
                    if let Some(untrusted_expr) = Self::detect_script_injection(run_script) {
                        let (line, col) = PipelineParser::calculate_step_line_hint(
                            raw_content,
                            job_id,
                            &untrusted_expr,
                        );
                        findings.push(Self::build_finding(
                            PipelineRuleId::CgPipe002,
                            file_path,
                            line,
                            col,
                            format!("{}/run/untrusted_context", step_loc),
                            format!(
                                "Untrusted GitHub context '{}' is interpolated directly into a shell script (Script Injection vulnerability).",
                                untrusted_expr
                            ),
                            "Pass untrusted context into an environment variable (`env:`) and reference it as `\"$VAR\"` inside the script.".to_string(),
                        ));
                    }

                    // Also check for inline ${{ env.VAR }} expansion inside run: blocks
                    if let Some(inline_env) = Self::detect_inline_env_expansion(run_script) {
                        let (line, col) = PipelineParser::calculate_step_line_hint(
                            raw_content,
                            job_id,
                            &inline_env,
                        );
                        findings.push(Self::build_finding(
                            PipelineRuleId::CgPipe002,
                            file_path,
                            line,
                            col,
                            format!("{}/run/inline_env", step_loc),
                            format!(
                                "Inline expression '{}' expands prior to shell execution (Pre-Shell Interpolation risk).",
                                inline_env
                            ),
                            "Reference environment variables using standard shell syntax (e.g. `\"$VAR\"`) instead of `${{ env.VAR }}` in script bodies.".to_string(),
                        ));
                    }
                }

                // ------------------------------------------------------------
                // CG-PIPE-005: Plaintext Secret in Workflow
                // ------------------------------------------------------------
                Self::audit_step_secrets(
                    step,
                    &step_loc,
                    file_path,
                    raw_content,
                    job_id,
                    &mut findings,
                );
            }
        }

        // --------------------------------------------------------------------
        // CG-PIPE-007: Release Workflow Missing SLSA Provenance / Signing
        // --------------------------------------------------------------------
        if publishes_release && !generates_provenance {
            let (line, col) = PipelineParser::calculate_line_hint(raw_content, "release");
            findings.push(Self::build_finding(
                PipelineRuleId::CgPipe007,
                file_path,
                line,
                col,
                "/jobs",
                "Workflow publishes a release without generating SLSA provenance or signing release artifacts.".to_string(),
                "Add `actions/attest-build-provenance` or `sigstore/cosign` signing before publishing release artifacts.".to_string(),
            ));
        }

        Ok(findings)
    }
}

impl DefaultWorkflowAuditor {
    /// Audit a `.gitlab-ci.yml` definition using native GitLab CI semantics.
    pub fn audit_gitlab_ci(
        &self,
        gitlab: &GitLabCiDefinition,
        file_path: &str,
        raw_content: &str,
    ) -> Result<Vec<PipelineFinding>, PipelineError> {
        let mut findings = Vec::new();

        if let Some(image_val) = &gitlab.image {
            Self::check_gitlab_image(image_val, "/image", file_path, raw_content, &mut findings);
        }
        if let Some(services) = &gitlab.services {
            Self::check_gitlab_services(
                services,
                "/services",
                file_path,
                raw_content,
                &mut findings,
            );
        }
        Self::check_gitlab_variables(
            &gitlab.variables,
            "/variables",
            file_path,
            raw_content,
            &mut findings,
        );

        const RESERVED_KEYS: &[&str] = &[
            "default",
            "include",
            "workflow",
            "stages",
            "variables",
            "image",
            "services",
            "before_script",
            "after_script",
            "cache",
        ];

        for (job_name, val) in &gitlab.entries {
            if job_name.starts_with('.') || RESERVED_KEYS.contains(&job_name.as_str()) {
                continue;
            }
            let Some(obj) = val.as_object() else {
                continue;
            };
            let job_loc = format!("/{job_name}");

            if let Some(img) = obj.get("image") {
                Self::check_gitlab_image(
                    img,
                    &format!("{job_loc}/image"),
                    file_path,
                    raw_content,
                    &mut findings,
                );
            }
            if let Some(svcs) = obj.get("services") {
                Self::check_gitlab_services(
                    svcs,
                    &format!("{job_loc}/services"),
                    file_path,
                    raw_content,
                    &mut findings,
                );
            }
            if let Some(vars) = obj.get("variables").and_then(|v| v.as_object()) {
                let vars_map: std::collections::HashMap<String, serde_json::Value> =
                    vars.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                Self::check_gitlab_variables(
                    &vars_map,
                    &format!("{job_loc}/variables"),
                    file_path,
                    raw_content,
                    &mut findings,
                );
            }
            for script_key in ["before_script", "script", "after_script"] {
                if let Some(lines) = obj.get(script_key).and_then(|v| v.as_array()) {
                    for line_val in lines {
                        if let Some(line_str) = line_val.as_str() {
                            if let Some(mat) = GITLAB_UNTRUSTED_EXEC_RE.find(line_str) {
                                let (line, col) = PipelineParser::calculate_step_line_hint(
                                    raw_content,
                                    job_name,
                                    mat.as_str(),
                                );
                                findings.push(Self::build_finding(
                                    PipelineRuleId::CgPipe002,
                                    file_path,
                                    line,
                                    col,
                                    format!("{job_loc}/{script_key}"),
                                    format!(
                                        "GitLab CI job '{}' executes untrusted CI variable in shell evaluator: '{}'.",
                                        job_name,
                                        mat.as_str()
                                    ),
                                    "Avoid passing untrusted merge request or commit variables to eval or nested shells.".to_string(),
                                ));
                            }
                            for (secret_name, re) in SECRET_REGEXES.iter() {
                                if let Some(mat) = re.find(line_str) {
                                    let (line, col) = PipelineParser::calculate_step_line_hint(
                                        raw_content,
                                        job_name,
                                        mat.as_str(),
                                    );
                                    findings.push(Self::build_finding(
                                        PipelineRuleId::CgPipe005,
                                        file_path,
                                        line,
                                        col,
                                        format!("{job_loc}/{script_key}"),
                                        format!(
                                            "Hardcoded secret ({}) detected inside GitLab CI job '{}': {}",
                                            secret_name,
                                            job_name,
                                            Self::mask_secret(mat.as_str())
                                        ),
                                        "Move credentials to masked GitLab CI/CD Variables or an external vault.".to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(findings)
    }

    fn check_gitlab_image(
        image_val: &serde_json::Value,
        location: &str,
        file_path: &str,
        raw_content: &str,
        findings: &mut Vec<PipelineFinding>,
    ) {
        let image_name = image_val
            .as_str()
            .or_else(|| image_val.get("name").and_then(|n| n.as_str()));
        let Some(img) = image_name else {
            return;
        };
        if img.contains('$') || img.contains("@sha256:") {
            return;
        }
        let last_segment = img.rsplit('/').next().unwrap_or(img);
        let is_unpinned = !last_segment.contains(':') || last_segment.ends_with(":latest");
        if is_unpinned {
            let (line, col) = PipelineParser::calculate_line_hint(raw_content, img);
            findings.push(Self::build_finding(
                PipelineRuleId::CgPipe001,
                file_path,
                line,
                col,
                location,
                format!(
                    "GitLab CI image '{}' uses a mutable or missing tag instead of an immutable digest.",
                    img
                ),
                "Pin container images by immutable `@sha256:...` digest.".to_string(),
            ));
        }
    }

    fn check_gitlab_services(
        services_val: &serde_json::Value,
        location: &str,
        file_path: &str,
        raw_content: &str,
        findings: &mut Vec<PipelineFinding>,
    ) {
        if let Some(arr) = services_val.as_array() {
            for svc in arr {
                if svc
                    .get("variables")
                    .and_then(|v| v.get("DOCKER_TLS_CERTDIR"))
                    .and_then(|v| v.as_str())
                    == Some("")
                    || svc.get("privileged").and_then(|v| v.as_bool()) == Some(true)
                {
                    let (line, col) = PipelineParser::calculate_line_hint(raw_content, "services");
                    findings.push(Self::build_finding(
                        PipelineRuleId::CgPipe006,
                        file_path,
                        line,
                        col,
                        location,
                        "GitLab CI service enables privileged mode or disables Docker TLS verification.".to_string(),
                        "Avoid privileged Docker-in-Docker services and keep DOCKER_TLS_CERTDIR enabled.".to_string(),
                    ));
                }
            }
        }
    }

    fn check_gitlab_variables(
        vars: &std::collections::HashMap<String, serde_json::Value>,
        location: &str,
        file_path: &str,
        raw_content: &str,
        findings: &mut Vec<PipelineFinding>,
    ) {
        for (k, v) in vars {
            if let Some(s) = v.as_str() {
                if k == "DOCKER_TLS_CERTDIR" && s.is_empty() {
                    let (line, col) =
                        PipelineParser::calculate_line_hint(raw_content, "DOCKER_TLS_CERTDIR");
                    findings.push(Self::build_finding(
                        PipelineRuleId::CgPipe006,
                        file_path,
                        line,
                        col,
                        format!("{location}/{k}"),
                        "GitLab CI disables Docker daemon TLS verification via empty DOCKER_TLS_CERTDIR.".to_string(),
                        "Set DOCKER_TLS_CERTDIR to `/certs` or use rootless container builders.".to_string(),
                    ));
                }
                for (name, re) in SECRET_REGEXES.iter() {
                    if re.is_match(s) {
                        let (line, col) = PipelineParser::calculate_line_hint(raw_content, k);
                        findings.push(Self::build_finding(
                            PipelineRuleId::CgPipe005,
                            file_path,
                            line,
                            col,
                            format!("{location}/{k}"),
                            format!(
                                "Plaintext secret ({}) detected in GitLab CI variable '{}': {}",
                                name,
                                k,
                                Self::mask_secret(s)
                            ),
                            "Move sensitive values to masked, protected GitLab CI/CD Variables."
                                .to_string(),
                        ));
                    }
                }
            }
        }
    }

    /// Detects dangerous interpolation of untrusted contexts in script bodies.
    /// Handles both dot notation (`github.event.issue.title`) and bracket notation (`github['event']['issue']['title']`).
    fn detect_script_injection(script: &str) -> Option<String> {
        let dangerous_patterns = [
            // Standard dot-notation
            "github.event.issue.title",
            "github.event.issue.body",
            "github.event.pull_request.title",
            "github.event.pull_request.body",
            "github.event.comment.body",
            "github.event.review.body",
            "github.event.review_comment.body",
            "github.event.head_commit.message",
            "github.event.head_commit.author.email",
            "github.event.head_commit.author.name",
            "github.event.commits",
            "github.head_ref",
            "github.event.pull_request.head.ref",
            "github.event.client_payload",
            "github.event.pages",
            "github.event.discussion.title",
            "github.event.discussion.body",
        ];

        let lower_script = script.to_ascii_lowercase();

        for pat in dangerous_patterns {
            if lower_script.contains(pat) {
                return Some(pat.to_string());
            }
        }

        // Check bracket notation: github['event'] or github["event"]
        if lower_script.contains("github['event']") || lower_script.contains("github[\"event\"]") {
            return Some("github['event'] (bracket notation)".to_string());
        }

        None
    }

    /// Detects inline ${{ env.VAR }} expansion inside run script blocks.
    fn detect_inline_env_expansion(script: &str) -> Option<String> {
        INLINE_ENV_RE
            .find(script)
            .map(|mat| mat.as_str().to_string())
    }

    /// Scans env and run blocks for hardcoded secrets.
    fn audit_step_secrets(
        step: &WorkflowStep,
        step_loc: &str,
        file_path: &str,
        raw_content: &str,
        job_id: &str,
        findings: &mut Vec<PipelineFinding>,
    ) {
        // Check env vars
        for (k, v) in &step.env {
            if let Some(s) = v.as_str() {
                for (name, re) in SECRET_REGEXES.iter() {
                    if re.is_match(s) {
                        let (line, col) =
                            PipelineParser::calculate_step_line_hint(raw_content, job_id, k);
                        findings.push(Self::build_finding(
                            PipelineRuleId::CgPipe005,
                            file_path,
                            line,
                            col,
                            format!("{}/env/{}", step_loc, k),
                            format!(
                                "Plaintext secret ({}) detected in step environment variable '{}': {}",
                                name,
                                k,
                                Self::mask_secret(s)
                            ),
                            "Move sensitive tokens to GitHub Actions Secrets (`${{ secrets.NAME }}`) or an external secrets vault.".to_string(),
                        ));
                    }
                }
            }
        }

        // Check run scripts for inline secrets
        if let Some(run_script) = &step.run {
            for (name, re) in SECRET_REGEXES.iter() {
                if let Some(mat) = re.find(run_script) {
                    let matched_str = mat.as_str();
                    let (line, col) =
                        PipelineParser::calculate_step_line_hint(raw_content, job_id, matched_str);
                    findings.push(Self::build_finding(
                        PipelineRuleId::CgPipe005,
                        file_path,
                        line,
                        col,
                        format!("{}/run", step_loc),
                        format!(
                            "Hardcoded secret ({}) detected inside step script: {}",
                            name,
                            Self::mask_secret(matched_str)
                        ),
                        "Remove hardcoded credentials from workflow run scripts and use secret injection.".to_string(),
                    ));
                }
            }
        }
    }

    pub fn mask_secret(secret: &str) -> String {
        let chars: Vec<char> = secret.chars().collect();
        if chars.len() <= 6 {
            "******".to_string()
        } else {
            let prefix_len = if secret.starts_with("ghp_") || secret.starts_with("gho_") {
                4
            } else {
                3
            };
            let prefix: String = chars[..prefix_len].iter().collect();
            let suffix: String = chars[chars.len() - 3..].iter().collect();
            format!("{}***{}", prefix, suffix)
        }
    }

    fn build_finding(
        rule: PipelineRuleId,
        file_path: &str,
        line: usize,
        column: usize,
        location_path: impl Into<String>,
        description: String,
        remediation: String,
    ) -> PipelineFinding {
        let loc_str = location_path.into();
        let mut hasher = Sha256::new();
        hasher.update(rule.as_str().as_bytes());
        hasher.update(file_path.as_bytes());
        hasher.update(loc_str.as_bytes());
        hasher.update(description.as_bytes());
        let fingerprint = aegix_core::hex_lower(hasher.finalize());

        PipelineFinding {
            rule_id: rule.as_str().to_string(),
            title: rule.title().to_string(),
            description,
            severity: rule.severity(),
            confidence: rule.confidence(),
            cwe: rule.cwe(),
            file_path: file_path.to_string(),
            line,
            column,
            location_path: loc_str,
            remediation,
            fingerprint,
        }
    }
}
