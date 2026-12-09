//! Supervised execution of Schemathesis CLI property-based fuzzing via aegix-proc.

use crate::error::ApiError;
use crate::fuzzer::build_scope_gate;
use crate::models::{ApiConfig, ApiFinding};
use aegix_core::sarif::{Confidence, SarifLevel};
use aegix_proc::{execute_process, ProcessOptions};
use std::time::Duration;
use tracing::{debug, info, warn};
use url::Url;

fn build_schemathesis_args(config: &ApiConfig, target: &str) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        config.spec_path.to_string_lossy().to_string(),
        "--url".to_string(),
        target.to_string(),
        "--checks".to_string(),
        "all".to_string(),
        "--hypothesis-max-examples".to_string(),
        "50".to_string(),
    ];

    for h in &config.headers {
        args.push("--header".to_string());
        args.push(h.clone());
    }

    if config.insecure {
        // Skip TLS certificate verification. This must not disable response
        // schema validation (the previous mapping did exactly that).
        args.push("--tls-no-verify".to_string());
    }

    args
}

/// Supervised Schemathesis property-based fuzzing runner.
pub struct SchemathesisRunner;

impl SchemathesisRunner {
    /// Execute Schemathesis against target if the CLI tool is installed.
    pub async fn run(
        config: &ApiConfig,
        timeout_secs: u64,
        max_output_bytes: usize,
    ) -> Result<Vec<ApiFinding>, ApiError> {
        let target = match &config.target {
            Some(t) => t,
            None => return Err(ApiError::TargetUrlRequired),
        };

        // Schemathesis performs its own network requests, so enforce the
        // ScopeGate here before handing it a URL.
        let target_url = Url::parse(target)
            .map_err(|e| ApiError::InvalidTargetUrl(format!("{}: {}", target, e)))?;
        let scope = build_scope_gate(config, &target_url)?;
        let host = target_url
            .host_str()
            .ok_or_else(|| ApiError::InvalidTargetUrl("Target URL has no host".to_string()))?;
        let port = target_url.port_or_known_default().ok_or_else(|| {
            ApiError::InvalidTargetUrl("Target URL has no known port".to_string())
        })?;
        scope
            .validate_target(host, port)
            .map_err(|e| ApiError::ScopeViolation(e.to_string()))?;

        let args = build_schemathesis_args(config, target);

        info!(
            "Invoking supervised Schemathesis runner: schemathesis {:?}",
            args
        );

        let options = ProcessOptions::new("schemathesis", args)
            .with_timeout(Duration::from_secs(timeout_secs.max(1)))
            .with_max_output(max_output_bytes.max(1));

        let output = match execute_process(options).await {
            Ok(out) => out,
            Err(e) => {
                warn!("Schemathesis execution could not be started: {}", e);
                return Ok(Vec::new());
            }
        };

        let stdout = &output.stdout;
        let stderr = &output.stderr;
        debug!(
            "Schemathesis exit code: {:?}, stdout lines: {}",
            output.exit_code,
            stdout.lines().count()
        );

        let findings = parse_schemathesis_output(stdout, stderr, config);
        Ok(findings)
    }
}

fn parse_schemathesis_output(stdout: &str, _stderr: &str, config: &ApiConfig) -> Vec<ApiFinding> {
    let mut findings = Vec::new();

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.contains("FAILED") || trimmed.contains("FAILURE") {
            if trimmed.contains("500") || trimmed.contains("Server error") {
                findings.push(ApiFinding {
                    rule_id: "CG-API-008".to_string(),
                    title: "Schemathesis: Server 500 Crash Under Property-Based Fuzzing".to_string(),
                    description: format!(
                        "Schemathesis property-based fuzzing triggered unhandled server crash: {}",
                        trimmed
                    ),
                    severity: SarifLevel::Error,
                    confidence: Confidence::High,
                    cwe: 703,
                    path: config.spec_path.to_string_lossy().to_string(),
                    method: None,
                    line_hint: Some(1),
                    json_pointer: "/paths".to_string(),
                    remediation: "Review server logs for the failing payload and enforce defensive validation."
                        .to_string(),
                });
            } else if trimmed.contains("schema") || trimmed.contains("conformance") {
                findings.push(ApiFinding {
                    rule_id: "CG-API-009".to_string(),
                    title: "Schemathesis: Response Schema Drift Detected".to_string(),
                    description: format!(
                        "Schemathesis detected live response schema violation: {}",
                        trimmed
                    ),
                    severity: SarifLevel::Warning,
                    confidence: Confidence::High,
                    cwe: 703,
                    path: config.spec_path.to_string_lossy().to_string(),
                    method: None,
                    line_hint: Some(1),
                    json_pointer: "/paths".to_string(),
                    remediation:
                        "Update the OpenAPI response schema or fix backend response serialization."
                            .to_string(),
                });
            }
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_insecure_maps_to_tls_no_verify() {
        let config = ApiConfig {
            target: Some("https://example.test".to_string()),
            insecure: true,
            ..ApiConfig::default()
        };
        let args = build_schemathesis_args(&config, "https://example.test");
        assert!(
            args.iter().any(|a| a == "--tls-no-verify"),
            "insecure must skip TLS verification: {args:?}"
        );
        assert!(
            !args.iter().any(|a| a.contains("validate-schema")),
            "insecure must not disable schema validation: {args:?}"
        );
    }

    #[tokio::test]
    async fn test_schemathesis_requires_scope_before_spawn() {
        let config = ApiConfig {
            target: Some("https://example.com".to_string()),
            schemathesis: true,
            ..ApiConfig::default()
        };
        let result = SchemathesisRunner::run(&config, 5, 64 * 1024).await;
        match result {
            Err(ApiError::ScopeViolation(_)) => {}
            other => panic!("expected ScopeViolation before spawn, got: {other:?}"),
        }
    }
}
