//! Supervised execution of Schemathesis CLI property-based fuzzing via aegix-proc.

use crate::error::ApiError;
use crate::fuzzer::build_scope_gate;
use crate::models::{ApiConfig, ApiFinding, ApiSpec};
use crate::parser::parse_spec_file;
use aegix_core::sarif::{Confidence, SarifLevel};
use aegix_net::ScopeProxy;
use aegix_proc::{execute_process, ProcessOptions};
use std::time::Duration;
use tracing::{debug, info, warn};
use url::Url;

fn build_schemathesis_args(config: &ApiConfig, target: &str, proxy_url: &str) -> Vec<String> {
    let mut args = vec![
        "run".to_string(),
        config.spec_path.to_string_lossy().to_string(),
        "--url".to_string(),
        target.to_string(),
        "--checks".to_string(),
        "all".to_string(),
        "--max-examples".to_string(),
        "50".to_string(),
        // Redirects are never followed, so a permitted host cannot bounce the
        // scanner into another origin.
        "--max-redirects".to_string(),
        "0".to_string(),
        // Route all requests through the scope-enforcing loopback proxy; this
        // pins the destination against DNS rebinding.
        "--proxy".to_string(),
        proxy_url.to_string(),
    ];

    if config.max_rps > 0 {
        // Schemathesis has its own scheduler; translate the engagement rate
        // limit so an external run obeys the same pacing as the internal fuzzer.
        args.push("--rate-limit".to_string());
        args.push(format!("{}/s", config.max_rps));
    }

    for h in &config.headers {
        args.push("--header".to_string());
        args.push(h.clone());
    }

    if config.insecure {
        // Skip TLS certificate verification. This must not disable response
        // schema validation (the previous mapping did exactly that).
        // Schemathesis 4.x takes a value for --tls-verify; there is no
        // --tls-no-verify flag.
        args.push("--tls-verify".to_string());
        args.push("false".to_string());
    }

    args
}

/// Return the state-changing operations that would make an external
/// Schemathesis run unsafe when `--allow-destructive` was not passed.
fn reject_destructive_operations(spec: &ApiSpec) -> Result<(), ApiError> {
    let mut blocked: Vec<String> = spec
        .operations
        .iter()
        .filter(|op| !matches!(op.method.as_str(), "GET" | "HEAD" | "OPTIONS"))
        .map(|op| format!("{} {}", op.method, op.path))
        .collect();

    if blocked.is_empty() {
        return Ok(());
    }

    blocked.sort();
    blocked.dedup();
    let total = blocked.len();
    let sample = blocked.into_iter().take(5).collect::<Vec<_>>().join(", ");
    let more = if total > 5 {
        format!(" (+{} more)", total - 5)
    } else {
        String::new()
    };

    Err(ApiError::DestructiveMethodsRequireOptIn(format!(
        "Schemathesis would exercise state-changing operations ({sample}{more}). \
         Pass --allow-destructive to permit this, or use a spec that contains only \
         GET/HEAD/OPTIONS operations."
    )))
}

/// Redact credential-bearing `--header` values before logging the argv.
fn redacted_schemathesis_args(args: &[String]) -> Vec<String> {
    let mut redacted = Vec::with_capacity(args.len());
    let mut redact_next = false;

    for arg in args {
        if redact_next {
            let header_name = arg
                .split_once(':')
                .map_or("<redacted>", |(name, _)| name.trim())
                .to_string();
            redacted.push(format!("{header_name}: <redacted>"));
            redact_next = false;
            continue;
        }

        redacted.push(arg.clone());
        if arg == "--header" || arg == "-H" {
            redact_next = true;
        }
    }

    redacted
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

        // A dry run must never bind a proxy or hand a live target to an external tool.
        if config.dry_run {
            let dry_args = build_schemathesis_args(config, target, "http://127.0.0.1:0");
            info!(
                "[DRY-RUN] Would execute Schemathesis: schemathesis {:?}",
                redacted_schemathesis_args(&dry_args)
            );
            return Ok(Vec::new());
        }

        // Schemathesis exercises every operation in the spec, including
        // POST/PUT/PATCH/DELETE. Enforce the destructive-method gate before
        // binding the loopback proxy or spawning Schemathesis.
        if !config.allow_destructive {
            let spec = parse_spec_file(&config.spec_path)?;
            reject_destructive_operations(&spec)?;
        }

        // Schemathesis resolves hostnames itself. Route its traffic through a
        // loopback proxy that re-validates every connection against the scope
        // gate, so DNS rebinding cannot redirect the scanner after pre-flight.
        let proxy = ScopeProxy::start(scope.clone())
            .await
            .map_err(|e| ApiError::Proxy(e.to_string()))?;
        let args = build_schemathesis_args(config, target, &proxy.url());

        info!(
            "Invoking supervised Schemathesis runner: schemathesis {:?}",
            redacted_schemathesis_args(&args)
        );

        let options = ProcessOptions::new("schemathesis", args)
            .with_timeout(Duration::from_secs(timeout_secs.max(1)))
            .with_max_output(max_output_bytes.max(1));

        let output = execute_process(options).await.map_err(|e| {
            warn!("Schemathesis execution could not be started: {}", e);
            ApiError::InvalidSpec(format!("Schemathesis execution failed to start: {e}"))
        })?;

        let stdout = &output.stdout;
        let stderr = &output.stderr;
        debug!(
            "Schemathesis exit code: {:?}, stdout lines: {}",
            output.exit_code,
            stdout.lines().count()
        );

        let findings = parse_schemathesis_output(stdout, stderr, config);
        if output.exit_code != Some(0) && findings.is_empty() {
            let snippet: String = stderr.trim().chars().take(400).collect();
            return Err(ApiError::InvalidSpec(format!(
                "Schemathesis exited with status {:?} and produced no parsed findings: {}",
                output.exit_code, snippet
            )));
        }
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
    fn test_schemathesis_args_pin_redirects_and_proxy() {
        let config = ApiConfig {
            max_rps: 17,
            ..ApiConfig::default()
        };
        let args =
            build_schemathesis_args(&config, "https://example.test", "http://127.0.0.1:54321");

        assert!(
            args.windows(2)
                .any(|w| w[0] == "--max-redirects" && w[1] == "0"),
            "redirects must be disabled: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--rate-limit" && w[1] == "17/s"),
            "max-rps must be propagated: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--max-examples" && w[1] == "50"),
            "example budget must use the Schemathesis 4.x flag: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--proxy" && w[1] == "http://127.0.0.1:54321"),
            "Schemathesis must use the scope proxy: {args:?}"
        );
    }

    #[test]
    fn test_insecure_maps_to_tls_verify_false() {
        let config = ApiConfig {
            target: Some("https://example.test".to_string()),
            insecure: true,
            ..ApiConfig::default()
        };
        let args =
            build_schemathesis_args(&config, "https://example.test", "http://127.0.0.1:54321");
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--tls-verify" && w[1] == "false"),
            "insecure must skip TLS verification: {args:?}"
        );
        assert!(
            !args.iter().any(|a| a.contains("validate-schema")),
            "insecure must not disable schema validation: {args:?}"
        );
    }

    #[test]
    fn test_destructive_operations_require_opt_in() {
        let spec = crate::parser::parse_spec_str(
            r#"
openapi: 3.0.0
info:
  title: POC
  version: "1.0"
paths:
  /users:
    get:
      responses:
        '200':
          description: ok
    post:
      responses:
        '201':
          description: created
"#,
            None,
        )
        .expect("valid spec");

        assert!(matches!(
            reject_destructive_operations(&spec),
            Err(ApiError::DestructiveMethodsRequireOptIn(_))
        ));
    }

    #[test]
    fn test_safe_operations_pass_destructive_gate() {
        let spec = crate::parser::parse_spec_str(
            r#"
openapi: 3.0.0
info:
  title: POC
  version: "1.0"
paths:
  /health:
    get:
      responses:
        '200':
          description: ok
"#,
            None,
        )
        .expect("valid spec");

        assert!(reject_destructive_operations(&spec).is_ok());
    }

    #[test]
    fn test_schemathesis_args_redact_headers() {
        let config = ApiConfig {
            headers: vec![
                "Authorization: Bearer SUPER_SECRET".to_string(),
                "X-API-Key: abc123".to_string(),
            ],
            ..ApiConfig::default()
        };
        let args =
            build_schemathesis_args(&config, "https://example.test", "http://127.0.0.1:54321");
        let redacted = redacted_schemathesis_args(&args).join(" ");

        assert!(!redacted.contains("SUPER_SECRET"));
        assert!(!redacted.contains("abc123"));
        assert!(redacted.contains("Authorization: <redacted>"));
        assert!(redacted.contains("X-API-Key: <redacted>"));
    }

    #[tokio::test]
    async fn test_schemathesis_dry_run_returns_before_spawn() {
        let config = ApiConfig {
            target: Some("http://127.0.0.1:1".to_string()),
            allow_localhost_unverified: true,
            schemathesis: true,
            dry_run: true,
            ..ApiConfig::default()
        };

        let result = SchemathesisRunner::run(&config, 5, 64 * 1024).await;
        assert!(matches!(result, Ok(ref findings) if findings.is_empty()));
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
