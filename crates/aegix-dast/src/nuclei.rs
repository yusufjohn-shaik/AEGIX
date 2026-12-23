use crate::error::DastError;
use crate::models::{DastFinding, FindingSeverity};
use aegix_net::{ScopeGate, ScopeProxy};
use aegix_proc::{execute_process, ProcessOptions};
use serde::Deserialize;
use std::time::Duration;
use url::Url;

/// Only HTTP templates may run: no file, network, DNS, or code templates.
fn build_nuclei_args(target_url: &Url, proxy_url: &str) -> Vec<String> {
    vec![
        "-u".to_string(),
        target_url.to_string(),
        "-jsonl".to_string(),
        "-silent".to_string(),
        "-no-interactsh".to_string(),
        "-disable-update-check".to_string(),
        "-disable-redirects".to_string(),
        "-proxy".to_string(),
        proxy_url.to_string(),
        "-pt".to_string(),
        "http".to_string(),
        "-stats=false".to_string(),
    ]
}

#[derive(Debug, Deserialize)]
struct NucleiFinding {
    #[serde(rename = "template-id")]
    template_id: Option<String>,
    info: Option<NucleiInfo>,
    #[serde(rename = "matched-at")]
    matched_at: Option<String>,
    #[serde(rename = "extracted-results")]
    extracted_results: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct NucleiInfo {
    name: Option<String>,
    severity: Option<String>,
    description: Option<String>,
    remediation: Option<String>,
}

pub async fn run_supervised_nuclei(
    target_url: &Url,
    scope: &ScopeGate,
    timeout_secs: u64,
    max_output_bytes: usize,
) -> Result<Vec<DastFinding>, DastError> {
    let empty_headers = std::collections::HashMap::new();
    run_supervised_nuclei_with_options(
        target_url,
        scope,
        timeout_secs,
        max_output_bytes,
        0,
        &empty_headers,
    )
    .await
}

pub async fn run_supervised_nuclei_with_options(
    target_url: &Url,
    scope: &ScopeGate,
    timeout_secs: u64,
    max_output_bytes: usize,
    max_rps: u32,
    headers: &std::collections::HashMap<String, String>,
) -> Result<Vec<DastFinding>, DastError> {
    // Nuclei resolves and connects on its own, so enforce the ScopeGate before
    // handing it a target. Redirects are disabled below to prevent a permitted
    // host from bouncing the scan into an internal network.
    scope
        .require_authorized()
        .map_err(|e| DastError::ScopeViolation(e.to_string()))?;
    let host = target_url
        .host_str()
        .ok_or_else(|| DastError::InvalidUrl("Target URL has no host".to_string()))?;
    let port = target_url
        .port_or_known_default()
        .ok_or_else(|| DastError::InvalidUrl("Target URL has no port".to_string()))?;
    scope
        .validate_target(host, port)
        .map_err(|e| DastError::ScopeViolation(e.to_string()))?;

    // Nuclei resolves hostnames itself, so route it through a loopback proxy
    // that re-validates every connection against the scope gate.
    let proxy = ScopeProxy::start(scope.clone())
        .await
        .map_err(|e| DastError::Proxy(e.to_string()))?;
    let mut args = build_nuclei_args(target_url, &proxy.url());
    if max_rps > 0 {
        args.push("-rl".to_string());
        args.push(max_rps.to_string());
    }
    for (k, v) in headers {
        args.push("-H".to_string());
        args.push(format!("{k}: {v}"));
    }

    let options = ProcessOptions::new("nuclei", args)
        .with_timeout(Duration::from_secs(timeout_secs.max(1)))
        .with_max_output(max_output_bytes.max(1));

    let output = execute_process(options)
        .await
        .map_err(|e| DastError::Subprocess(format!("Failed to execute nuclei: {}", e)))?;

    let mut findings = Vec::new();

    for line in output.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Ok(item) = serde_json::from_str::<NucleiFinding>(trimmed) {
            let id = item
                .template_id
                .unwrap_or_else(|| "NUCLEI-UNKNOWN".to_string());
            let title = item
                .info
                .as_ref()
                .and_then(|i| i.name.clone())
                .unwrap_or_else(|| id.clone());
            let description = item
                .info
                .as_ref()
                .and_then(|i| i.description.clone())
                .unwrap_or_else(|| "Nuclei finding".to_string());
            let remediation = item
                .info
                .as_ref()
                .and_then(|i| i.remediation.clone())
                .unwrap_or_else(|| "Remediate according to template recommendation.".to_string());

            let severity = match item.info.as_ref().and_then(|i| i.severity.as_deref()) {
                Some("critical") => FindingSeverity::Critical,
                Some("high") => FindingSeverity::High,
                Some("medium") => FindingSeverity::Medium,
                Some("low") => FindingSeverity::Low,
                _ => FindingSeverity::Info,
            };

            let endpoint = item
                .matched_at
                .unwrap_or_else(|| target_url.path().to_string());
            let evidence = item
                .extracted_results
                .map(|r| r.join(", "))
                .unwrap_or_else(|| "Matched template criteria".to_string());

            findings.push(DastFinding::new(
                id,
                title,
                description,
                severity,
                endpoint,
                evidence,
                remediation,
            ));
        }
    }

    if output.exit_code != Some(0) && findings.is_empty() {
        let snippet: String = output.stderr.trim().chars().take(400).collect();
        return Err(DastError::Subprocess(format!(
            "nuclei exited with status {:?}: {}",
            output.exit_code, snippet
        )));
    }

    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nuclei_args_disable_redirects_and_non_http_templates() {
        let url = Url::parse("https://example.com/").expect("valid url");
        let args = build_nuclei_args(&url, "http://127.0.0.1:12345");
        assert!(
            args.iter().any(|a| a == "-disable-redirects"),
            "redirects must be disabled: {args:?}"
        );
        assert!(
            args.windows(2).any(|w| w[0] == "-pt" && w[1] == "http"),
            "only HTTP templates may run: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "-proxy" && w[1] == "http://127.0.0.1:12345"),
            "external DNS resolution must be routed through the scope proxy: {args:?}"
        );
        assert!(args
            .windows(2)
            .any(|w| w[0] == "-u" && w[1] == url.as_str()));
    }

    #[tokio::test]
    async fn test_nuclei_rejects_out_of_scope_target_before_spawn() {
        let url = Url::parse("https://example.com/").expect("valid url");
        let scope = ScopeGate::localhost_unverified();
        let result = run_supervised_nuclei(&url, &scope, 5, 64 * 1024).await;
        match result {
            Err(DastError::ScopeViolation(_)) => {}
            other => panic!("expected ScopeViolation before spawn, got: {other:?}"),
        }
    }
}
