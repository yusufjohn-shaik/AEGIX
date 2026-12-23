use crate::checks::{
    check_active_reflection_with_headers, check_security_headers,
    check_sensitive_exposures_with_headers,
};
use crate::client::{DastClient, DEFAULT_TIMEOUT_MS};
use crate::error::DastError;
use crate::models::{DastAuditReport, DastFinding, DastTarget, FindingSeverity};
use crate::nuclei::run_supervised_nuclei_with_options;
use crate::rules::{evaluate_rules_with_headers, get_embedded_rules};
use crate::traits::DastScanner;
use aegix_core::sarif::{SarifLevel, SarifLog, SarifResult};
use aegix_net::ScopeGate;
use async_trait::async_trait;
use reqwest::Method;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

pub struct DastEngine {
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub max_rps: u32,
    pub use_nuclei: bool,
    /// Wall-clock limit for the supervised nuclei process.
    pub process_timeout_secs: u64,
    /// Maximum captured stdout/stderr from the supervised nuclei process.
    pub max_output_bytes: usize,
}

impl Default for DastEngine {
    fn default() -> Self {
        Self {
            concurrency: 10,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            max_rps: 25,
            use_nuclei: false,
            process_timeout_secs: 30,
            max_output_bytes: 10 * 1024 * 1024,
        }
    }
}

impl DastEngine {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency;
        self
    }

    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    #[must_use]
    pub fn with_max_rps(mut self, max_rps: u32) -> Self {
        self.max_rps = max_rps;
        self
    }

    #[must_use]
    pub fn with_nuclei(mut self, use_nuclei: bool) -> Self {
        self.use_nuclei = use_nuclei;
        self
    }

    /// Apply the `process` section of `aegix.yaml` to supervised subprocesses.
    #[must_use]
    pub fn with_process_limits(mut self, timeout_secs: u64, max_output_bytes: usize) -> Self {
        self.process_timeout_secs = timeout_secs.max(1);
        self.max_output_bytes = max_output_bytes.max(1);
        self
    }

    #[must_use]
    pub fn generate_sarif(&self, target_url: &str, findings: &[DastFinding]) -> SarifLog {
        let mut sarif = SarifLog::new("Aegix DAST Engine", "0.9.0");

        for finding in findings {
            let level = match finding.severity {
                FindingSeverity::Critical | FindingSeverity::High => SarifLevel::Error,
                FindingSeverity::Medium => SarifLevel::Warning,
                FindingSeverity::Low | FindingSeverity::Info => SarifLevel::Note,
            };

            let msg = format!(
                "{}: {}. Evidence: {}",
                finding.title, finding.description, finding.evidence
            );
            let mut result = SarifResult::new(&finding.id, level, msg);

            let loc_uri = format!("{}{}", target_url.trim_end_matches('/'), finding.endpoint);
            result.add_location(loc_uri, 1, None, None, None);
            result.properties = Some(serde_json::json!({
                "ruleName": finding.title,
                "remediation": finding.remediation,
                "targetAsset": target_url,
                "endpoint": finding.endpoint,
            }));
            result.compute_deterministic_fingerprint();

            if let Some(ref mut map) = result.partial_fingerprints {
                if let Some(hash) = map.get(aegix_core::sarif::FINGERPRINT_KEY).cloned() {
                    map.insert("deterministicSha256".to_string(), hash);
                }
            }

            sarif.add_result(result);
        }

        sarif
    }
}

#[async_trait]
impl DastScanner for DastEngine {
    async fn scan(
        &self,
        target: &DastTarget,
        scope: &ScopeGate,
    ) -> Result<DastAuditReport, DastError> {
        // Fail closed: no HTTP request without a verified scope (or explicit localhost mode).
        scope
            .require_authorized()
            .map_err(|e| DastError::ScopeViolation(e.to_string()))?;

        let client = DastClient::new(target, self.timeout_ms)?;
        let mut findings = Vec::new();
        let mut tested_count = 0;

        // Phase 1: Baseline Request & Security Header Check
        let is_https = target.url.scheme() == "https";
        let baseline_res = client
            .send_request(Method::GET, &target.url, Some(&target.headers), scope)
            .await;

        match baseline_res {
            Ok((_status, headers, _body)) => {
                tested_count += 1;
                let header_findings = check_security_headers(&headers, is_https, target.url.path());
                findings.extend(header_findings);
            }
            Err(e) => return Err(e),
        }

        // Compute inter-request pacing delay from configured max_rps.
        let rate_delay = if self.max_rps > 0 {
            Some(Duration::from_millis((1000 / self.max_rps as u64).max(1)))
        } else {
            None
        };

        // Phase 2: Sensitive Endpoint Discovery
        let semaphore = Arc::new(Semaphore::new(self.concurrency.max(1)));
        let exposure_findings = check_sensitive_exposures_with_headers(
            &client,
            &target.url,
            &target.headers,
            scope,
            semaphore.clone(),
            rate_delay,
        )
        .await?;
        tested_count += 5; // 5 sensitive paths probed
        findings.extend(exposure_findings);

        // Phase 3: Active Parameter Reflection Probes
        let reflection_findings = check_active_reflection_with_headers(
            &client,
            &target.url,
            &target.headers,
            scope,
            rate_delay,
        )
        .await?;
        tested_count += 6; // parameters tested
        findings.extend(reflection_findings);

        // Phase 4: Declarative Rules Evaluation
        let embedded_rules = get_embedded_rules();
        tested_count += embedded_rules.len();
        let rule_findings = evaluate_rules_with_headers(
            &client,
            &target.url,
            &embedded_rules,
            &target.headers,
            scope,
            rate_delay,
        )
        .await?;
        findings.extend(rule_findings);

        // Optional External Supervised Nuclei Runner (surface errors instead of swallowing them)
        if self.use_nuclei {
            let nuclei_findings = run_supervised_nuclei_with_options(
                &target.url,
                scope,
                self.process_timeout_secs,
                self.max_output_bytes,
                self.max_rps,
                &target.headers,
            )
            .await?;
            tested_count += nuclei_findings.len();
            findings.extend(nuclei_findings);
        }

        // Phase 5: SARIF Synthesis
        let sarif_log = self.generate_sarif(target.url.as_str(), &findings);

        Ok(DastAuditReport {
            target: target.url.to_string(),
            tested_endpoints_count: tested_count,
            findings,
            sarif_log,
        })
    }
}
