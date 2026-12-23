//! Executive metrics aggregator ingesting SARIF v2.1.0 telemetry.

#![deny(unsafe_code)]

use crate::error::UiError;
use crate::models::{
    ComplianceCategory, EngineCount, ExecutiveFindingSummary, ExecutiveReport, PostureGrade,
    PostureScore, SeverityCount,
};
use crate::traits::ReportAggregator;
use aegix_core::sarif::{SarifLevel, SarifLog};
use std::collections::HashMap;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Default, Clone)]
pub struct DefaultMetricsAggregator;

impl DefaultMetricsAggregator {
    pub fn new() -> Self {
        Self
    }

    fn classify_severity(rule_id: &str, level: &SarifLevel) -> &'static str {
        match level {
            SarifLevel::Error => {
                if rule_id.contains("SQLI")
                    || rule_id.contains("CMDI")
                    || rule_id.contains("SEC-AWS")
                    || rule_id.contains("SEC-OPENAI")
                    || rule_id.contains("SEC-STRIPE")
                {
                    "Critical"
                } else {
                    "High"
                }
            }
            SarifLevel::Warning => "Medium",
            SarifLevel::Note => "Low",
            SarifLevel::None => "Info",
        }
    }

    fn detect_engine(rule_id: &str, driver_name: &str) -> &'static str {
        if rule_id.starts_with("CG-SEC-") || rule_id.starts_with("CG-SECR-") {
            "Secrets"
        } else if rule_id.starts_with("CG-IAC-") || rule_id.starts_with("IAC") {
            "IaC Security"
        } else if rule_id.starts_with("CG-CLOUD-") {
            "Cloud Posture"
        } else if rule_id.starts_with("CG-PIPE-") || rule_id.starts_with("PIPELINE") {
            "CI/CD Pipeline"
        } else if rule_id.starts_with("CG-MOB-") || rule_id.starts_with("MOB") {
            "Mobile App"
        } else if rule_id.starts_with("CG-DOCKER") || rule_id.starts_with("CG-CONT-") {
            "Container"
        } else if rule_id.starts_with("CG-API-") || rule_id.starts_with("API-") {
            "API Contract"
        } else if rule_id.starts_with("CG-DAST-") {
            "DAST"
        } else if rule_id.starts_with("CG-NET-") {
            "Network"
        } else if rule_id.starts_with("RUSTSEC-")
            || rule_id.starts_with("GHSA-")
            || rule_id.starts_with("CVE-")
            || rule_id.starts_with("CG-SCA-")
        {
            "SCA"
        } else if rule_id.starts_with("CG-") {
            "SAST"
        } else if !driver_name.is_empty() {
            "Security Engine"
        } else {
            "General"
        }
    }

    fn calculate_posture_score(severities: &SeverityCount) -> PostureScore {
        let penalty = (severities.critical * 25)
            + (severities.high * 10)
            + (severities.medium * 3)
            + severities.low;

        let score = if penalty >= 100 {
            0
        } else {
            (100 - penalty) as u32
        };

        let grade = match score {
            90..=100 => PostureGrade::A,
            75..=89 => PostureGrade::B,
            60..=74 => PostureGrade::C,
            40..=59 => PostureGrade::D,
            _ => PostureGrade::F,
        };

        PostureScore {
            score,
            grade,
            label: grade.as_str().to_string(),
        }
    }

    fn has_cwe(props: Option<&serde_json::Value>, ids: &[u64]) -> bool {
        let Some(props) = props else {
            return false;
        };
        if let Some(cwe) = props.get("cwe") {
            if let Some(n) = cwe.as_u64() {
                if ids.contains(&n) {
                    return true;
                }
            } else if let Some(s) = cwe.as_str() {
                if ids
                    .iter()
                    .any(|id| s.eq_ignore_ascii_case(&format!("CWE-{id}")) || s == id.to_string())
                {
                    return true;
                }
            }
        }
        if let Some(cwes) = props.get("cwes").and_then(|v| v.as_array()) {
            for entry in cwes {
                if let Some(n) = entry.as_u64() {
                    if ids.contains(&n) {
                        return true;
                    }
                } else if let Some(s) = entry.as_str() {
                    if ids.iter().any(|id| {
                        s.eq_ignore_ascii_case(&format!("CWE-{id}")) || s == id.to_string()
                    }) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn generate_compliance_scorecard(
        injection_count: usize,
        auth_count: usize,
        hardening_count: usize,
        t1190_count: usize,
    ) -> Vec<ComplianceCategory> {
        vec![
            ComplianceCategory {
                framework: "OWASP Top 10 (2021)".to_string(),
                requirement: "A03:2021 - Injection (SQLi, CMDI, XSS)".to_string(),
                status: if injection_count == 0 {
                    "Passed".to_string()
                } else {
                    "Action Required".to_string()
                },
                finding_count: injection_count,
            },
            ComplianceCategory {
                framework: "OWASP Top 10 (2021)".to_string(),
                requirement: "A07:2021 - Identification & Authentication Failures".to_string(),
                status: if auth_count == 0 {
                    "Passed".to_string()
                } else {
                    "Review Needed".to_string()
                },
                finding_count: auth_count,
            },
            ComplianceCategory {
                framework: "CIS Benchmarks".to_string(),
                requirement: "Hardening & Least Privilege Access".to_string(),
                status: if hardening_count == 0 {
                    "Compliant".to_string()
                } else {
                    "Non-Compliant".to_string()
                },
                finding_count: hardening_count,
            },
            ComplianceCategory {
                framework: "MITRE ATT&CK".to_string(),
                requirement: "T1190 - Exploit Public-Facing Application".to_string(),
                status: if t1190_count == 0 {
                    "Clean".to_string()
                } else {
                    "Exposed".to_string()
                },
                finding_count: t1190_count,
            },
        ]
    }
}

impl ReportAggregator for DefaultMetricsAggregator {
    fn aggregate_sarif(
        &self,
        sarif: &SarifLog,
        target_name: &str,
    ) -> Result<ExecutiveReport, UiError> {
        let mut severities = SeverityCount::default();
        let mut engine_map: HashMap<String, usize> = HashMap::new();
        let mut top_findings = Vec::new();
        let mut injection_count = 0usize;
        let mut auth_count = 0usize;
        let mut hardening_count = 0usize;
        let mut t1190_count = 0usize;
        let mut attack_choke_points = 0usize;

        for run in &sarif.runs {
            let driver_name = run.tool.driver.name.as_str();

            for res in &run.results {
                let rule_id = res.rule_id.as_str();
                let props = res.properties.as_ref();
                let severity_str = Self::classify_severity(rule_id, &res.level);

                if rule_id.contains("SQLI")
                    || rule_id.contains("CMDI")
                    || rule_id.contains("XSS")
                    || rule_id.contains("INJ")
                    || Self::has_cwe(props, &[78, 79, 89, 94, 95])
                {
                    injection_count += 1;
                }
                if rule_id.contains("AUTH")
                    || rule_id.starts_with("CG-SEC-")
                    || rule_id.starts_with("CG-SECR-")
                    || rule_id == "CG-MOB-010"
                    || rule_id == "CG-API-001"
                    || rule_id.contains("KEY")
                    || rule_id.contains("JWT")
                    || Self::has_cwe(props, &[287, 306, 522, 798])
                {
                    auth_count += 1;
                }
                if rule_id.starts_with("CG-IAC-")
                    || rule_id.starts_with("CG-CONT-")
                    || rule_id.starts_with("CG-CLOUD-")
                    || rule_id.starts_with("CG-PIPE-")
                    || matches!(
                        rule_id,
                        "CG-MOB-001" | "CG-MOB-002" | "CG-MOB-005" | "CG-MOB-009"
                    )
                    || Self::has_cwe(props, &[250, 269, 732])
                {
                    hardening_count += 1;
                }
                let has_t1190_prop = props
                    .and_then(|p| p.get("mitreTechniques"))
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| arr.iter().any(|t| t.as_str() == Some("T1190")));
                if has_t1190_prop
                    || rule_id.starts_with("CG-API-")
                    || rule_id.starts_with("CG-DAST-")
                    || rule_id.starts_with("CG-SQLI-")
                    || rule_id.starts_with("CG-XSS-")
                    || rule_id.starts_with("CG-PATH-")
                    || rule_id.starts_with("CG-DESER-")
                    || rule_id.starts_with("RUSTSEC-")
                    || rule_id.starts_with("GHSA-")
                    || rule_id.starts_with("CVE-")
                    || Self::has_cwe(props, &[22, 79, 89, 502, 918, 1395])
                {
                    t1190_count += 1;
                }
                if props
                    .and_then(|p| p.get("chokePoint").or_else(|| p.get("isChokePoint")))
                    .and_then(|v| v.as_bool())
                    == Some(true)
                {
                    attack_choke_points += 1;
                }

                match severity_str {
                    "Critical" => severities.critical += 1,
                    "High" => severities.high += 1,
                    "Medium" => severities.medium += 1,
                    "Low" => severities.low += 1,
                    _ => severities.info += 1,
                }

                let engine = Self::detect_engine(rule_id, driver_name);
                *engine_map.entry(engine.to_string()).or_insert(0) += 1;

                let (file_path, line) = if let Some(loc) = res.locations.first() {
                    if let Some(ref phys) = loc.physical_location {
                        let path = phys.artifact_location.uri.clone();
                        let line = phys.region.as_ref().map(|r| r.start_line).unwrap_or(1);
                        (path, line)
                    } else {
                        ("unknown".to_string(), 1)
                    }
                } else {
                    ("unknown".to_string(), 1)
                };

                let remediation = if rule_id.contains("SQLI") {
                    "Use parameterized queries or ORM binding".to_string()
                } else if rule_id.contains("CMDI") {
                    "Pass arguments as argv arrays without shell interpolation".to_string()
                } else if rule_id.contains("SEC-") {
                    "Revoke token immediately and extract to environment variable".to_string()
                } else {
                    "Apply input validation and follow defensive security practices".to_string()
                };

                if top_findings.len() < 25 {
                    top_findings.push(ExecutiveFindingSummary {
                        id: format!("FINDING-{:04}", top_findings.len() + 1),
                        rule_id: rule_id.to_string(),
                        engine: engine.to_string(),
                        severity: severity_str.to_string(),
                        file_path,
                        line,
                        title: res.message.text.clone(),
                        remediation,
                    });
                }
            }
        }

        let mut engine_breakdown: Vec<EngineCount> = engine_map
            .into_iter()
            .map(|(engine, count)| EngineCount { engine, count })
            .collect();
        engine_breakdown.sort_by_key(|a| std::cmp::Reverse(a.count));

        let total_findings = severities.total();
        let posture = Self::calculate_posture_score(&severities);
        let compliance = Self::generate_compliance_scorecard(
            injection_count,
            auth_count,
            hardening_count,
            t1190_count,
        );

        Ok(ExecutiveReport {
            title: format!("Aegix Executive Security Report - {}", target_name),
            target: target_name.to_string(),
            generated_at: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            posture,
            total_findings,
            severities,
            engine_breakdown,
            compliance,
            top_findings,
            attack_choke_points,
        })
    }
}
