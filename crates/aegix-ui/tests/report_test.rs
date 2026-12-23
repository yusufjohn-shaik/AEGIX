//! Tests for `aegix-ui` executive metrics aggregator and HTML generator.

#![deny(unsafe_code)]

use aegix_core::sarif::{SarifLevel, SarifLog, SarifResult};
use aegix_ui::{
    DashboardRenderer, DefaultHtmlReportGenerator, DefaultMetricsAggregator,
    DefaultTerminalDashboard, ReportAggregator, ReportGenerator,
};

fn strip_ansi(input: &str) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn create_sample_sarif() -> SarifLog {
    let mut log = SarifLog::new("aegix-sast", "0.9.0");

    // 1. SQL Injection (Critical)
    let mut res1 = SarifResult::new(
        "CG-SQLI-001",
        SarifLevel::Error,
        "Unsanitized input concatenated into SQL query",
    );
    res1.add_location("src/db.rs", 42, Some(5), Some(42), None);
    log.add_result(res1);

    // 2. AWS Key (Critical)
    let mut res2 = SarifResult::new(
        "CG-SEC-AWS-001",
        SarifLevel::Error,
        "Plaintext AWS Secret Access Key",
    );
    res2.add_location("config/aws.env", 10, Some(1), Some(10), None);
    log.add_result(res2);

    log
}

#[test]
fn test_metrics_aggregation() {
    let sarif = create_sample_sarif();
    let aggregator = DefaultMetricsAggregator::new();
    let report = aggregator
        .aggregate_sarif(&sarif, "test-target")
        .expect("aggregation succeeds");

    assert_eq!(report.target, "test-target");
    assert_eq!(report.total_findings, 2);
    assert_eq!(report.severities.critical, 2);
    assert_eq!(report.severities.high, 0);
    // 100 - (2 * 25) = 50 -> Grade D
    assert_eq!(report.posture.score, 50);
    assert_eq!(report.posture.grade, aegix_ui::PostureGrade::D);
    assert!(report.engine_breakdown.iter().any(|e| e.engine == "SAST"));
    assert!(report
        .engine_breakdown
        .iter()
        .any(|e| e.engine == "Secrets"));
    assert_eq!(report.top_findings.len(), 2);
    assert_eq!(report.compliance.len(), 4);
}

#[test]
fn test_html_report_generation() {
    let sarif = create_sample_sarif();
    let aggregator = DefaultMetricsAggregator::new();
    let report = aggregator
        .aggregate_sarif(&sarif, "test-target")
        .expect("aggregation succeeds");

    let generator = DefaultHtmlReportGenerator::new();
    let html = generator
        .generate_html(&report)
        .expect("HTML generation succeeds");

    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Aegix Executive Security Report - test-target"));
    assert!(html.contains("Grade: D"));
    assert!(html.contains("posture-gauge"));
    assert!(html.contains("CG-SQLI-001"));
    assert!(html.contains("CG-SEC-AWS-001"));
    assert!(html.contains("@media print"));
    assert!(html.contains("OWASP Top 10"));
    assert!(html.contains("CIS Benchmarks"));
}

#[test]
fn test_terminal_dashboard_rendering() {
    let sarif = create_sample_sarif();
    let aggregator = DefaultMetricsAggregator::new();
    let report = aggregator
        .aggregate_sarif(&sarif, "test-target")
        .expect("aggregation succeeds");

    let dashboard = DefaultTerminalDashboard::new(false);
    let rendered = dashboard
        .render_dashboard(&report)
        .expect("dashboard renders");

    assert!(rendered.contains("SECURITY POSTURE SCORE"));
    assert!(rendered.contains("Total Findings: 2"));
    assert!(rendered.contains("Critical: 2"));
    assert!(rendered.contains("OWASP Top 10"));
    assert!(rendered.contains("CG-SQLI-001"));
}

#[test]
fn test_terminal_dashboard_rows_have_uniform_width_with_ansi() {
    let sarif = create_sample_sarif();
    let aggregator = DefaultMetricsAggregator::new();
    let report = aggregator
        .aggregate_sarif(&sarif, "test-target")
        .expect("aggregation succeeds");

    let dashboard = DefaultTerminalDashboard::new(true);
    let rendered = dashboard
        .render_dashboard(&report)
        .expect("dashboard renders");

    let widths: Vec<usize> = rendered
        .lines()
        .map(|line| unicode_width::UnicodeWidthStr::width(strip_ansi(line).as_str()))
        .collect();

    assert!(!widths.is_empty());
    assert!(
        widths.iter().all(|width| *width == 80),
        "dashboard rows must all be 80 columns: {widths:?}"
    );
}

#[test]
fn test_html_report_escapes_untrusted_fields() {
    use aegix_ui::{
        ComplianceCategory, EngineCount, ExecutiveFindingSummary, ExecutiveReport, PostureGrade,
        PostureScore, SeverityCount,
    };

    let payload = r#"<img src=x onerror=alert(document.domain)>"#;
    let report = ExecutiveReport {
        title: format!("Report {payload}"),
        target: format!("/repo/{payload}.py"),
        generated_at: format!("2026-12-03 {payload}"),
        posture: PostureScore {
            score: 40,
            grade: PostureGrade::D,
            label: format!("Elevated {payload}"),
        },
        total_findings: 1,
        severities: SeverityCount {
            critical: 1,
            ..SeverityCount::default()
        },
        engine_breakdown: vec![EngineCount {
            engine: format!("SAST {payload}"),
            count: 1,
        }],
        compliance: vec![ComplianceCategory {
            framework: format!("OWASP {payload}"),
            requirement: format!("A01 {payload}"),
            status: format!("Failed {payload}"),
            finding_count: 1,
        }],
        top_findings: vec![ExecutiveFindingSummary {
            id: "finding-1".to_string(),
            rule_id: format!("CG-XSS {payload}"),
            engine: format!("SAST {payload}"),
            severity: format!("High {payload}"),
            file_path: format!("src/{payload}.py"),
            line: 7,
            title: format!("Stored XSS {payload}"),
            remediation: format!("Escape output {payload}"),
        }],
        attack_choke_points: 0,
    };

    let html = DefaultHtmlReportGenerator::new()
        .generate_html(&report)
        .expect("HTML generation succeeds");

    assert!(
        !html.contains("<img src=x onerror=alert(document.domain)>"),
        "raw markup must never reach the report"
    );
    assert!(
        html.contains("&lt;img src=x onerror=alert(document.domain)&gt;"),
        "untrusted fields must be entity-escaped"
    );
    assert!(
        html.contains("CG-XSS &lt;img src=x onerror=alert(document.domain)&gt;"),
        "rule IDs must be escaped in the findings table"
    );
}

#[test]
fn test_engine_detection_compliance_and_no_fabricated_choke_points() {
    let mut sarif = SarifLog::new("aegix-all", "1.1.1");

    let mut iac = SarifResult::new("CG-IAC-001", SarifLevel::Error, "Privileged pod");
    iac.properties = Some(serde_json::json!({ "cwe": 250, "cwes": [250] }));
    sarif.add_result(iac);

    let mut pipe = SarifResult::new("CG-PIPE-002", SarifLevel::Error, "Script injection");
    pipe.properties = Some(serde_json::json!({ "cwe": 78 }));
    sarif.add_result(pipe);

    let mut sca = SarifResult::new("RUSTSEC-2023-0001", SarifLevel::Error, "Memory bug");
    sca.properties = Some(serde_json::json!({ "cwe": 1395 }));
    sarif.add_result(sca);

    let mob = SarifResult::new("CG-MOB-004", SarifLevel::Warning, "Exported IPC");
    sarif.add_result(mob);

    let mut api = SarifResult::new("CG-API-001", SarifLevel::Error, "Missing auth");
    api.properties = Some(serde_json::json!({ "cwe": 306 }));
    sarif.add_result(api);

    let report = DefaultMetricsAggregator::new()
        .aggregate_sarif(&sarif, "polyglot")
        .expect("aggregation succeeds");

    for expected in [
        "IaC Security",
        "CI/CD Pipeline",
        "SCA",
        "Mobile App",
        "API Contract",
    ] {
        assert!(
            report.engine_breakdown.iter().any(|e| e.engine == expected),
            "missing engine {expected} in {:?}",
            report.engine_breakdown
        );
    }
    // No choke-point property set -> must be 0, never fabricated from critical/2.
    assert_eq!(report.attack_choke_points, 0);

    // Compliance counts reflect matching findings, not blanket severity buckets.
    let owasp_a03 = report
        .compliance
        .iter()
        .find(|c| c.requirement.contains("A03:2021"))
        .unwrap();
    assert_eq!(owasp_a03.finding_count, 1); // CG-PIPE-002 (CWE-78)
    let cis = report
        .compliance
        .iter()
        .find(|c| c.framework == "CIS Benchmarks")
        .unwrap();
    assert_eq!(cis.finding_count, 2); // CG-IAC-001 + CG-PIPE-002
}
