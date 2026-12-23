#![deny(unsafe_code)]

use aegix_core::sarif::{
    ArtifactLocation, Confidence, Location, PhysicalLocation, Region, SarifLevel, SarifResult,
};
use aegix_threat::catalog::StaticThreatCatalog;
use aegix_threat::mapper::ThreatMapper;
use aegix_threat::models::{MitreTactic, StrideCategory};
use aegix_threat::scorer::ThreatScorer;
use aegix_threat::traits::AttackMapper;
use serde_json::json;

#[test]
fn test_threat_mapper_sarif_enrichment() {
    let catalog = StaticThreatCatalog::new();
    let mapper = ThreatMapper::new(&catalog, &catalog);

    let mut result = SarifResult::new(
        "CG-SAST-SQLI",
        SarifLevel::Error,
        "Unsanitized user input passed directly to database query (CWE-89)",
    );
    result.confidence = Some(Confidence::High);
    result.locations = vec![Location {
        physical_location: Some(PhysicalLocation {
            artifact_location: ArtifactLocation {
                uri: "src/auth/login.rs".to_string(),
            },
            region: Some(Region {
                start_line: 42,
                start_column: Some(1),
                end_line: Some(42),
                end_column: Some(50),
            }),
        }),
    }];
    result.properties = Some(json!({
        "cvss": 8.8,
        "epss": 0.75,
        "reachability": 1.0,
        "triFactorScore": 6.6,
        "cwes": [89]
    }));

    let finding = mapper.map_sarif_result(&result);

    assert_eq!(finding.source_rule_id, "CG-SAST-SQLI");
    assert_eq!(finding.severity, SarifLevel::Error);
    assert_eq!(finding.confidence, Confidence::High);
    assert!(finding.tactics.contains(&MitreTactic::InitialAccess));
    assert!(finding.techniques.contains(&"T1190".to_string()));
    assert!(finding
        .stride_categories
        .contains(&StrideCategory::Tampering));
    assert_eq!(finding.file_path, Some("src/auth/login.rs".to_string()));
    assert_eq!(finding.line, Some(42));
    assert_eq!(finding.cvss_score, Some(8.8));
    assert_eq!(finding.tri_factor_score, Some(6.6));
    assert!(!finding.fingerprint.is_empty());
}

#[test]
fn test_threat_scorer_asymptotic_saturation() {
    let catalog = StaticThreatCatalog::new();
    let mapper = ThreatMapper::new(&catalog, &catalog);
    let scorer = ThreatScorer::default();

    let mut r1 = SarifResult::new("CG-SEC-001", SarifLevel::Error, "Leaked AWS Key");
    r1.confidence = Some(Confidence::High);
    r1.properties = Some(json!({ "cvss": 9.0 }));

    let f1 = mapper.map_sarif_result(&r1);

    // Single finding score should be >= base severity (9.0) and <= 10.0
    let score1 = scorer.score_technique(&[&f1]);
    assert!(score1 >= 9.0);
    assert!(score1 <= 10.0);

    // 10 accumulated findings should saturate smoothly without exceeding 10.0
    let ten_findings: Vec<&aegix_threat::models::ThreatFinding> = vec![&f1; 10];
    let score_saturated = scorer.score_technique(&ten_findings);
    assert_eq!(score_saturated, 10.0);
}

#[test]
fn test_scorer_aggregation() {
    let catalog = StaticThreatCatalog::new();
    let mapper = ThreatMapper::new(&catalog, &catalog);
    let scorer = ThreatScorer::default();

    let r1 = SarifResult::new("CG-SEC-001", SarifLevel::Error, "Leaked Key");
    let r2 = SarifResult::new("CG-API-003", SarifLevel::Warning, "Rate limit missing");

    let f1 = mapper.map_sarif_result(&r1);
    let f2 = mapper.map_sarif_result(&r2);

    let findings = vec![f1, f2];

    let stride_counts = ThreatScorer::count_by_stride(&findings);
    assert_eq!(
        stride_counts.get(&StrideCategory::InformationDisclosure),
        Some(&1)
    );
    assert_eq!(
        stride_counts.get(&StrideCategory::DenialOfService),
        Some(&1)
    );

    let tactic_counts = ThreatScorer::count_by_tactic(&findings);
    assert_eq!(tactic_counts.get(&MitreTactic::CredentialAccess), Some(&1));
    assert_eq!(tactic_counts.get(&MitreTactic::Impact), Some(&1));

    let tech_scores = scorer.aggregate_technique_scores(&findings);
    assert!(tech_scores.contains_key("T1552"));
    assert!(tech_scores.contains_key("T1499"));
}

#[test]
fn test_mapper_reads_singular_cwe_and_rule_name_and_navigator_defaults() {
    use aegix_threat::models::MitreMatrixDomain;
    use aegix_threat::navigator::NavigatorGenerator;

    let catalog = StaticThreatCatalog::new();
    let mapper = ThreatMapper::new(&catalog, &catalog);

    let mut r = SarifResult::new("CG-SQLI-001", SarifLevel::Error, "SQL injection");
    r.properties = Some(json!({
        "ruleName": "SQL Injection via String Formatting",
        "cwe": "CWE-89"
    }));
    let finding = mapper.map_sarif_result(&r);
    assert_eq!(finding.title, "SQL Injection via String Formatting");
    assert!(finding.cwe_ids.contains(&89));
    assert!(finding.techniques.contains(&"T1190".to_string()));
    assert!(finding
        .stride_categories
        .contains(&StrideCategory::Tampering));

    // Cloud and Container domains must serialize to official Navigator domain enterprise-attack
    assert_eq!(MitreMatrixDomain::CloudAttack.as_str(), "enterprise-attack");
    assert_eq!(
        MitreMatrixDomain::ContainerAttack.as_str(),
        "enterprise-attack"
    );
    assert_eq!(MitreMatrixDomain::MobileAttack.as_str(), "mobile-attack");

    // Empty tactics must fall back to a valid tactic slug, not a domain string
    let mut no_tactic = finding.clone();
    no_tactic.tactics.clear();
    let layer = NavigatorGenerator::default().generate_layer(
        "Test",
        MitreMatrixDomain::CloudAttack,
        &[no_tactic],
    );
    assert_eq!(layer.domain, "enterprise-attack");
    assert_eq!(layer.techniques[0].tactic, "initial-access");

    // Real SCA and mobile rule IDs map accurately
    let (sca_tactics, sca_techs) = catalog.map_finding_to_techniques("RUSTSEC-2023-0001", &[]);
    assert!(sca_tactics.contains(&MitreTactic::InitialAccess));
    assert!(sca_techs.contains(&"T1195".to_string()));

    let (mob_tactics, mob_techs) = catalog.map_finding_to_techniques("CG-MOB-001", &[]);
    assert!(mob_tactics.contains(&MitreTactic::DefenseEvasion));
    assert!(mob_techs.contains(&"T1562".to_string()));

    let (mob4_tactics, mob4_techs) = catalog.map_finding_to_techniques("CG-MOB-004", &[]);
    assert!(mob4_tactics.contains(&MitreTactic::PrivilegeEscalation));
    assert!(mob4_techs.contains(&"T1068".to_string()));
}
