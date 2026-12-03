use aegix_core::sarif::{SarifLevel, SarifLog, SarifResult};
use aegix_graph::{
    AttackGraph, AttackNode, EdgeKind, GraphCorrelator, NodeKind, NodeLocation,
    StandardGraphCorrelator, StandardTelemetryIngester, TelemetryIngester,
};

#[test]
fn test_sarif_telemetry_ingestion() {
    let ingester = StandardTelemetryIngester::new();
    let mut graph = AttackGraph::new();

    let mut sarif = SarifLog::new("aegix-sast", "0.9.0");
    let mut r1 = SarifResult::new(
        "CG-SQLI-001",
        SarifLevel::Error,
        "SQL Injection vulnerability in user login",
    );
    r1.add_location("src/auth.rs", 42, Some(5), Some(42), Some(20));
    r1.with_tri_factor(9.8, 0.95, 0.90);

    let mut r2 = SarifResult::new(
        "CG-SEC-AWS-001",
        SarifLevel::Error,
        "Leaked AWS Access Key in configuration",
    );
    r2.add_location("config/prod.env", 12, None, None, None);

    sarif.add_result(r1);
    sarif.add_result(r2);

    let count = ingester
        .ingest_sarif(&mut graph, &sarif)
        .expect("ingestion succeeds");
    assert_eq!(count, 2);
    assert_eq!(graph.node_count(), 2);

    let kinds: Vec<NodeKind> = graph.nodes.values().map(|n| n.kind).collect();
    assert!(kinds.contains(&NodeKind::Vulnerability));
    assert!(kinds.contains(&NodeKind::Secret));
}

#[test]
fn test_five_tier_correlation_engine_requires_grounded_evidence() {
    let correlator = StandardGraphCorrelator::new();
    let mut graph = AttackGraph::new();

    let entrypoint = AttackNode::new(
        "ep",
        NodeKind::Entrypoint,
        "Public API",
        "HTTPS endpoint exposed",
        0.7,
        "aegix-net",
    )
    .with_location(NodeLocation {
        url_or_route: Some("https://api.example.com".to_string()),
        ..Default::default()
    });

    let service = AttackNode::new(
        "svc",
        NodeKind::Service,
        "Auth Service",
        "Service handling authentication",
        0.5,
        "aegix-api",
    )
    .with_location(NodeLocation {
        url_or_route: Some("https://api.example.com".to_string()),
        file_path: Some("src/api/auth.rs".to_string()),
        ..Default::default()
    });

    let vulnerability = AttackNode::new(
        "vuln",
        NodeKind::Vulnerability,
        "SQL Injection",
        "SQL injection in login handler",
        0.9,
        "aegix-sast",
    )
    .with_location(NodeLocation {
        file_path: Some("src/api/auth.rs".to_string()),
        line_number: Some(45),
        ..Default::default()
    })
    .with_metadata("rule_id", serde_json::json!("CG-SQLI-001"));

    let secret = AttackNode::new(
        "sec",
        NodeKind::Secret,
        "AWS Access Key",
        "Hardcoded production credential",
        0.95,
        "aegix-secret",
    )
    .with_location(NodeLocation {
        file_path: Some("src/api/auth.rs".to_string()),
        line_number: Some(60),
        ..Default::default()
    });

    let asset = AttackNode::new(
        "asset",
        NodeKind::Asset,
        "Production Database",
        "Customer records",
        0.9,
        "aegix-cloud",
    )
    .with_location(NodeLocation {
        file_path: Some("src/api/auth.rs".to_string()),
        line_number: Some(60),
        ..Default::default()
    });

    let impact = AttackNode::new(
        "impact",
        NodeKind::Impact,
        "Customer Data Exfiltration",
        "Production data breach",
        1.0,
        "aegix-graph",
    )
    .with_location(NodeLocation {
        file_path: Some("src/api/auth.rs".to_string()),
        ..Default::default()
    });

    for node in [entrypoint, service, vulnerability, secret, asset, impact] {
        graph.add_node(node);
    }

    let edges_created = correlator
        .correlate(&mut graph)
        .expect("correlate succeeds");
    assert_eq!(edges_created, 5);
    assert!(graph
        .adjacency
        .values()
        .flatten()
        .all(|edge| edge.evidence.is_some()));

    assert!(graph
        .out_edges(&"ep".into())
        .iter()
        .any(|edge| edge.kind == EdgeKind::Exposes && edge.target == "svc".into()));
    assert!(graph
        .out_edges(&"svc".into())
        .iter()
        .any(|edge| { edge.kind == EdgeKind::AllowsExploit && edge.target == "vuln".into() }));
    assert!(graph
        .out_edges(&"vuln".into())
        .iter()
        .any(|edge| { edge.kind == EdgeKind::LeadsToCredential && edge.target == "sec".into() }));
    assert!(graph
        .out_edges(&"sec".into())
        .iter()
        .any(|edge| edge.kind == EdgeKind::GrantsAccess && edge.target == "asset".into()));
    assert!(graph
        .out_edges(&"asset".into())
        .iter()
        .any(|edge| edge.kind == EdgeKind::ResultsIn && edge.target == "impact".into()));
}
