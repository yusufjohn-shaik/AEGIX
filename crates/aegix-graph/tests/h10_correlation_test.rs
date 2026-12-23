//! H10 regressions: attack paths must be grounded in telemetry evidence.

use aegix_core::sarif::{
    ArtifactLocation, CodeFlow, Location, PhysicalLocation, Region, SarifLevel, SarifLog,
    SarifResult, ThreadFlow, ThreadFlowLocation,
};
use aegix_graph::{
    AttackEdge, AttackGraph, AttackNode, EdgeKind, GraphCorrelator, NodeId, NodeKind, NodeLocation,
    StandardGraphCorrelator, StandardTelemetryIngester, TelemetryIngester,
};

fn node_id_by_rule(graph: &AttackGraph, rule_id: &str) -> NodeId {
    graph
        .nodes
        .values()
        .find(|node| {
            node.metadata
                .get("rule_id")
                .and_then(|value| value.as_str())
                == Some(rule_id)
        })
        .map(|node| node.id.clone())
        .unwrap_or_else(|| panic!("node with rule_id {rule_id} not found"))
}

fn flow_step(uri: &str, line: usize) -> ThreadFlowLocation {
    ThreadFlowLocation {
        location: Location {
            physical_location: Some(PhysicalLocation {
                artifact_location: ArtifactLocation {
                    uri: uri.to_string(),
                },
                region: Some(Region {
                    start_line: line,
                    start_column: None,
                    end_line: None,
                    end_column: None,
                }),
            }),
        },
        step: None,
        importance: None,
    }
}

fn add_code_flow(result: &mut SarifResult, steps: &[(&str, usize)]) {
    result.add_code_flow(CodeFlow {
        message: None,
        thread_flows: vec![ThreadFlow {
            message: None,
            locations: steps
                .iter()
                .map(|(uri, line)| flow_step(uri, *line))
                .collect(),
        }],
    });
}

#[test]
fn test_cg_rule_prefix_classification() {
    let ingester = StandardTelemetryIngester::new();
    let mut graph = AttackGraph::new();
    let mut sarif = SarifLog::new("aegix-scan", "0.9.0");

    let cases = [
        (
            "CG-SEC-AWS-001",
            "Hardcoded AWS access key",
            "config/prod.env",
            NodeKind::Secret,
        ),
        (
            "CG-NET-PORT-OPEN",
            "Public HTTPS endpoint exposed",
            "https://api.example.com",
            NodeKind::Entrypoint,
        ),
        (
            "CG-SQLI-001",
            "SQL injection in login handler",
            "src/auth.rs",
            NodeKind::Vulnerability,
        ),
        (
            "CG-CMDI-001",
            "Command injection in ping helper",
            "src/ping.rs",
            NodeKind::Vulnerability,
        ),
        (
            "CG-CLOUD-001",
            "IAM wildcard grants administrative privilege",
            "cloud/iam.json",
            NodeKind::Privilege,
        ),
        (
            "CG-CLOUD-004",
            "Unencrypted storage bucket",
            "cloud/storage.json",
            NodeKind::Asset,
        ),
        (
            "CG-DAST-EXPO-ACTUATOR",
            "Exposed Spring actuator endpoint",
            "https://api.example.com/actuator",
            NodeKind::Entrypoint,
        ),
        (
            "CG-DAST-HDR-CSP",
            "Missing Content-Security-Policy header",
            "https://api.example.com",
            NodeKind::Vulnerability,
        ),
        (
            "CG-NET-UNENCRYPTED-SERVICE",
            "Service accepts plaintext HTTP",
            "https://api.example.com",
            NodeKind::Vulnerability,
        ),
        (
            "CG-IAC-001",
            "Privileged container allowed",
            "k8s/deployment.yaml",
            NodeKind::Privilege,
        ),
        (
            "CG-IAC-005",
            "Missing CPU and memory limits",
            "k8s/deployment.yaml",
            NodeKind::Asset,
        ),
        (
            "CG-IAC-009",
            "Plaintext sensitive secret in IaC",
            "terraform/secrets.tf",
            NodeKind::Secret,
        ),
        (
            "CG-CONT-001",
            "Container process runs as root",
            "Dockerfile",
            NodeKind::Privilege,
        ),
        (
            "CG-CONT-003",
            "Dangerous pipe from curl to shell",
            "Dockerfile",
            NodeKind::Vulnerability,
        ),
        (
            "CG-CONT-004",
            "Hardcoded secret in ENV directive",
            "Dockerfile",
            NodeKind::Secret,
        ),
        (
            "CG-PIPE-003",
            "Excessive GITHUB_TOKEN permissions",
            ".github/workflows/ci.yml",
            NodeKind::Privilege,
        ),
        (
            "CG-PIPE-005",
            "Plaintext secret in workflow",
            ".github/workflows/ci.yml",
            NodeKind::Secret,
        ),
        (
            "CG-MOB-003",
            "Cleartext HTTP traffic permitted",
            "android/AndroidManifest.xml",
            NodeKind::Vulnerability,
        ),
        (
            "CG-MOB-005",
            "Dangerous permissions requested",
            "android/AndroidManifest.xml",
            NodeKind::Privilege,
        ),
        (
            "CG-MOB-010",
            "Hardcoded secrets in mobile package",
            "ios/Info.plist",
            NodeKind::Secret,
        ),
        (
            "CG-RULE-DOCKER-API",
            "Unauthenticated Docker daemon API exposure",
            "https://api.example.com/version",
            NodeKind::Entrypoint,
        ),
        (
            "CG-API-003",
            "Unauthenticated direct object access",
            "openapi.yaml",
            NodeKind::Vulnerability,
        ),
    ];

    for (rule, message, uri, _) in cases {
        let mut result = SarifResult::new(rule, SarifLevel::Warning, message);
        result.add_location(uri, 1, None, None, None);
        sarif.add_result(result);
    }

    ingester
        .ingest_sarif(&mut graph, &sarif)
        .expect("ingestion succeeds");

    for (rule, _, _, expected) in cases {
        let node = graph
            .nodes
            .values()
            .find(|node| {
                node.metadata
                    .get("rule_id")
                    .and_then(|value| value.as_str())
                    == Some(rule)
            })
            .unwrap_or_else(|| panic!("missing node for {rule}"));
        assert_eq!(node.kind, expected, "wrong node kind for {rule}");
    }
}

#[test]
fn test_unrelated_findings_do_not_form_attack_paths() {
    let ingester = StandardTelemetryIngester::new();
    let correlator = StandardGraphCorrelator::new();
    let mut graph = AttackGraph::new();

    let mut sarif = SarifLog::new("aegix-scan", "0.9.0");

    let mut vuln = SarifResult::new(
        "CG-SQLI-001",
        SarifLevel::Error,
        "SQL injection in billing handler",
    );
    vuln.add_location("src/billing.py", 10, None, None, None);
    sarif.add_result(vuln);

    let mut secret = SarifResult::new("CG-SEC-AWS-001", SarifLevel::Error, "Hardcoded AWS key");
    secret.add_location("config/prod.env", 3, None, None, None);
    sarif.add_result(secret);

    ingester.ingest_sarif(&mut graph, &sarif).unwrap();

    let nodes_before = graph.node_count();
    let edges = correlator.correlate(&mut graph).unwrap();

    assert_eq!(edges, 0, "unrelated findings must not be cross-joined");
    assert_eq!(
        graph.node_count(),
        nodes_before,
        "no synthetic nodes allowed"
    );
    assert!(!graph.nodes.values().any(|node| matches!(
        node.kind,
        NodeKind::Service | NodeKind::Asset | NodeKind::Impact
    )));
}

#[test]
fn test_cartesian_edges_are_not_created_between_independent_chains() {
    let correlator = StandardGraphCorrelator::new();
    let mut graph = AttackGraph::new();

    for (suffix, host) in [("a", "https://a.example"), ("b", "https://b.example")] {
        let file = format!("src/{suffix}.py");
        let entrypoint = AttackNode::new(
            format!("ep-{suffix}"),
            NodeKind::Entrypoint,
            format!("Entrypoint {suffix}"),
            "Public endpoint",
            0.7,
            "test",
        )
        .with_location(NodeLocation {
            url_or_route: Some(host.to_string()),
            ..Default::default()
        });
        let service = AttackNode::new(
            format!("svc-{suffix}"),
            NodeKind::Service,
            format!("Service {suffix}"),
            "Backend service",
            0.5,
            "test",
        )
        .with_location(NodeLocation {
            url_or_route: Some(host.to_string()),
            file_path: Some(file.clone()),
            ..Default::default()
        });
        let vulnerability = AttackNode::new(
            format!("vuln-{suffix}"),
            NodeKind::Vulnerability,
            format!("SQLi {suffix}"),
            "SQL injection",
            0.9,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some(file.clone()),
            line_number: Some(10),
            ..Default::default()
        })
        .with_metadata("rule_id", serde_json::json!("CG-SQLI-001"));
        let secret = AttackNode::new(
            format!("sec-{suffix}"),
            NodeKind::Secret,
            format!("Secret {suffix}"),
            "Credential",
            0.9,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some(file.clone()),
            line_number: Some(20),
            ..Default::default()
        });
        let asset = AttackNode::new(
            format!("asset-{suffix}"),
            NodeKind::Asset,
            format!("Asset {suffix}"),
            "Data store",
            0.9,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some(file.clone()),
            line_number: Some(20),
            ..Default::default()
        });
        let impact = AttackNode::new(
            format!("impact-{suffix}"),
            NodeKind::Impact,
            format!("Impact {suffix}"),
            "Data loss",
            1.0,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some(file),
            ..Default::default()
        });

        for node in [entrypoint, service, vulnerability, secret, asset, impact] {
            graph.add_node(node);
        }
    }

    let edges = correlator.correlate(&mut graph).unwrap();
    assert_eq!(edges, 10, "each chain must produce exactly five edges");

    for suffix in ["a", "b"] {
        let expected = [
            (
                format!("ep-{suffix}"),
                format!("svc-{suffix}"),
                EdgeKind::Exposes,
            ),
            (
                format!("svc-{suffix}"),
                format!("vuln-{suffix}"),
                EdgeKind::AllowsExploit,
            ),
            (
                format!("vuln-{suffix}"),
                format!("sec-{suffix}"),
                EdgeKind::LeadsToCredential,
            ),
            (
                format!("sec-{suffix}"),
                format!("asset-{suffix}"),
                EdgeKind::GrantsAccess,
            ),
            (
                format!("asset-{suffix}"),
                format!("impact-{suffix}"),
                EdgeKind::ResultsIn,
            ),
        ];

        for (source, target, kind) in expected {
            let out = graph.out_edges(&NodeId::from(source.as_str()));
            assert_eq!(out.len(), 1, "{source} must not connect to the other chain");
            assert_eq!(out[0].target, NodeId::from(target.as_str()));
            assert_eq!(out[0].kind, kind);
            assert!(out[0].evidence.is_some());
        }
    }
}

#[test]
fn test_code_flow_grounds_vulnerability_to_secret() {
    let ingester = StandardTelemetryIngester::new();
    let correlator = StandardGraphCorrelator::new();
    let mut graph = AttackGraph::new();

    let mut sarif = SarifLog::new("aegix-sast", "0.9.0");

    let mut vuln = SarifResult::new(
        "CUSTOM-TAINT-01",
        SarifLevel::Error,
        "Tainted value reached sink",
    );
    vuln.add_location("src/db.py", 10, None, None, None);
    add_code_flow(
        &mut vuln,
        &[
            ("https://api.example.com/login", 1),
            ("config/secrets.env", 5),
        ],
    );
    sarif.add_result(vuln);

    let mut secret = SarifResult::new("CG-SEC-AWS-001", SarifLevel::Error, "Hardcoded AWS key");
    secret.add_location("config/secrets.env", 5, None, None, None);
    sarif.add_result(secret);

    ingester.ingest_sarif(&mut graph, &sarif).unwrap();

    let vuln_id = node_id_by_rule(&graph, "CUSTOM-TAINT-01");
    let secret_id = node_id_by_rule(&graph, "CG-SEC-AWS-001");

    correlator.correlate(&mut graph).unwrap();

    let edge = graph
        .out_edges(&vuln_id)
        .iter()
        .find(|edge| edge.target == secret_id && edge.kind == EdgeKind::LeadsToCredential)
        .expect("verified code flow must create a credential edge");
    assert!(edge
        .evidence
        .as_deref()
        .is_some_and(|evidence| evidence.contains("code-flow")));
}

#[test]
fn test_unreachable_vulnerability_is_not_linked_to_service() {
    let ingester = StandardTelemetryIngester::new();
    let correlator = StandardGraphCorrelator::new();
    let mut graph = AttackGraph::new();

    graph.add_node(
        AttackNode::new(
            "svc",
            NodeKind::Service,
            "Billing Service",
            "Backend service",
            0.5,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some("src/billing.py".to_string()),
            ..Default::default()
        }),
    );

    let mut sarif = SarifLog::new("aegix-sast", "0.9.0");
    let mut unreachable = SarifResult::new(
        "CG-SQLI-001",
        SarifLevel::Error,
        "SQL injection in dead code",
    );
    unreachable.add_location("src/billing.py", 10, None, None, None);
    unreachable.with_tri_factor(9.0, 0.9, 0.0);
    sarif.add_result(unreachable);

    let mut reachable = SarifResult::new(
        "CG-CMDI-001",
        SarifLevel::Error,
        "Command injection in live handler",
    );
    reachable.add_location("src/billing.py", 20, None, None, None);
    reachable.with_tri_factor(8.0, 0.8, 0.9);
    sarif.add_result(reachable);

    ingester.ingest_sarif(&mut graph, &sarif).unwrap();

    let unreachable_id = node_id_by_rule(&graph, "CG-SQLI-001");
    let reachable_id = node_id_by_rule(&graph, "CG-CMDI-001");

    correlator.correlate(&mut graph).unwrap();

    let targets: Vec<NodeId> = graph
        .out_edges(&NodeId::from("svc"))
        .iter()
        .map(|edge| edge.target.clone())
        .collect();
    assert!(
        !targets.contains(&unreachable_id),
        "unreachable findings must not enter an exploit path"
    );
    assert!(targets.contains(&reachable_id));
}

#[test]
fn test_explicit_metadata_reference_grounds_service_to_vulnerability() {
    let mut graph = AttackGraph::new();
    let correlator = StandardGraphCorrelator::new();

    graph.add_node(AttackNode::new(
        "svc",
        NodeKind::Service,
        "Auth Service",
        "Backend service",
        0.5,
        "test",
    ));
    graph.add_node(
        AttackNode::new(
            "vuln",
            NodeKind::Vulnerability,
            "SQL Injection",
            "SQL injection",
            0.9,
            "test",
        )
        .with_metadata("service", serde_json::json!("Auth Service")),
    );

    correlator.correlate(&mut graph).unwrap();

    let edge = graph
        .out_edges(&NodeId::from("svc"))
        .iter()
        .find(|edge| edge.kind == EdgeKind::AllowsExploit)
        .expect("explicit service metadata must ground the edge");
    assert_eq!(edge.target, NodeId::from("vuln"));
}

#[test]
fn test_explicit_asset_reference_grounds_secret_access() {
    let ingester = StandardTelemetryIngester::new();
    let correlator = StandardGraphCorrelator::new();
    let mut graph = AttackGraph::new();

    let mut sarif = SarifLog::new("aegix-scan", "0.9.0");

    let mut secret = SarifResult::new("CG-SEC-AWS-001", SarifLevel::Error, "Hardcoded AWS key");
    secret.add_location("config/prod.env", 3, None, None, None);
    secret.properties = Some(serde_json::json!({ "targetAsset": "Production Database" }));
    sarif.add_result(secret);

    let mut asset = SarifResult::new("CUSTOM-ASSET-01", SarifLevel::Note, "Production Database");
    asset.add_location("infra/database.tf", 1, None, None, None);
    asset.properties = Some(serde_json::json!({ "nodeKind": "asset" }));
    sarif.add_result(asset);

    ingester.ingest_sarif(&mut graph, &sarif).unwrap();

    let secret_id = node_id_by_rule(&graph, "CG-SEC-AWS-001");
    let asset_id = node_id_by_rule(&graph, "CUSTOM-ASSET-01");
    assert_eq!(
        graph.get_node(&asset_id).map(|node| node.kind),
        Some(NodeKind::Asset)
    );

    correlator.correlate(&mut graph).unwrap();

    let edge = graph
        .out_edges(&secret_id)
        .iter()
        .find(|edge| edge.target == asset_id && edge.kind == EdgeKind::GrantsAccess)
        .expect("targetAsset metadata must ground the credential edge");
    assert!(edge.evidence.is_some());
}

#[test]
fn test_unverified_edges_are_pruned() {
    let mut graph = AttackGraph::new();
    graph.add_node(AttackNode::new(
        "a",
        NodeKind::Entrypoint,
        "A",
        "",
        0.5,
        "test",
    ));
    graph.add_node(AttackNode::new(
        "b",
        NodeKind::Service,
        "B",
        "",
        0.5,
        "test",
    ));

    graph.add_edge("a", AttackEdge::new("b", EdgeKind::Exposes, "unverified"));
    graph.add_edge(
        "a",
        AttackEdge::new("b", EdgeKind::Exposes, "blank").with_evidence("   "),
    );
    assert_eq!(graph.prune_unverified_edges(), 2);
    assert_eq!(graph.edge_count(), 0);

    graph.add_edge(
        "a",
        AttackEdge::new("b", EdgeKind::Exposes, "verified").with_evidence("telemetry"),
    );
    assert_eq!(graph.prune_unverified_edges(), 0);
    assert_eq!(graph.edge_count(), 1);
}

#[test]
fn test_unrelated_privilege_does_not_suppress_asset_to_impact() {
    let correlator = StandardGraphCorrelator::new();
    let mut graph = AttackGraph::new();

    // Chain A has an unrelated privilege node elsewhere in the graph.
    graph.add_node(
        AttackNode::new(
            "priv-other",
            NodeKind::Privilege,
            "Other Admin",
            "Unrelated privilege",
            0.8,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some("other/iam.tf".to_string()),
            ..Default::default()
        }),
    );

    // Chain B has asset -> impact in the same file, with no privilege in that file.
    graph.add_node(
        AttackNode::new(
            "asset-b",
            NodeKind::Asset,
            "Customer Bucket",
            "Public bucket",
            0.9,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some("prod/storage.tf".to_string()),
            ..Default::default()
        }),
    );
    graph.add_node(
        AttackNode::new(
            "impact-b",
            NodeKind::Impact,
            "Data Exfiltration",
            "Bulk leak",
            1.0,
            "test",
        )
        .with_location(NodeLocation {
            file_path: Some("prod/storage.tf".to_string()),
            ..Default::default()
        }),
    );

    correlator.correlate(&mut graph).unwrap();
    let out = graph.out_edges(&NodeId::from("asset-b"));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].target, NodeId::from("impact-b"));
    assert_eq!(out[0].kind, EdgeKind::ResultsIn);
}
