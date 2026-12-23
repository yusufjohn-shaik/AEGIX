//! Telemetry ingestion implementation for SARIF v2.1.0 and ATT&CK Threat Findings.

#![deny(unsafe_code)]

use crate::error::GraphError;
use crate::models::{compute_node_id, AttackGraph, AttackNode, NodeKind, NodeLocation};
use crate::traits::TelemetryIngester;
use aegix_core::sarif::{SarifLevel, SarifLog, SarifResult};
use aegix_threat::models::ThreatFinding;
use std::collections::BTreeSet;

/// Standard telemetry ingester for Aegix security findings.
#[derive(Debug, Default, Clone)]
pub struct StandardTelemetryIngester;

/// Maps an explicit `nodeKind` property to a graph node kind. This lets
/// upstream correlation engines identify services and assets without the
/// graph fabricating them from unrelated findings.
fn explicit_node_kind(result: &SarifResult) -> Option<NodeKind> {
    let properties = result.properties.as_ref()?;
    let raw = properties
        .get("nodeKind")
        .or_else(|| properties.get("node_kind"))?
        .as_str()?
        .trim()
        .to_ascii_lowercase();
    match raw.as_str() {
        "entrypoint" => Some(NodeKind::Entrypoint),
        "service" => Some(NodeKind::Service),
        "vulnerability" => Some(NodeKind::Vulnerability),
        "secret" => Some(NodeKind::Secret),
        "asset" => Some(NodeKind::Asset),
        "privilege" => Some(NodeKind::Privilege),
        "impact" => Some(NodeKind::Impact),
        _ => None,
    }
}

fn property_string<'a>(
    properties: Option<&'a serde_json::Value>,
    keys: &[&str],
) -> Option<&'a str> {
    let properties = properties?;
    for key in keys {
        if let Some(value) = properties.get(*key).and_then(|value| value.as_str()) {
            return Some(value);
        }
    }
    None
}

fn code_flow_locations(result: &SarifResult) -> Vec<String> {
    let mut locations = BTreeSet::new();
    for flow in &result.code_flows {
        for thread in &flow.thread_flows {
            for step in &thread.locations {
                let Some(physical) = &step.location.physical_location else {
                    continue;
                };
                let uri = physical.artifact_location.uri.trim();
                if uri.is_empty() {
                    continue;
                }
                locations.insert(uri.to_string());
                if let Some(region) = &physical.region {
                    locations.insert(format!("{}:{}", uri, region.start_line));
                }
            }
        }
    }
    locations.into_iter().collect()
}

fn is_cloud_privilege_rule(rule_lower: &str, message_lower: &str) -> bool {
    matches!(
        rule_lower,
        "cg-cloud-001" | "cg-cloud-002" | "cg-cloud-006" | "cg-cloud-008" | "cg-cloud-010"
    ) || message_lower.contains("privilege")
        || message_lower.contains("escalat")
        || message_lower.contains("admin")
        || message_lower.contains("iam role")
        || message_lower.contains("root account")
}

fn is_cg_privilege_rule(rule_lower: &str, message_lower: &str) -> bool {
    if matches!(
        rule_lower,
        "cg-iac-001"
            | "cg-iac-002"
            | "cg-iac-003"
            | "cg-iac-004"
            | "cg-cont-001"
            | "cg-cont-006"
            | "cg-pipe-003"
            | "cg-mob-005"
            | "cg-mob-009"
    ) {
        return true;
    }
    rule_lower.starts_with("cg-cloud-") && is_cloud_privilege_rule(rule_lower, message_lower)
}

fn is_cg_secret_rule(rule_lower: &str) -> bool {
    rule_lower.starts_with("cg-sec-")
        || rule_lower.starts_with("cg-secr-")
        || matches!(
            rule_lower,
            "cg-iac-009" | "cg-cont-004" | "cg-pipe-005" | "cg-mob-010"
        )
        || rule_lower.starts_with("sec-")
        || rule_lower.starts_with("secret-")
}

fn classify_node(
    rule_lower: &str,
    message_lower: &str,
    tool_lower: &str,
    has_url: bool,
) -> NodeKind {
    // Aegix rule families are authoritative. Tool-name heuristics only apply to
    // third-party findings, because one scanner can emit several node kinds.
    if is_cg_secret_rule(rule_lower)
        || message_lower.contains("leaked secret")
        || message_lower.contains("api key")
        || message_lower.contains("private key")
    {
        return NodeKind::Secret;
    }

    if rule_lower.starts_with("cg-impact-")
        || rule_lower.starts_with("cg-exfil-")
        || message_lower.contains("exfiltration")
        || message_lower.contains("ransomware")
        || message_lower.contains("system takeover")
    {
        return NodeKind::Impact;
    }

    if is_cg_privilege_rule(rule_lower, message_lower) {
        return NodeKind::Privilege;
    }

    // Remaining cloud/IaC findings describe the affected resource itself.
    if rule_lower.starts_with("cg-cloud-") || rule_lower.starts_with("cg-iac-") {
        return NodeKind::Asset;
    }

    // Exposure findings are entrypoints; header/reflection findings are flaws.
    if rule_lower.starts_with("cg-net-port")
        || rule_lower.starts_with("cg-dast-expo-")
        || rule_lower.starts_with("cg-rule-")
        || rule_lower.starts_with("net-")
    {
        return NodeKind::Entrypoint;
    }

    if rule_lower.starts_with("cg-")
        || rule_lower.starts_with("sast-")
        || rule_lower.starts_with("dast-")
        || rule_lower.starts_with("cve-")
    {
        return NodeKind::Vulnerability;
    }

    // Third-party findings: fall back to tool identity and message semantics.
    if tool_lower.contains("secret") {
        return NodeKind::Secret;
    }

    if tool_lower.contains("cloud") || tool_lower.contains("ciem") || tool_lower.contains("iac") {
        return if is_cloud_privilege_rule(rule_lower, message_lower) {
            NodeKind::Privilege
        } else {
            NodeKind::Asset
        };
    }

    if tool_lower.contains("net") {
        return NodeKind::Entrypoint;
    }

    if message_lower.contains("vulnerability")
        || message_lower.contains("injection")
        || tool_lower.contains("sast")
        || tool_lower.contains("dast")
    {
        return NodeKind::Vulnerability;
    }

    if has_url {
        return NodeKind::Entrypoint;
    }

    NodeKind::Vulnerability
}

impl StandardTelemetryIngester {
    pub fn new() -> Self {
        Self
    }

    /// Helper to convert a single SARIF result into an AttackNode.
    pub fn sarif_result_to_node(&self, tool_name: &str, result: &SarifResult) -> AttackNode {
        let rule_id = &result.rule_id;
        let rule_lower = rule_id.to_lowercase();
        let tool_lower = tool_name.to_lowercase();
        let message_lower = result.message.text.to_lowercase();

        // Extract physical/logical location if present
        let mut file_path = None;
        let mut line_number = None;
        let mut url_or_route = None;

        if let Some(loc) = result.locations.first() {
            if let Some(ref phys) = loc.physical_location {
                let uri = &phys.artifact_location.uri;
                if uri.starts_with("http://")
                    || uri.starts_with("https://")
                    || uri.starts_with("net://")
                {
                    url_or_route = Some(uri.clone());
                } else {
                    file_path = Some(uri.clone());
                }

                if let Some(ref reg) = phys.region {
                    line_number = Some(reg.start_line);
                }
            }
        }

        let target_asset = property_string(
            result.properties.as_ref(),
            &["targetAsset", "target_asset", "asset"],
        )
        .map(|value| value.to_string());

        // Explicit upstream classification wins; otherwise derive the kind from
        // Aegix's own CG-* rule families before falling back to generic tools.
        let kind = explicit_node_kind(result).unwrap_or_else(|| {
            classify_node(
                &rule_lower,
                &message_lower,
                &tool_lower,
                url_or_route.is_some(),
            )
        });

        // Compute normalized risk score (0.0 .. 1.0)
        // Note: `triFactorScore` and `cvss` in SARIF properties are both on a 0.0 ..= 10.0 scale.
        let risk_score = if let Some(serde_json::Value::Object(ref props)) = result.properties {
            if let Some(serde_json::Value::Number(ref num)) = props.get("triFactorScore") {
                num.as_f64().map(|s| (s / 10.0).clamp(0.0, 1.0))
            } else if let Some(serde_json::Value::Number(ref num)) = props.get("cvss") {
                num.as_f64().map(|s| (s / 10.0).clamp(0.0, 1.0))
            } else {
                None
            }
        } else {
            None
        }
        .unwrap_or(match result.level {
            SarifLevel::Error => 0.85,
            SarifLevel::Warning => 0.55,
            SarifLevel::Note => 0.25,
            SarifLevel::None => 0.10,
        });

        // Compute deterministic identifier seed
        let loc_seed = if let Some(ref url) = url_or_route {
            url.clone()
        } else if let Some(ref path) = file_path {
            format!("{}:{}", path, line_number.unwrap_or(0))
        } else {
            result.fingerprint()
        };

        let node_id = compute_node_id(kind, tool_name, &format!("{}:{}", rule_id, loc_seed));
        let label = format!("{}: {}", rule_id, result.message.text);
        let description = result.message.text.clone();

        let mut node = AttackNode::new(node_id, kind, label, description, risk_score, tool_name);

        if file_path.is_some()
            || line_number.is_some()
            || url_or_route.is_some()
            || target_asset.is_some()
        {
            node = node.with_location(NodeLocation {
                file_path,
                line_number,
                url_or_route,
                target_asset,
            });
        }

        node = node.with_metadata("rule_id", serde_json::json!(rule_id));
        node = node.with_metadata("level", serde_json::json!(format!("{:?}", result.level)));

        let flow_locations = code_flow_locations(result);
        if !flow_locations.is_empty() {
            node = node.with_metadata("code_flow_locations", serde_json::json!(flow_locations));
        }

        if let Some(ref props) = result.properties {
            node = node.with_metadata("properties", props.clone());
        }

        node
    }

    /// Ingests an array of ATT&CK Threat Findings into the graph.
    pub fn ingest_threat_findings(
        &self,
        graph: &mut AttackGraph,
        findings: &[ThreatFinding],
    ) -> Result<usize, GraphError> {
        let mut added = 0;
        for finding in findings {
            let mut kind = NodeKind::Vulnerability;

            // Evaluate tactics by highest impact/specificity instead of sorted Vec order.
            if finding
                .tactics
                .contains(&aegix_threat::models::MitreTactic::Impact)
            {
                kind = NodeKind::Impact;
            } else if finding
                .tactics
                .contains(&aegix_threat::models::MitreTactic::PrivilegeEscalation)
            {
                kind = NodeKind::Privilege;
            } else if finding
                .tactics
                .contains(&aegix_threat::models::MitreTactic::CredentialAccess)
            {
                kind = NodeKind::Secret;
            } else if finding
                .tactics
                .contains(&aegix_threat::models::MitreTactic::InitialAccess)
                || finding
                    .tactics
                    .contains(&aegix_threat::models::MitreTactic::Reconnaissance)
            {
                kind = NodeKind::Entrypoint;
            }

            let risk_score = if let Some(tri) = finding.tri_factor_score {
                (tri / 10.0).clamp(0.0, 1.0)
            } else if let Some(cvss) = finding.cvss_score {
                (cvss / 10.0).clamp(0.0, 1.0)
            } else {
                match finding.severity {
                    SarifLevel::Error => 0.85,
                    SarifLevel::Warning => 0.55,
                    SarifLevel::Note => 0.25,
                    SarifLevel::None => 0.10,
                }
            };

            let loc_seed = finding
                .file_path
                .as_ref()
                .map(|p| format!("{}:{}", p, finding.line.unwrap_or(0)))
                .unwrap_or_else(|| finding.id.clone());

            let node_id = compute_node_id(
                kind,
                "aegix-threat",
                &format!("{}:{}", finding.source_rule_id, loc_seed),
            );
            let mut node = AttackNode::new(
                node_id,
                kind,
                &finding.title,
                &finding.description,
                risk_score,
                "aegix-threat",
            );

            if finding.file_path.is_some() || finding.line.is_some() {
                node = node.with_location(NodeLocation {
                    file_path: finding.file_path.clone(),
                    line_number: finding.line,
                    url_or_route: None,
                    target_asset: None,
                });
            }

            node = node.with_metadata("tactics", serde_json::json!(finding.tactics));
            node = node.with_metadata("techniques", serde_json::json!(finding.techniques));
            node = node.with_metadata("stride", serde_json::json!(finding.stride_categories));

            graph.add_node(node);
            added += 1;
        }

        Ok(added)
    }
}

impl TelemetryIngester for StandardTelemetryIngester {
    fn ingest_sarif(&self, graph: &mut AttackGraph, sarif: &SarifLog) -> Result<usize, GraphError> {
        let mut count = 0;
        for run in &sarif.runs {
            let tool_name = &run.tool.driver.name;
            for result in &run.results {
                let node = self.sarif_result_to_node(tool_name, result);
                graph.add_node(node);
                count += 1;
            }
        }
        Ok(count)
    }
}
