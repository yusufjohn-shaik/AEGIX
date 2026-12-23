//! Evidence-grounded 5-Tier Correlation Engine linking telemetry findings into multi-hop exploit graphs.
//!
//! Correlation is deliberately conservative: an edge is only created when the two
//! nodes share a verified telemetry location, a SARIF code-flow step, a network
//! endpoint, a credential/asset reference carried in metadata, or (for
//! credential-disclosure classes) the same source artifact. Unrelated findings are
//! never cross-joined, and no service, asset, or impact nodes are fabricated.

#![deny(unsafe_code)]

use crate::error::GraphError;
use crate::models::{AttackEdge, AttackGraph, AttackNode, EdgeKind, NodeId, NodeKind};
use crate::traits::GraphCorrelator;
use std::collections::BTreeSet;

/// Standard correlation engine implementing Aegix's 5-tier correlation rules.
#[derive(Debug, Default, Clone)]
pub struct StandardGraphCorrelator;

/// A human-readable audit trail for an edge created by correlation.
#[derive(Debug, Clone)]
struct LinkEvidence {
    reason: String,
}

impl LinkEvidence {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

/// Metadata keys that may carry an explicit cross-node reference.
const LINK_KEYS: &[&str] = &[
    "service",
    "target_service",
    "target",
    "asset",
    "target_asset",
    "credential",
    "secret",
    "impact",
    "target_impact",
    "component",
    "host",
    "route",
    "url",
    "resource",
    "resource_id",
    "bucket",
    "arn",
    "principal",
    "role",
    "cwe",
];

/// Normalizes a file path or URL for comparison without collapsing distinct
/// case-sensitive paths. URL schemes and authorities are lowercased.
fn normalize_location(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        return String::new();
    }
    let value = value.strip_prefix("./").unwrap_or(value).replace('\\', "/");
    let lower = value.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("net://")
    {
        if let Some((scheme, rest)) = value.split_once("://") {
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, ""),
            };
            return format!(
                "{}://{}{}",
                scheme.to_ascii_lowercase(),
                authority.to_ascii_lowercase(),
                path
            );
        }
    }
    value
}

fn host_key(value: &str) -> Option<String> {
    let value = value.trim();
    let lower = value.to_ascii_lowercase();
    if !(lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("net://"))
    {
        return None;
    }
    let (scheme, rest) = value.split_once("://")?;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

fn insert_location_variants(set: &mut BTreeSet<String>, uri: &str, line: Option<usize>) {
    let normalized = normalize_location(uri);
    if normalized.is_empty() {
        return;
    }
    set.insert(normalized.clone());
    if let Some(line) = line {
        set.insert(format!("{normalized}:{line}"));
    }
}

fn precise_locations(node: &AttackNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(location) = &node.location {
        if let Some(path) = &location.file_path {
            insert_location_variants(&mut set, path, location.line_number);
        }
        if let Some(url) = &location.url_or_route {
            insert_location_variants(&mut set, url, None);
        }
    }
    set
}

fn line_locations(node: &AttackNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(location) = &node.location {
        if let (Some(path), Some(line)) = (&location.file_path, location.line_number) {
            let normalized = normalize_location(path);
            if !normalized.is_empty() {
                set.insert(format!("{normalized}:{line}"));
            }
        }
    }
    set
}

fn file_locations(node: &AttackNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(location) = &node.location {
        if let Some(path) = &location.file_path {
            let normalized = normalize_location(path);
            if !normalized.is_empty() {
                set.insert(normalized);
            }
        }
    }
    set
}

fn flow_locations(node: &AttackNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(value) = node.metadata.get("code_flow_locations") {
        if let Some(items) = value.as_array() {
            for item in items {
                if let Some(uri) = item.as_str() {
                    let normalized = normalize_location(uri);
                    if !normalized.is_empty() {
                        set.insert(normalized);
                    }
                }
            }
        }
    }
    set
}

fn host_locations(node: &AttackNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(location) = &node.location {
        if let Some(url) = &location.url_or_route {
            if let Some(host) = host_key(url) {
                set.insert(host);
            }
        }
    }
    for location in flow_locations(node) {
        if let Some(host) = host_key(&location) {
            set.insert(host);
        }
    }
    set
}

fn collect_named_values<'a>(
    entries: impl Iterator<Item = (&'a String, &'a serde_json::Value)>,
    set: &mut BTreeSet<String>,
) {
    for (key, value) in entries {
        if LINK_KEYS.contains(&key.as_str()) {
            collect_strings(value, set);
        }
    }
}

fn collect_strings(value: &serde_json::Value, set: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::String(text) => {
            let text = text.trim().to_ascii_lowercase();
            if text.len() >= 4
                && !matches!(
                    text.as_str(),
                    "true" | "false" | "none" | "null" | "high" | "medium" | "low"
                )
            {
                set.insert(text);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_strings(item, set);
            }
        }
        serde_json::Value::Object(map) => {
            for value in map.values() {
                collect_strings(value, set);
            }
        }
        _ => {}
    }
}

fn link_values(node: &AttackNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    collect_named_values(node.metadata.iter(), &mut set);
    if let Some(properties) = node.metadata.get("properties").and_then(|v| v.as_object()) {
        collect_named_values(properties.iter(), &mut set);
    }
    if let Some(location) = &node.location {
        if let Some(asset) = &location.target_asset {
            collect_strings(&serde_json::Value::String(asset.clone()), &mut set);
        }
    }
    set
}

fn identity_tokens(node: &AttackNode) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert(node.id.0.to_ascii_lowercase());
    set.insert(node.label.trim().to_ascii_lowercase());
    // Ingested labels are "RULE-ID: message"; metadata often references just
    // the human-readable message portion.
    if let Some((_, message)) = node.label.split_once(':') {
        let message = message.trim().to_ascii_lowercase();
        if message.len() >= 4 {
            set.insert(message);
        }
    }
    set.extend(precise_locations(node));
    set.extend(flow_locations(node));
    set
}

fn flow_evidence(left: &AttackNode, right: &AttackNode) -> Option<LinkEvidence> {
    let left_flow = flow_locations(left);
    let right_flow = flow_locations(right);
    let left_locations = precise_locations(left);
    let right_locations = precise_locations(right);

    if let Some(location) = left_flow.intersection(&right_locations).next() {
        return Some(LinkEvidence::new(format!(
            "Verified code-flow location {} reached by both findings",
            location
        )));
    }
    if let Some(location) = right_flow.intersection(&left_locations).next() {
        return Some(LinkEvidence::new(format!(
            "Verified code-flow location {} reached by both findings",
            location
        )));
    }
    if let Some(location) = left_flow.intersection(&right_flow).next() {
        return Some(LinkEvidence::new(format!(
            "Shared verified code-flow step {}",
            location
        )));
    }
    None
}

fn line_evidence(left: &AttackNode, right: &AttackNode) -> Option<LinkEvidence> {
    let left_lines = line_locations(left);
    let right_lines = line_locations(right);
    left_lines.intersection(&right_lines).next().map(|line| {
        LinkEvidence::new(format!(
            "Both findings share the exact telemetry line {line}"
        ))
    })
}

fn shared_location_evidence(left: &AttackNode, right: &AttackNode) -> Option<LinkEvidence> {
    let left_locations = precise_locations(left);
    let right_locations = precise_locations(right);
    left_locations
        .intersection(&right_locations)
        .next()
        .map(|location| {
            LinkEvidence::new(format!("Both findings share telemetry location {location}"))
        })
}

fn shared_file_evidence(left: &AttackNode, right: &AttackNode) -> Option<LinkEvidence> {
    let left_files = file_locations(left);
    let right_files = file_locations(right);
    left_files.intersection(&right_files).next().map(|file| {
        LinkEvidence::new(format!(
            "Both findings live in the same source artifact {file}"
        ))
    })
}

fn shared_host_evidence(left: &AttackNode, right: &AttackNode) -> Option<LinkEvidence> {
    let left_hosts = host_locations(left);
    let right_hosts = host_locations(right);
    left_hosts.intersection(&right_hosts).next().map(|host| {
        LinkEvidence::new(format!(
            "Both findings target the same network endpoint {host}"
        ))
    })
}

fn metadata_evidence(left: &AttackNode, right: &AttackNode) -> Option<LinkEvidence> {
    let left_values = link_values(left);
    let right_identity = identity_tokens(right);
    if let Some(value) = left_values
        .iter()
        .find(|value| right_identity.contains(*value))
    {
        return Some(LinkEvidence::new(format!(
            "Explicit metadata reference '{}' resolves to {}",
            value, right.label
        )));
    }

    let right_values = link_values(right);
    let left_identity = identity_tokens(left);
    if let Some(value) = right_values
        .iter()
        .find(|value| left_identity.contains(*value))
    {
        return Some(LinkEvidence::new(format!(
            "Explicit metadata reference '{}' resolves to {}",
            value, left.label
        )));
    }
    None
}

fn is_unreachable(node: &AttackNode) -> bool {
    let Some(properties) = node.metadata.get("properties") else {
        return false;
    };
    if let Some(status) = properties
        .get("reachabilityStatus")
        .and_then(|value| value.as_str())
    {
        if status.eq_ignore_ascii_case("unreachable") {
            return true;
        }
    }
    properties
        .get("reachability")
        .and_then(|value| value.as_f64())
        .is_some_and(|reachability| reachability <= 0.0)
}

/// Rule-based credential-disclosure classification. Free-text message keywords
/// and raw risk scores are intentionally excluded: only known rule families or
/// CWE identifiers can widen a shared-artifact link.
fn vulnerability_can_disclose_credentials(node: &AttackNode) -> bool {
    let rule_id = node
        .metadata
        .get("rule_id")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    const PREFIXES: &[&str] = &[
        "cg-sqli",
        "cg-cmdi",
        "cg-rce",
        "cg-path",
        "cg-ssrf",
        "cg-deser",
        "cg-auth",
        "sast-sqli",
        "sast-cmdi",
        "sast-rce",
        "sast-path",
        "sast-ssrf",
        "sast-deser",
        "sqli",
        "sql-injection",
        "cmdi",
        "command-injection",
        "rce",
        "path-traversal",
        "ssrf",
        "deserialization",
    ];
    if PREFIXES.iter().any(|prefix| rule_id.starts_with(prefix)) {
        return true;
    }

    const CWES: &[&str] = &[
        "cwe-22", "cwe-78", "cwe-89", "cwe-94", "cwe-200", "cwe-502", "cwe-522", "cwe-798",
    ];
    if let Some(properties) = node.metadata.get("properties") {
        if let Some(cwe) = properties.get("cwe") {
            let text = cwe.to_string().to_ascii_lowercase();
            if CWES.iter().any(|id| text.contains(id)) {
                return true;
            }
        }
    }
    false
}

impl StandardGraphCorrelator {
    pub fn new() -> Self {
        Self
    }

    /// Adds an edge if an equivalent edge (same target and kind) does not
    /// already exist. Every correlation edge must carry evidence.
    fn add_edge_if_missing(
        graph: &mut AttackGraph,
        source: &NodeId,
        target: &NodeId,
        kind: EdgeKind,
        label: impl Into<String>,
        evidence: LinkEvidence,
    ) -> bool {
        let exists = graph
            .out_edges(source)
            .iter()
            .any(|edge| edge.target == *target && edge.kind == kind);

        if !exists {
            let edge = AttackEdge::new(target.clone(), kind, label).with_evidence(evidence.reason);
            graph.add_edge(source.clone(), edge);
            true
        } else {
            false
        }
    }

    /// Rule 1: Link Entrypoint nodes to Service nodes via `Exposes`.
    ///
    /// Requires a shared network endpoint, an exact telemetry location, or an
    /// explicit service reference. No service node is synthesized.
    pub fn apply_rule_1_entrypoint_to_service(graph: &mut AttackGraph) -> usize {
        let entrypoints: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Entrypoint)
            .map(|node| node.id.clone())
            .collect();

        let services: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Service)
            .map(|node| node.id.clone())
            .collect();

        let mut edge_count = 0;
        for entrypoint_id in &entrypoints {
            for service_id in &services {
                let Some(entrypoint) = graph.get_node(entrypoint_id) else {
                    continue;
                };
                let Some(service) = graph.get_node(service_id) else {
                    continue;
                };
                let evidence = shared_host_evidence(entrypoint, service)
                    .or_else(|| shared_location_evidence(entrypoint, service))
                    .or_else(|| metadata_evidence(entrypoint, service));
                if let Some(evidence) = evidence {
                    if Self::add_edge_if_missing(
                        graph,
                        entrypoint_id,
                        service_id,
                        EdgeKind::Exposes,
                        "Exposes application service",
                        evidence,
                    ) {
                        edge_count += 1;
                    }
                }
            }
        }
        edge_count
    }

    /// Rule 2: Link Service nodes to Vulnerability nodes via `AllowsExploit`.
    ///
    /// Requires shared code-flow/location/file/endpoint evidence and refuses
    /// vulnerabilities explicitly classified as unreachable.
    pub fn apply_rule_2_service_to_vulnerability(graph: &mut AttackGraph) -> usize {
        let services: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Service)
            .map(|node| node.id.clone())
            .collect();

        let vulnerabilities: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Vulnerability)
            .map(|node| node.id.clone())
            .collect();

        let mut edge_count = 0;
        for service_id in &services {
            for vulnerability_id in &vulnerabilities {
                let Some(service) = graph.get_node(service_id) else {
                    continue;
                };
                let Some(vulnerability) = graph.get_node(vulnerability_id) else {
                    continue;
                };
                if is_unreachable(vulnerability) {
                    continue;
                }
                let evidence = flow_evidence(service, vulnerability)
                    .or_else(|| shared_location_evidence(service, vulnerability))
                    .or_else(|| shared_host_evidence(service, vulnerability))
                    .or_else(|| shared_file_evidence(service, vulnerability))
                    .or_else(|| metadata_evidence(service, vulnerability));
                if let Some(evidence) = evidence {
                    if Self::add_edge_if_missing(
                        graph,
                        service_id,
                        vulnerability_id,
                        EdgeKind::AllowsExploit,
                        "Allows exploitation of vulnerability",
                        evidence,
                    ) {
                        edge_count += 1;
                    }
                }
            }
        }
        edge_count
    }

    /// Rule 3: Link Vulnerability nodes to Secret nodes via `LeadsToCredential`.
    ///
    /// A verified code flow, exact telemetry line, or explicit metadata reference
    /// is sufficient. Shared-artifact evidence is only accepted for known
    /// credential-disclosure rule families or CWEs.
    pub fn apply_rule_3_vulnerability_to_secret(graph: &mut AttackGraph) -> usize {
        let secrets: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Secret)
            .map(|node| node.id.clone())
            .collect();

        if secrets.is_empty() {
            return 0;
        }

        let vulnerabilities: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Vulnerability)
            .map(|node| node.id.clone())
            .collect();

        let mut edge_count = 0;
        for vulnerability_id in &vulnerabilities {
            for secret_id in &secrets {
                let Some(vulnerability) = graph.get_node(vulnerability_id) else {
                    continue;
                };
                let Some(secret) = graph.get_node(secret_id) else {
                    continue;
                };
                if is_unreachable(vulnerability) {
                    continue;
                }

                let strong_evidence = flow_evidence(vulnerability, secret)
                    .or_else(|| line_evidence(vulnerability, secret))
                    .or_else(|| metadata_evidence(vulnerability, secret));
                let evidence = match strong_evidence {
                    Some(evidence) => Some(evidence),
                    None if vulnerability_can_disclose_credentials(vulnerability) => {
                        shared_file_evidence(vulnerability, secret)
                    }
                    None => None,
                };

                if let Some(evidence) = evidence {
                    if Self::add_edge_if_missing(
                        graph,
                        vulnerability_id,
                        secret_id,
                        EdgeKind::LeadsToCredential,
                        "Leads to credential disclosure",
                        evidence,
                    ) {
                        edge_count += 1;
                    }
                }
            }
        }
        edge_count
    }

    /// Rule 4: Link Secret nodes to Cloud Asset / Infrastructure nodes via `GrantsAccess`.
    ///
    /// Requires shared flow/location/file evidence or an explicit asset reference.
    /// No asset node is synthesized.
    pub fn apply_rule_4_secret_to_asset(graph: &mut AttackGraph) -> usize {
        let secrets: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Secret)
            .map(|node| node.id.clone())
            .collect();

        if secrets.is_empty() {
            return 0;
        }

        let assets: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Asset)
            .map(|node| node.id.clone())
            .collect();

        let mut edge_count = 0;
        for secret_id in &secrets {
            for asset_id in &assets {
                let Some(secret) = graph.get_node(secret_id) else {
                    continue;
                };
                let Some(asset) = graph.get_node(asset_id) else {
                    continue;
                };
                let evidence = flow_evidence(secret, asset)
                    .or_else(|| shared_location_evidence(secret, asset))
                    .or_else(|| shared_file_evidence(secret, asset))
                    .or_else(|| metadata_evidence(secret, asset));
                if let Some(evidence) = evidence {
                    if Self::add_edge_if_missing(
                        graph,
                        secret_id,
                        asset_id,
                        EdgeKind::GrantsAccess,
                        "Grants access to internal asset",
                        evidence,
                    ) {
                        edge_count += 1;
                    }
                }
            }
        }
        edge_count
    }

    /// Rule 5: Link Asset / Privilege nodes to terminal Impact nodes via
    /// `EscalatesTo` / `ResultsIn`. No privilege or impact node is synthesized.
    pub fn apply_rule_5_privilege_to_impact(graph: &mut AttackGraph) -> usize {
        let privileges: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Privilege)
            .map(|node| node.id.clone())
            .collect();

        let assets: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Asset)
            .map(|node| node.id.clone())
            .collect();

        let impacts: Vec<NodeId> = graph
            .nodes
            .values()
            .filter(|node| node.kind == NodeKind::Impact)
            .map(|node| node.id.clone())
            .collect();

        let mut edge_count = 0;

        let mut assets_with_privilege = BTreeSet::new();
        for asset_id in &assets {
            for privilege_id in &privileges {
                let Some(asset) = graph.get_node(asset_id) else {
                    continue;
                };
                let Some(privilege) = graph.get_node(privilege_id) else {
                    continue;
                };
                let evidence = flow_evidence(asset, privilege)
                    .or_else(|| shared_location_evidence(asset, privilege))
                    .or_else(|| shared_file_evidence(asset, privilege))
                    .or_else(|| metadata_evidence(asset, privilege));
                if let Some(evidence) = evidence {
                    assets_with_privilege.insert(asset_id.clone());
                    if Self::add_edge_if_missing(
                        graph,
                        asset_id,
                        privilege_id,
                        EdgeKind::EscalatesTo,
                        "Escalates privilege",
                        evidence,
                    ) {
                        edge_count += 1;
                    }
                }
            }
        }

        // Link assets directly to impact only when that specific asset has no
        // correlated privilege hop, so unrelated privileges elsewhere in the
        // graph do not suppress a valid asset -> impact edge.
        for asset_id in &assets {
            if assets_with_privilege.contains(asset_id) {
                continue;
            }
            for impact_id in &impacts {
                let Some(asset) = graph.get_node(asset_id) else {
                    continue;
                };
                let Some(impact) = graph.get_node(impact_id) else {
                    continue;
                };
                let evidence = flow_evidence(asset, impact)
                    .or_else(|| shared_location_evidence(asset, impact))
                    .or_else(|| shared_file_evidence(asset, impact))
                    .or_else(|| metadata_evidence(asset, impact));
                if let Some(evidence) = evidence {
                    if Self::add_edge_if_missing(
                        graph,
                        asset_id,
                        impact_id,
                        EdgeKind::ResultsIn,
                        "Results in critical impact",
                        evidence,
                    ) {
                        edge_count += 1;
                    }
                }
            }
        }

        for privilege_id in &privileges {
            for impact_id in &impacts {
                let Some(privilege) = graph.get_node(privilege_id) else {
                    continue;
                };
                let Some(impact) = graph.get_node(impact_id) else {
                    continue;
                };
                let evidence = flow_evidence(privilege, impact)
                    .or_else(|| shared_location_evidence(privilege, impact))
                    .or_else(|| shared_file_evidence(privilege, impact))
                    .or_else(|| metadata_evidence(privilege, impact));
                if let Some(evidence) = evidence {
                    if Self::add_edge_if_missing(
                        graph,
                        privilege_id,
                        impact_id,
                        EdgeKind::ResultsIn,
                        "Results in critical impact",
                        evidence,
                    ) {
                        edge_count += 1;
                    }
                }
            }
        }

        edge_count
    }
}

impl GraphCorrelator for StandardGraphCorrelator {
    fn correlate(&self, graph: &mut AttackGraph) -> Result<usize, GraphError> {
        // Remove any pre-existing edge that cannot name its supporting evidence.
        graph.prune_unverified_edges();

        let mut total_edges = 0;
        total_edges += Self::apply_rule_1_entrypoint_to_service(graph);
        total_edges += Self::apply_rule_2_service_to_vulnerability(graph);
        total_edges += Self::apply_rule_3_vulnerability_to_secret(graph);
        total_edges += Self::apply_rule_4_secret_to_asset(graph);
        total_edges += Self::apply_rule_5_privilege_to_impact(graph);

        // Defensive: no rule may leave an edge without evidence behind.
        graph.prune_unverified_edges();
        Ok(total_edges)
    }
}
