use crate::ocsf::{
    OcsfFindingInfo, OcsfProduct, OcsfSeverity, OcsfVulnerability, OcsfVulnerabilityFinding,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use time::OffsetDateTime;

/// Current key used for Aegix-computed partial fingerprints.
pub const FINGERPRINT_KEY: &str = "logicalLocationTokenHash/v2";

/// Feed a length-prefixed UTF-8 field into the fingerprint hasher.
fn hash_str(hasher: &mut Sha256, value: &str) {
    hash_u64(hasher, value.len() as u64);
    hasher.update(value.as_bytes());
}

fn hash_u64(hasher: &mut Sha256, value: u64) {
    hasher.update(value.to_le_bytes());
}

fn hash_opt_u64(hasher: &mut Sha256, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update([1]);
            hash_u64(hasher, v);
        }
        None => hasher.update([0]),
    }
}

/// Root object of a SARIF v2.1.0 report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLog {
    pub version: String,
    #[serde(rename = "$schema")]
    pub schema: String,
    pub runs: Vec<Run>,
}

impl SarifLog {
    /// Create a new SARIF log initialized with the Aegix tool driver.
    pub fn new(tool_name: &str, tool_version: &str) -> Self {
        Self {
            version: "2.1.0".to_string(),
            schema: "https://json.schemastore.org/sarif-2.1.0.json".to_string(),
            runs: vec![Run {
                tool: Tool {
                    driver: Driver {
                        name: tool_name.to_string(),
                        version: tool_version.to_string(),
                        information_uri: "https://github.com/yusufjohn-shaik/AEGIX".to_string(),
                        rules: Vec::new(),
                    },
                },
                results: Vec::new(),
            }],
        }
    }

    /// Register a rule definition into the primary tool driver.
    pub fn add_rule(&mut self, rule: ReportingDescriptor) {
        if let Some(run) = self.runs.first_mut() {
            run.tool.driver.rules.push(rule);
        }
    }

    /// Add a vulnerability finding result to the primary run.
    pub fn add_result(&mut self, result: SarifResult) {
        if let Some(run) = self.runs.first_mut() {
            run.results.push(result);
        }
    }

    /// Convert all SARIF findings to a sequence of OCSF v1.3.0 Vulnerability Finding events.
    pub fn to_ocsf(&self) -> Vec<OcsfVulnerabilityFinding> {
        let mut events = Vec::new();
        for run in &self.runs {
            let tool_name = &run.tool.driver.name;
            for res in &run.results {
                events.push(res.to_ocsf(tool_name));
            }
        }
        events
    }
}

/// A single execution run within the SARIF log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub tool: Tool,
    pub results: Vec<SarifResult>,
}

/// Information about the tool that generated the run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    pub driver: Driver,
}

/// Primary component (driver) descriptor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Driver {
    pub name: String,
    pub version: String,
    pub information_uri: String,
    pub rules: Vec<ReportingDescriptor>,
}

/// Metadata descriptor for a vulnerability check rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportingDescriptor {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub short_description: Message,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_description: Option<Message>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help_uri: Option<String>,
}

/// Standardized finding result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub level: SarifLevel,
    pub message: Message,
    /// Aegix-specific confidence rating.
    ///
    /// SARIF 2.1.0 does not define a top-level `confidence` result property and
    /// GitHub Code Scanning rejects logs that add one. The value is mirrored
    /// into the open `properties` bag by [`SarifResult::set_confidence`].
    #[serde(skip_serializing, default)]
    pub confidence: Option<Confidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<Location>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_flows: Vec<CodeFlow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixes: Vec<Fix>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_fingerprints: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<serde_json::Value>,
}

impl SarifResult {
    /// Create a new SarifResult with required fields.
    pub fn new(rule_id: impl Into<String>, level: SarifLevel, message: impl Into<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            level,
            message: Message {
                text: message.into(),
            },
            confidence: None,
            locations: Vec::new(),
            code_flows: Vec::new(),
            fixes: Vec::new(),
            partial_fingerprints: None,
            properties: None,
        }
    }

    /// Add a physical file location to the finding.
    pub fn add_location(
        &mut self,
        uri: impl Into<String>,
        start_line: usize,
        start_column: Option<usize>,
        end_line: Option<usize>,
        end_column: Option<usize>,
    ) {
        self.locations.push(Location {
            physical_location: Some(PhysicalLocation {
                artifact_location: ArtifactLocation { uri: uri.into() },
                region: Some(Region {
                    start_line,
                    start_column,
                    end_line,
                    end_column,
                }),
            }),
        });
    }

    /// Add a taint/call-graph code flow.
    pub fn add_code_flow(&mut self, code_flow: CodeFlow) {
        self.code_flows.push(code_flow);
    }

    /// Add a proposed surgical code fix.
    pub fn add_fix(&mut self, fix: Fix) {
        self.fixes.push(fix);
    }

    /// Attach Aegix Tri-Factor risk index metadata (`cvss`, `epss`, `reachability`).
    pub fn with_tri_factor(&mut self, cvss: f64, epss: f64, reachability: f64) {
        let tri_factor = (cvss * epss * reachability * 100.0).round() / 100.0;
        let mut props = match self.properties.take() {
            Some(serde_json::Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        };

        props.insert("cvss".to_string(), serde_json::json!(cvss));
        props.insert("epss".to_string(), serde_json::json!(epss));
        props.insert("reachability".to_string(), serde_json::json!(reachability));
        props.insert("triFactorScore".to_string(), serde_json::json!(tri_factor));

        self.properties = Some(serde_json::Value::Object(props));
    }

    /// Compute a deterministic partial fingerprint (SHA-256) from the rule and
    /// logical location of this result.
    ///
    /// The hash is always derived from the result's own fields. Values already
    /// present in `partialFingerprints` are never trusted or echoed back: SARIF
    /// input is attacker-controlled and could otherwise pin a fingerprint to a
    /// baseline entry and hide findings.
    pub fn compute_deterministic_fingerprint(&mut self) {
        let hash_hex = self.compute_fingerprint();
        let mut map = self.partial_fingerprints.take().unwrap_or_default();
        map.insert(FINGERPRINT_KEY.to_string(), hash_hex);
        self.partial_fingerprints = Some(map);
    }

    /// Builder method to attach confidence level.
    pub fn with_confidence(mut self, confidence: Confidence) -> Self {
        self.set_confidence(confidence);
        self
    }

    /// Set confidence level and sync to properties dictionary.
    pub fn set_confidence(&mut self, confidence: Confidence) {
        self.confidence = Some(confidence);
        let mut props = match self.properties.take() {
            Some(serde_json::Value::Object(map)) => map,
            _ => serde_json::Map::new(),
        };
        props.insert("confidence".to_string(), serde_json::json!(confidence));
        self.properties = Some(serde_json::Value::Object(props));
    }

    /// Compute or retrieve the deterministic fingerprint for this finding.
    ///
    /// The fingerprint is recomputed from local fields every time. Stored
    /// `partialFingerprints` values are deliberately ignored so that imported
    /// SARIF cannot forge a match against a baseline.
    pub fn fingerprint(&self) -> String {
        self.compute_fingerprint()
    }

    /// Canonical, delimiter-safe fingerprint over rule ID and primary location.
    ///
    /// Every variable-length field is length-prefixed and optional numeric
    /// fields carry an explicit presence tag. This prevents ambiguous
    /// concatenations such as `("a1", 2)` and `("a", 12)` hashing identically.
    fn compute_fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"aegix-fingerprint-v2\0");
        hash_str(&mut hasher, &self.rule_id);

        match self
            .locations
            .first()
            .and_then(|loc| loc.physical_location.as_ref())
        {
            Some(phys) => {
                hasher.update([1]);
                hash_str(&mut hasher, &phys.artifact_location.uri);
                match phys.region.as_ref() {
                    Some(reg) => {
                        hasher.update([1]);
                        hash_u64(&mut hasher, reg.start_line as u64);
                        hash_opt_u64(&mut hasher, reg.start_column.map(|v| v as u64));
                        hash_opt_u64(&mut hasher, reg.end_line.map(|v| v as u64));
                        hash_opt_u64(&mut hasher, reg.end_column.map(|v| v as u64));
                    }
                    None => hasher.update([0]),
                }
            }
            None => hasher.update([0]),
        }

        crate::hex_lower(hasher.finalize())
    }

    /// Convert this SARIF result into an OCSF v1.3.0 Vulnerability Finding event.
    pub fn to_ocsf(&self, product_name: &str) -> OcsfVulnerabilityFinding {
        let cvss = self
            .properties
            .as_ref()
            .and_then(|p| p.get("cvss")?.as_f64());
        let epss = self
            .properties
            .as_ref()
            .and_then(|p| p.get("epss")?.as_f64());
        let reach = self
            .properties
            .as_ref()
            .and_then(|p| p.get("reachability")?.as_f64());
        let tri_factor = self
            .properties
            .as_ref()
            .and_then(|p| p.get("triFactorScore")?.as_f64());

        let severity = match self.level {
            SarifLevel::Error => {
                if cvss.unwrap_or(0.0) >= 9.0 {
                    OcsfSeverity::Critical
                } else {
                    OcsfSeverity::High
                }
            }
            SarifLevel::Warning => OcsfSeverity::Medium,
            SarifLevel::Note => OcsfSeverity::Low,
            SarifLevel::None => OcsfSeverity::Informational,
        };

        OcsfVulnerabilityFinding {
            activity_id: 1, // Create
            activity_name: "Create".to_string(),
            category_uid: 2, // Findings
            category_name: "Findings".to_string(),
            class_uid: 2001, // Vulnerability Finding
            class_name: "Vulnerability Finding".to_string(),
            severity_id: severity as u8,
            severity: format!("{:?}", severity),
            status_id: 1, // New
            status: "New".to_string(),
            time: i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
                .unwrap_or(i64::MAX),
            metadata: OcsfProduct {
                product: product_name.to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            },
            finding_info: OcsfFindingInfo {
                title: self.rule_id.clone(),
                description: self.message.text.clone(),
            },
            vulnerabilities: vec![OcsfVulnerability {
                cve: self.rule_id.clone(),
                cvss_score: cvss,
                epss_score: epss,
                reachability: reach,
                tri_factor_score: tri_factor,
            }],
        }
    }
}

/// Severity level of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SarifLevel {
    None,
    Note,
    Warning,
    Error,
}

/// Confidence rating representing the likelihood that an alert is a true positive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Confidence::Low => write!(f, "Low"),
            Confidence::Medium => write!(f, "Medium"),
            Confidence::High => write!(f, "High"),
        }
    }
}

/// Encapsulates human-readable message text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    pub text: String,
}

/// Physical location of an identified vulnerability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Location {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub physical_location: Option<PhysicalLocation>,
}

/// Concrete file and region details.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalLocation {
    pub artifact_location: ArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<Region>,
}

/// Artifact URI pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactLocation {
    pub uri: String,
}

/// Text line and column boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Region {
    pub start_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
}

/// Represents a multi-step taint or call-graph path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeFlow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
    pub thread_flows: Vec<ThreadFlow>,
}

/// Execution steps within a single thread of execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadFlow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<Message>,
    pub locations: Vec<ThreadFlowLocation>,
}

/// A single step in a taint or execution flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreadFlowLocation {
    pub location: Location,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub importance: Option<String>,
}

/// Proposed surgical code remediation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fix {
    pub description: Message,
    pub artifact_changes: Vec<ArtifactChange>,
}

/// File-level changes within a proposed fix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactChange {
    pub artifact_location: ArtifactLocation,
    pub replacements: Vec<Replacement>,
}

/// Specific text substitution within an artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Replacement {
    pub deleted_region: Region,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inserted_content: Option<Message>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(rule: &str, uri: &str, line: usize, column: Option<usize>) -> SarifResult {
        let mut res = SarifResult::new(rule, SarifLevel::Error, "finding");
        res.add_location(uri, line, column, None, None);
        res
    }

    #[test]
    fn confidence_is_serialized_only_in_properties() {
        let mut res = result("CG-SQLI-001", "src/db.rs", 42, Some(3));
        res.set_confidence(Confidence::High);

        let value = serde_json::to_value(&res).expect("result serializes");
        assert!(
            value.get("confidence").is_none(),
            "SARIF 2.1.0 forbids a top-level confidence property: {value}"
        );
        assert_eq!(
            value["properties"]["confidence"], "high",
            "confidence must remain available in the properties bag: {value}"
        );
    }

    #[test]
    fn fingerprint_ignores_attacker_supplied_partial_fingerprint() {
        let mut res = result("CG-SQLI-001", "src/db.rs", 42, Some(3));
        let honest = res.fingerprint();

        let mut forged = std::collections::HashMap::new();
        forged.insert(
            "logicalLocationTokenHash/v1".to_string(),
            "attacker-controlled".to_string(),
        );
        forged.insert(
            "logicalLocationTokenHash/v2".to_string(),
            "forged".to_string(),
        );
        res.partial_fingerprints = Some(forged);

        assert_eq!(res.fingerprint(), honest);
    }

    #[test]
    fn fingerprint_disambiguates_ambiguous_concatenations() {
        // The legacy scheme concatenated rule + uri + line, so these paired
        // examples could collide. The v2 encoding must keep them distinct.
        let a = result("CG-SQLI-001", "src/a.rs1", 2, None);
        let b = result("CG-SQLI-001", "src/a.rs", 12, None);
        assert_ne!(a.fingerprint(), b.fingerprint());

        let c = result("RULE", "AB", 1, None);
        let d = result("RULEA", "B", 1, None);
        assert_ne!(c.fingerprint(), d.fingerprint());
    }

    #[test]
    fn fingerprint_includes_columns_and_end_positions() {
        let base = result("CG-SQLI-001", "src/db.rs", 42, Some(1));
        let mut moved = base.clone();
        if let Some(region) = moved.locations[0]
            .physical_location
            .as_mut()
            .and_then(|p| p.region.as_mut())
        {
            region.start_column = Some(2);
        }
        let mut extended = base.clone();
        if let Some(region) = extended.locations[0]
            .physical_location
            .as_mut()
            .and_then(|p| p.region.as_mut())
        {
            region.end_line = Some(42);
            region.end_column = Some(9);
        }

        assert_ne!(base.fingerprint(), moved.fingerprint());
        assert_ne!(base.fingerprint(), extended.fingerprint());
    }

    #[test]
    fn deterministic_fingerprint_is_stable_and_versioned() {
        let mut res = result("CG-SQLI-001", "src/db.rs", 42, Some(3));
        res.compute_deterministic_fingerprint();
        let stored = res
            .partial_fingerprints
            .as_ref()
            .and_then(|map| map.get(FINGERPRINT_KEY))
            .cloned()
            .expect("v2 fingerprint stored");
        assert_eq!(stored, res.fingerprint());
        assert_eq!(stored.len(), 64);
    }

    #[test]
    fn fingerprint_without_location_is_stable() {
        let a = SarifResult::new("CG-XSS-001", SarifLevel::Warning, "html sink");
        let b = SarifResult::new("CG-XSS-001", SarifLevel::Warning, "different message");
        assert_eq!(a.fingerprint(), b.fingerprint());
        assert_ne!(
            a.fingerprint(),
            result("CG-XSS-001", "a.html", 1, None).fingerprint()
        );
    }
}
