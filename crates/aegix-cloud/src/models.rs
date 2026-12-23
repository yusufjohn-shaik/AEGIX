//! Canonical Intermediate Representation (IR), polymorphic deserializers, and finding models.

use aegix_core::sarif::{Confidence, SarifLevel};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Cloud service provider identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudProvider {
    Aws,
    Gcp,
    Azure,
    Generic,
}

impl std::fmt::Display for CloudProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aws => write!(f, "AWS"),
            Self::Gcp => write!(f, "GCP"),
            Self::Azure => write!(f, "Azure"),
            Self::Generic => write!(f, "Generic"),
        }
    }
}

/// Robust polymorphic deserializer handling scalar String or Vec<String>.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrVec {
    Single(String),
    Multiple(Vec<String>),
}

impl StringOrVec {
    /// Returns all values as a unified vector of string slices.
    pub fn as_slice_strings(&self) -> Vec<&str> {
        match self {
            Self::Single(s) => vec![s.as_str()],
            Self::Multiple(vec) => vec.iter().map(|s| s.as_str()).collect(),
        }
    }

    /// Checks if any item matches the target string (case-insensitive for actions).
    pub fn contains_ignore_ascii_case(&self, target: &str) -> bool {
        match self {
            Self::Single(s) => s.eq_ignore_ascii_case(target),
            Self::Multiple(vec) => vec.iter().any(|s| s.eq_ignore_ascii_case(target)),
        }
    }

    /// Checks if any item matches the wildcard pattern or exact string (case-insensitive).
    ///
    /// Supports AWS IAM `*` (zero or more chars, including `*:*` matching any action)
    /// and `?` (single char) wildcards.
    pub fn matches_pattern(&self, pattern: &str) -> bool {
        self.as_slice_strings()
            .iter()
            .any(|val| iam_wildcard_match(val, pattern))
    }
}

/// Case-insensitive IAM wildcard matcher supporting `*` and `?`.
///
/// Treats `*:*` equivalently to `*` so `"Action": "*:*"` matches all actions.
fn iam_wildcard_match(pattern: &str, candidate: &str) -> bool {
    let pattern = if pattern == "*:*" { "*" } else { pattern };
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let c: Vec<u8> = candidate.bytes().map(|b| b.to_ascii_lowercase()).collect();

    let (mut pi, mut ci) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ci < c.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == c[ci]) {
            pi += 1;
            ci += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ci;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ci = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }

    pi == p.len()
}

/// Representation of AWS IAM Principal duality (Wildcard "*" vs. Structured Object).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Principal {
    Wildcard(String),
    Structured(HashMap<String, StringOrVec>),
}

impl Principal {
    /// Returns true if the principal grants anonymous public access ("*").
    pub fn is_public_wildcard(&self) -> bool {
        match self {
            Self::Wildcard(s) => s == "*",
            Self::Structured(map) => map.iter().any(|(k, v)| {
                k == "*"
                    || v.as_slice_strings()
                        .iter()
                        .any(|p| *p == "*" || *p == "arn:aws:iam::*:root")
            }),
        }
    }
}

/// Statement Effect (Allow or Deny).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StatementEffect {
    Allow,
    Deny,
}

/// Canonical IAM Policy Statement IR.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Statement {
    #[serde(default)]
    pub sid: Option<String>,
    pub effect: StatementEffect,
    #[serde(default)]
    pub principal: Option<Principal>,
    #[serde(default)]
    pub not_principal: Option<Principal>,
    #[serde(default)]
    pub action: Option<StringOrVec>,
    #[serde(default)]
    pub not_action: Option<StringOrVec>,
    #[serde(default)]
    pub resource: Option<StringOrVec>,
    #[serde(default)]
    pub not_resource: Option<StringOrVec>,
    #[serde(default)]
    pub condition: Option<HashMap<String, serde_json::Value>>,
}

impl Statement {
    /// Checks whether this statement grants the specified action.
    ///
    /// Evaluates `Action` case-insensitively with `*` / `*:*` / `?` wildcards and
    /// treats `Allow` + `NotAction` as granting any action not matched by `NotAction`.
    pub fn allows_action(&self, target_action: &str) -> bool {
        if self.effect != StatementEffect::Allow {
            return false;
        }
        if let Some(ref action) = self.action {
            action.matches_pattern(target_action)
        } else if let Some(ref not_action) = self.not_action {
            // An Allow statement with NotAction grants every action outside the exclusion list.
            !not_action.matches_pattern(target_action)
        } else {
            false
        }
    }

    /// Checks whether this statement targets the wildcard resource (`"*"`) or uses `NotResource`.
    pub fn allows_wildcard_resource(&self) -> bool {
        if self.effect != StatementEffect::Allow {
            return false;
        }
        if self.not_resource.is_some() {
            return true;
        }
        if let Some(ref res) = self.resource {
            res.as_slice_strings()
                .iter()
                .any(|r| *r == "*" || *r == "*/*")
        } else {
            false
        }
    }

    /// Checks whether this statement effectively targets a public principal (`*` or `NotPrincipal`).
    pub fn has_public_principal(&self) -> bool {
        if self.effect != StatementEffect::Allow {
            return false;
        }
        self.not_principal.is_some()
            || self
                .principal
                .as_ref()
                .is_some_and(Principal::is_public_wildcard)
    }

    /// Checks whether the statement contains conditions that actually narrow
    /// access. A non-empty `Condition` block is not proof of restriction:
    /// `{"StringLike": {"aws:PrincipalArn": "*"}}` matches every principal and
    /// `{"Bool": {"aws:MultiFactorAuthPresent": false}}` permits requests without
    /// MFA. Unknown operators fail closed (reported), and every condition entry
    /// must be a real constraint.
    pub fn has_restricting_conditions(&self) -> bool {
        let Some(cond) = self.condition.as_ref() else {
            return false;
        };
        if cond.is_empty() {
            return false;
        }

        for (operator, operands) in cond {
            if !is_known_condition_operator(operator) {
                return false;
            }
            let Some(map) = operands.as_object() else {
                return false;
            };
            if map.is_empty() {
                return false;
            }
            for (key, value) in map {
                if !condition_entry_is_restricting(operator, key, value) {
                    return false;
                }
            }
        }

        true
    }
}

/// IAM condition operators with understood semantics. Unknown operators are
/// treated as non-restricting so they cannot hide a finding.
fn is_known_condition_operator(operator: &str) -> bool {
    matches!(
        operator,
        "StringEquals"
            | "StringNotEquals"
            | "StringEqualsIgnoreCase"
            | "StringNotEqualsIgnoreCase"
            | "StringLike"
            | "StringNotLike"
            | "NumericEquals"
            | "NumericNotEquals"
            | "NumericLessThan"
            | "NumericLessThanEquals"
            | "NumericGreaterThan"
            | "NumericGreaterThanEquals"
            | "DateEquals"
            | "DateNotEquals"
            | "DateLessThan"
            | "DateLessThanEquals"
            | "DateGreaterThan"
            | "DateGreaterThanEquals"
            | "Bool"
            | "BinaryEquals"
            | "IpAddress"
            | "NotIpAddress"
            | "ArnEquals"
            | "ArnLike"
            | "ArnNotEquals"
            | "ArnNotLike"
            | "Null"
    )
}

/// Returns true only when a condition entry genuinely narrows access.
fn condition_entry_is_restricting(operator: &str, key: &str, value: &serde_json::Value) -> bool {
    if let serde_json::Value::Array(values) = value {
        return !values.is_empty()
            && values
                .iter()
                .all(|v| condition_entry_is_restricting(operator, key, v));
    }

    let as_bool = match value {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        serde_json::Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    };

    if operator == "Bool" {
        let key_lower = key.to_ascii_lowercase();
        let security_true_key = matches!(
            key_lower.as_str(),
            "aws:multifactorauthpresent"
                | "aws:securetransport"
                | "aws:principalisawsservice"
                | "aws:viaawsservice"
        );
        if security_true_key && as_bool == Some(false) {
            return false;
        }
        return as_bool.is_some();
    }

    if operator == "Null" {
        // `{"Null": {"key": true}}` matches when the key is absent (fail closed).
        return as_bool == Some(false);
    }

    match value {
        serde_json::Value::String(text) => {
            let trimmed = text.trim();
            !trimmed.is_empty()
                && !trimmed
                    .chars()
                    .all(|c| c == '*' || c == '?' || c == ':' || c.is_whitespace())
        }
        serde_json::Value::Bool(_) | serde_json::Value::Number(_) => true,
        _ => false,
    }
}

/// Canonical IAM Policy IR.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IamPolicy {
    pub provider: CloudProvider,
    pub policy_id: Option<String>,
    pub policy_name: Option<String>,
    pub statements: Vec<Statement>,
    pub attached_roles: Vec<String>,
    pub raw_json: Option<serde_json::Value>,
}

/// Security Group and NSG Ingress/Egress Rule IR.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityGroupRule {
    pub rule_id: Option<String>,
    pub direction: RuleDirection,
    pub action: RuleAction,
    pub protocol: String, // tcp, udp, icmp, *
    pub from_port: Option<i32>,
    pub to_port: Option<i32>,
    pub cidr_blocks: Vec<String>,
    pub ipv6_cidr_blocks: Vec<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleDirection {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Deny,
}

/// Canonical Cloud Resource Types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudResourceType {
    StorageBucket,
    SecurityGroup,
    NetworkSecurityGroup,
    IamRole,
    IcpBinding,
    AzureRoleAssignment,
    Generic,
}

/// Canonical Cloud Resource Representation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudResource {
    pub provider: CloudProvider,
    pub resource_type: CloudResourceType,
    pub id: String,
    pub name: String,
    pub tags: HashMap<String, String>,
    pub server_side_encryption: Option<ServerSideEncryption>,
    pub security_rules: Vec<SecurityGroupRule>,
    pub associated_policies: Vec<IamPolicy>,
    pub raw_properties: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSideEncryption {
    pub enabled: bool,
    pub algorithm: Option<String>,
    pub kms_key_id: Option<String>,
}

/// Unified Ingestion Output Configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudConfig {
    pub detected_provider: CloudProvider,
    pub resources: Vec<CloudResource>,
    pub policies: Vec<IamPolicy>,
}

/// Cloud Vulnerability Finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudFinding {
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: SarifLevel,
    pub confidence: Confidence,
    pub cwe: u32,
    pub provider: CloudProvider,
    pub resource_id: String,
    pub configuration_path: String,
    pub remediation: String,
}

/// Final Audit Report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudAuditReport {
    pub provider: CloudProvider,
    pub total_resources_evaluated: usize,
    pub total_policies_evaluated: usize,
    pub findings: Vec<CloudFinding>,
}

#[cfg(test)]
mod p1_condition_tests {
    use super::*;

    fn statement(condition: serde_json::Value) -> Statement {
        serde_json::from_value(serde_json::json!({
            "Effect": "Allow",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": condition
        }))
        .expect("valid statement")
    }

    #[test]
    fn wildcard_condition_value_does_not_restrict() {
        let stmt = statement(serde_json::json!({
            "StringLike": { "aws:PrincipalArn": "*" }
        }));
        assert!(!stmt.has_restricting_conditions());
    }

    #[test]
    fn wildcard_inside_array_does_not_restrict() {
        let stmt = statement(serde_json::json!({
            "StringLike": { "aws:PrincipalArn": ["*", "arn:aws:iam::123456789012:root"] }
        }));
        assert!(!stmt.has_restricting_conditions());
    }

    #[test]
    fn concrete_condition_value_restricts() {
        let stmt = statement(serde_json::json!({
            "StringEquals": { "aws:PrincipalAccount": "123456789012" }
        }));
        assert!(stmt.has_restricting_conditions());
    }

    #[test]
    fn unknown_condition_operator_fails_closed() {
        let stmt = statement(serde_json::json!({
            "ForAllValues:StringEquals": { "aws:PrincipalAccount": "123456789012" }
        }));
        assert!(!stmt.has_restricting_conditions());
    }

    #[test]
    fn empty_condition_maps_do_not_restrict() {
        let empty_object = statement(serde_json::json!({}));
        assert!(!empty_object.has_restricting_conditions());

        let empty_map = statement(serde_json::json!({ "StringEquals": {} }));
        assert!(!empty_map.has_restricting_conditions());

        let empty_array = statement(serde_json::json!({
            "StringEquals": { "aws:PrincipalAccount": [] }
        }));
        assert!(!empty_array.has_restricting_conditions());
    }

    #[test]
    fn bool_false_on_security_key_and_null_true_do_not_restrict() {
        let no_mfa = statement(serde_json::json!({
            "Bool": { "aws:MultiFactorAuthPresent": false }
        }));
        assert!(!no_mfa.has_restricting_conditions());

        let insecure_transport = statement(serde_json::json!({
            "Bool": { "aws:SecureTransport": "false" }
        }));
        assert!(!insecure_transport.has_restricting_conditions());

        let mfa_required = statement(serde_json::json!({
            "Bool": { "aws:MultiFactorAuthPresent": true }
        }));
        assert!(mfa_required.has_restricting_conditions());

        let null_absent = statement(serde_json::json!({
            "Null": { "aws:MultiFactorAuthPresent": true }
        }));
        assert!(!null_absent.has_restricting_conditions());

        let null_present = statement(serde_json::json!({
            "Null": { "aws:MultiFactorAuthPresent": false }
        }));
        assert!(null_present.has_restricting_conditions());
    }

    #[test]
    fn action_matching_handles_colon_wildcard_case_and_not_fields() {
        let colon_star: Statement = serde_json::from_value(serde_json::json!({
            "Effect": "Allow",
            "Action": "*:*",
            "Resource": "*"
        }))
        .unwrap();
        assert!(colon_star.allows_action("*"));
        assert!(colon_star.allows_action("IAM:PassRole"));

        let case_stmt: Statement = serde_json::from_value(serde_json::json!({
            "Effect": "Allow",
            "Action": "IAM:pass*",
            "Resource": "*"
        }))
        .unwrap();
        assert!(case_stmt.allows_action("iam:PassRole"));

        let not_stmt: Statement = serde_json::from_value(serde_json::json!({
            "Effect": "Allow",
            "NotAction": "s3:*",
            "NotResource": "arn:aws:s3:::audit-logs/*",
            "NotPrincipal": { "AWS": "arn:aws:iam::123456789012:root" }
        }))
        .unwrap();
        assert!(not_stmt.allows_action("iam:CreateAccessKey"));
        assert!(!not_stmt.allows_action("s3:GetObject"));
        assert!(not_stmt.allows_wildcard_resource());
        assert!(not_stmt.has_public_principal());
    }
}
