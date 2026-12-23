//! Cryptographic Scope Gate and pre-flight DNS target pinning.

use sha2::{Digest, Sha256};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::str::FromStr;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::cidr::{canonicalize_ipv4_forms, is_bogon_or_metadata, is_hard_block_bogon, Cidr};
use crate::error::NetError;
use crate::models::{PinnedTarget, SecurityScope};

/// Maximum size of a `.security-scope.yaml` file accepted from disk.
const MAX_SCOPE_FILE_BYTES: u64 = 1024 * 1024;

/// Strip surrounding brackets from a valid IPv6 literal (`"[::1]"` -> `"::1"`).
///
/// Non-IPv6 bracketed strings are returned unchanged so bracketed hostnames
/// cannot bypass domain checks.
#[must_use]
pub fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .filter(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
        .unwrap_or(host)
}

/// Authorization state of a [`ScopeGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeAuthorization {
    /// Loaded from an untrusted source and not yet HMAC-verified. Network engines must reject it.
    Unverified,
    /// HMAC-SHA256 verified against an engagement key.
    Verified,
    /// Explicit localhost-only development mode. Only loopback targets are permitted.
    LocalUnverified,
}

/// Scope Gate enforcing strict boundary validation before opening network sockets.
#[derive(Debug, Clone)]
pub struct ScopeGate {
    pub scope: SecurityScope,
    pub authorized_cidrs: Vec<Cidr>,
    pub excluded_cidrs: Vec<Cidr>,
    authorization: ScopeAuthorization,
}

impl ScopeGate {
    /// Construct a new ScopeGate from a declarative SecurityScope.
    ///
    /// The gate starts [`ScopeAuthorization::Unverified`]. Call [`ScopeGate::verify_hmac`] with
    /// the engagement key before handing it to a network engine.
    pub fn new(scope: SecurityScope) -> Self {
        let authorized_cidrs = scope
            .authorized_cidrs
            .iter()
            .filter_map(|s| Cidr::parse(s).ok())
            .collect();
        let excluded_cidrs = scope
            .excluded_cidrs
            .iter()
            .filter_map(|s| Cidr::parse(s).ok())
            .collect();

        Self {
            scope,
            authorized_cidrs,
            excluded_cidrs,
            authorization: ScopeAuthorization::Unverified,
        }
    }

    /// Build an explicit localhost-only gate for local development and tests.
    ///
    /// This bypasses HMAC verification but authorizes only `127.0.0.0/8`, `::1`, and the
    /// `localhost` hostname. It must never be used for remote targets.
    #[must_use]
    pub fn localhost_unverified() -> Self {
        let scope = SecurityScope {
            engagement_id: "local-unverified-development".to_string(),
            valid_from: None,
            valid_until: None,
            authorized_cidrs: vec!["127.0.0.0/8".to_string(), "::1/128".to_string()],
            excluded_cidrs: vec![],
            authorized_domains: vec!["localhost".to_string()],
            authorized_ports: vec![],
            signature: None,
        };
        let mut gate = Self::new(scope);
        gate.authorization = ScopeAuthorization::LocalUnverified;
        gate
    }

    /// Load and parse a `.security-scope.yaml` configuration file from disk.
    ///
    /// The returned gate is unverified until [`ScopeGate::verify_hmac`] succeeds.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, NetError> {
        let path = path.as_ref();
        let content =
            aegix_core::read_to_string_bounded(path, MAX_SCOPE_FILE_BYTES).map_err(|e| {
                NetError::ScopeParseError(format!("Failed to read {}: {e}", path.display()))
            })?;
        Self::from_str(&content)
    }

    /// Load a scope file and verify its HMAC signature in one step.
    pub fn from_file_verified(path: impl AsRef<Path>, secret_key: &[u8]) -> Result<Self, NetError> {
        let mut gate = Self::from_file(path)?;
        gate.verify_hmac(secret_key)?;
        Ok(gate)
    }

    /// Parse a `.security-scope.yaml` YAML string.
    pub fn from_yaml_str(yaml_str: &str) -> Result<Self, NetError> {
        aegix_core::yaml::ensure_within_budget(yaml_str)
            .map_err(|e| NetError::ScopeParseError(format!("Invalid YAML scope: {e}")))?;
        let scope: SecurityScope = serde_norway::from_str(yaml_str)
            .map_err(|e| NetError::ScopeParseError(format!("Invalid YAML syntax: {e}")))?;

        let gate = Self::new(scope);
        // Reject malformed CIDRs instead of silently dropping them.
        gate.validate_cidrs()?;
        gate.validate_domain_patterns()?;
        gate.validate_time_window()?;
        if gate.has_default_route() {
            return Err(NetError::ScopeParseError(
                "Scope authorizes 0.0.0.0/0 or ::/0. Default routes are forbidden; list explicit CIDRs."
                    .to_string(),
            ));
        }
        Ok(gate)
    }

    /// Reject malformed entries in `authorized_cidrs` and `excluded_cidrs`.
    fn validate_cidrs(&self) -> Result<(), NetError> {
        for cidr in self
            .scope
            .authorized_cidrs
            .iter()
            .chain(self.scope.excluded_cidrs.iter())
        {
            Cidr::parse(cidr).map_err(|e| {
                NetError::ScopeParseError(format!("Invalid CIDR '{cidr}' in scope: {e}"))
            })?;
        }
        Ok(())
    }

    /// Reject malformed `authorized_domains` entries before any scan starts.
    ///
    /// A wildcard is only accepted as a leading `*.` label with a non-empty
    /// suffix. This prevents an accidental `*.` entry (empty suffix), which
    /// would otherwise match every hostname.
    fn validate_domain_patterns(&self) -> Result<(), NetError> {
        for pattern in &self.scope.authorized_domains {
            let trimmed = pattern.trim();
            if trimmed.is_empty() {
                return Err(NetError::ScopeParseError(
                    "authorized_domains contains an empty pattern".to_string(),
                ));
            }
            if trimmed.contains(',') {
                return Err(NetError::ScopeParseError(format!(
                    "Invalid domain pattern '{pattern}': commas are not permitted"
                )));
            }
            if trimmed.contains("..") {
                return Err(NetError::ScopeParseError(format!(
                    "Invalid domain pattern '{pattern}': empty DNS labels ('..') are not permitted"
                )));
            }
            if let Some(suffix) = trimmed.strip_prefix("*.") {
                if suffix.is_empty() || suffix.contains('*') {
                    return Err(NetError::ScopeParseError(format!(
                        "Invalid wildcard domain pattern '{pattern}': expected '*.<domain>'"
                    )));
                }
            } else if trimmed.contains('*') {
                return Err(NetError::ScopeParseError(format!(
                    "Invalid domain pattern '{pattern}': '*' is only allowed as the leading '*.' label"
                )));
            }
        }
        Ok(())
    }

    /// Current authorization state.
    #[must_use]
    pub fn authorization(&self) -> ScopeAuthorization {
        self.authorization
    }

    /// Verify the scope HMAC and mark the gate authorized.
    pub fn verify_hmac(&mut self, secret_key: &[u8]) -> Result<(), NetError> {
        self.validate_cidrs()?;
        self.validate_domain_patterns()?;
        self.validate_time_window()?;
        if self.has_default_route() {
            return Err(NetError::ScopeParseError(
                "Scope authorizes 0.0.0.0/0 or ::/0. Default routes are forbidden; list explicit CIDRs."
                    .to_string(),
            ));
        }
        verify_scope_hmac(&self.scope, secret_key)?;
        self.authorization = ScopeAuthorization::Verified;
        Ok(())
    }

    /// Fail closed unless the gate is verified or explicitly localhost-only.
    ///
    /// Network engines must call this before opening a socket.
    pub fn require_authorized(&self) -> Result<(), NetError> {
        if self.authorization == ScopeAuthorization::Unverified {
            return Err(NetError::ScopeUnverified(format!(
                "Engagement '{}' has not been HMAC-verified. Pass --scope-key or use --allow-localhost-unverified for loopback-only testing.",
                self.scope.engagement_id
            )));
        }

        self.validate_cidrs()?;
        self.validate_domain_patterns()?;
        self.validate_time_window()?;

        if self.authorized_cidrs.is_empty() && self.scope.authorized_domains.is_empty() {
            return Err(NetError::ScopeViolation(format!(
                "Scope configuration for engagement '{}' defines zero authorized CIDRs or domains. All scanning is forbidden.",
                self.scope.engagement_id
            )));
        }

        if self.has_default_route() {
            return Err(NetError::ScopeViolation(format!(
                "Scope configuration for engagement '{}' authorizes a default route (0.0.0.0/0 or ::/0). List explicit CIDRs instead.",
                self.scope.engagement_id
            )));
        }

        Ok(())
    }

    /// Returns `true` if any authorized CIDR is a default route.
    #[must_use]
    pub fn has_default_route(&self) -> bool {
        self.authorized_cidrs
            .iter()
            .any(|c| matches!(c, Cidr::V4 { prefix: 0, .. } | Cidr::V6 { prefix: 0, .. }))
    }
}

/// Match a hostname against one `authorized_domains` pattern.
///
/// Wildcards are label-anchored: `*.example.com` matches `a.example.com`
/// and `a.b.example.com`, but never `notexample.com`, `example.com`, or
/// `.example.com`. Exact entries match case-insensitively and ignore a
/// single trailing DNS root dot.
fn domain_pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern_trimmed = pattern.trim();
    let host_trimmed = host.trim();
    let pattern = pattern_trimmed
        .strip_suffix('.')
        .unwrap_or(pattern_trimmed)
        .to_ascii_lowercase();
    let host = host_trimmed
        .strip_suffix('.')
        .unwrap_or(host_trimmed)
        .to_ascii_lowercase();
    if pattern.is_empty() || host.is_empty() {
        return false;
    }

    if let Some(suffix) = pattern.strip_prefix("*.") {
        return host
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'));
    }

    host == pattern
}

/// Parse one RFC 3339 scope bound, failing closed on malformed input.
fn parse_scope_time(field: &str, value: &str) -> Result<OffsetDateTime, NetError> {
    OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|e| NetError::ScopeParseError(format!("Invalid {field} '{value}' in scope: {e}")))
}

impl std::str::FromStr for ScopeGate {
    type Err = NetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_yaml_str(s)
    }
}

impl ScopeGate {
    /// Reject malformed or inverted validity windows at load and use time.
    ///
    /// A typo such as `2026-13-01T00:00:00Z` previously failed to parse and
    /// was silently ignored, so the scope never expired. Treat any present but
    /// unparsable bound as a hard error.
    fn validate_time_window(&self) -> Result<(), NetError> {
        let valid_from = self
            .scope
            .valid_from
            .as_deref()
            .map(|v| parse_scope_time("valid_from", v))
            .transpose()?;
        let valid_until = self
            .scope
            .valid_until
            .as_deref()
            .map(|v| parse_scope_time("valid_until", v))
            .transpose()?;

        if let (Some(from), Some(until)) = (valid_from, valid_until) {
            if from >= until {
                return Err(NetError::ScopeParseError(format!(
                    "Scope validity window is inverted: valid_from '{}' must be earlier than valid_until '{}'",
                    self.scope.valid_from.as_deref().unwrap_or_default(),
                    self.scope.valid_until.as_deref().unwrap_or_default()
                )));
            }
        }
        Ok(())
    }

    /// Check scope time validity against the current UTC timestamp.
    pub fn check_expiration(&self) -> Result<(), NetError> {
        self.validate_time_window()?;
        let now = OffsetDateTime::now_utc();

        if let Some(ref valid_until_str) = self.scope.valid_until {
            let valid_until = parse_scope_time("valid_until", valid_until_str)?;
            if now > valid_until {
                return Err(NetError::ScopeExpired {
                    expired_at: valid_until_str.clone(),
                    now: now.format(&Rfc3339).unwrap_or_default(),
                });
            }
        }

        if let Some(ref valid_from_str) = self.scope.valid_from {
            let valid_from = parse_scope_time("valid_from", valid_from_str)?;
            if now < valid_from {
                return Err(NetError::ScopeNotYetValid {
                    valid_from: valid_from_str.clone(),
                    now: now.format(&Rfc3339).unwrap_or_default(),
                });
            }
        }

        Ok(())
    }

    /// Validate a raw IP address and port against scope rules.
    pub fn validate_ip(&self, ip: IpAddr, port: u16) -> Result<PinnedTarget, NetError> {
        self.check_expiration()?;

        // 0. Localhost-only mode: never permit a non-loopback address, even if a malformed
        // scope tries to authorize one.
        let canonical_ip = canonicalize_ipv4_forms(ip);
        if self.authorization == ScopeAuthorization::LocalUnverified && !canonical_ip.is_loopback()
        {
            return Err(NetError::ScopeViolation(format!(
                "Local-unverified mode permits only loopback targets; {ip} is not loopback."
            )));
        }

        // 1. Fail-closed: An empty scope with no CIDRs and no domains authorizes nothing
        if self.authorized_cidrs.is_empty() && self.scope.authorized_domains.is_empty() {
            return Err(NetError::ScopeViolation(format!(
                "Scope configuration for engagement '{}' defines zero authorized CIDRs or domains. All scanning is forbidden.",
                self.scope.engagement_id
            )));
        }

        // 2. Bogon & Metadata Check.
        // Hard blocks (metadata, link-local, multicast, unspecified) are never permitted.
        // Private/reserved ranges are permitted only when a CIDR explicitly lists them.
        if let Some(bogon_reason) = is_bogon_or_metadata(ip) {
            let explicitly_authorized = self.authorized_cidrs.iter().any(|c| c.contains(ip));

            if is_hard_block_bogon(ip) || !explicitly_authorized {
                return Err(NetError::BogonBlacklisted {
                    target: ip.to_string(),
                    ip,
                    reason: bogon_reason.to_string(),
                });
            }
        }

        // 3. Excluded CIDRs Check
        for excluded in &self.excluded_cidrs {
            if excluded.contains(ip) {
                return Err(NetError::ScopeViolation(format!(
                    "IP {ip} matches explicitly excluded CIDR range {:?}",
                    excluded
                )));
            }
        }

        // 4. Authorized CIDRs Check
        if !self.authorized_cidrs.is_empty() {
            let in_authorized = self.authorized_cidrs.iter().any(|c| c.contains(ip));
            if !in_authorized {
                return Err(NetError::ScopeViolation(format!(
                    "IP {ip} is not within any authorized CIDR range for engagement '{}'",
                    self.scope.engagement_id
                )));
            }
        }

        // 5. Authorized Ports Check
        if !self.scope.authorized_ports.is_empty() && !self.scope.authorized_ports.contains(&port) {
            return Err(NetError::ScopeViolation(format!(
                "Port {port} is not permitted by authorized_ports whitelist ({:?})",
                self.scope.authorized_ports
            )));
        }

        Ok(PinnedTarget::new(ip.to_string(), ip, port))
    }

    /// Validate a target (hostname or IP string) and port against scope rules without DNS resolution.
    pub fn validate_host(&self, host: &str, port: u16) -> Result<(), NetError> {
        let host = strip_ipv6_brackets(host.trim());
        self.check_expiration()?;
        self.validate_cidrs()?;
        self.validate_domain_patterns()?;

        // 0. Localhost-only mode: reject remote hostnames and non-loopback literals.
        if self.authorization == ScopeAuthorization::LocalUnverified {
            let is_loopback_literal = host
                .parse::<IpAddr>()
                .map(|ip| canonicalize_ipv4_forms(ip).is_loopback())
                .unwrap_or(false);
            let is_localhost_name = host
                .strip_suffix('.')
                .unwrap_or(host)
                .eq_ignore_ascii_case("localhost");
            if !is_localhost_name && !is_loopback_literal {
                return Err(NetError::ScopeViolation(format!(
                    "Local-unverified mode permits only 'localhost' or loopback IP literals; '{host}' is not allowed."
                )));
            }
        }

        // 1. Fail-closed check
        if self.authorized_cidrs.is_empty() && self.scope.authorized_domains.is_empty() {
            return Err(NetError::ScopeViolation(format!(
                "Scope configuration for engagement '{}' defines zero authorized CIDRs or domains. All scanning is forbidden.",
                self.scope.engagement_id
            )));
        }

        // Direct IP check
        if let Ok(ip) = IpAddr::from_str(host) {
            if self.authorized_cidrs.is_empty() {
                return Err(NetError::ScopeViolation(format!(
                    "Target '{host}' is an IP address, but engagement '{}' authorizes only domain names ({:?}) without CIDR whitelisting.",
                    self.scope.engagement_id, self.scope.authorized_domains
                )));
            }
            let _ = self.validate_ip(ip, port)?;
            return Ok(());
        }

        // Domain whitelist check
        if !self.scope.authorized_domains.is_empty() {
            let domain_authorized = self
                .scope
                .authorized_domains
                .iter()
                .any(|d| domain_pattern_matches(d, host));

            if !domain_authorized {
                return Err(NetError::ScopeViolation(format!(
                    "Domain '{host}' is not in authorized_domains whitelist ({:?})",
                    self.scope.authorized_domains
                )));
            }
        }

        // Authorized Ports Check
        if !self.scope.authorized_ports.is_empty() && !self.scope.authorized_ports.contains(&port) {
            return Err(NetError::ScopeViolation(format!(
                "Port {port} is not permitted by authorized_ports whitelist ({:?})",
                self.scope.authorized_ports
            )));
        }

        Ok(())
    }

    /// Validate a target (hostname or IP string) and resolve to a TOCTOU-safe PinnedTarget.
    ///
    /// Every resolved `A` and `AAAA` record is checked. If *any* address is out of scope or
    /// points to a bogon/cloud metadata service, the entire target is rejected immediately.
    pub fn validate_target(&self, target: &str, port: u16) -> Result<PinnedTarget, NetError> {
        let target = strip_ipv6_brackets(target.trim());
        self.validate_host(target, port)?;

        if let Ok(ip) = IpAddr::from_str(target) {
            return self.validate_ip(ip, port);
        }

        // One-time DNS resolution with strict validation on every returned IP
        let socket_str = format!("{target}:{port}");
        let addrs: Vec<std::net::SocketAddr> = socket_str
            .to_socket_addrs()
            .map_err(|e| NetError::DnsResolutionFailed {
                host: target.to_string(),
                reason: e.to_string(),
            })?
            .collect();

        if addrs.is_empty() {
            return Err(NetError::DnsResolutionFailed {
                host: target.to_string(),
                reason: "DNS resolution returned 0 IP records".to_string(),
            });
        }

        // Ensure ALL resolved IPs conform to the scope gate (prevent multi-A DNS rebinding)
        let mut first_valid_ip = None;
        for addr in &addrs {
            let ip = addr.ip();
            let _ = self.validate_ip(ip, port)?;
            if first_valid_ip.is_none() {
                first_valid_ip = Some(ip);
            }
        }

        let pinned_ip = first_valid_ip.ok_or_else(|| NetError::DnsResolutionFailed {
            host: target.to_string(),
            reason: "DNS resolution returned 0 IP records".to_string(),
        })?;
        Ok(PinnedTarget::new(target, pinned_ip, port))
    }
}

/// Computes RFC 2104 compliant HMAC-SHA256 without external dependencies.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let res: [u8; 32] = outer.finalize().into();
    res
}

/// Canonical HMAC format version. Bump when the signed field set changes.
pub const SCOPE_HMAC_VERSION: &str = "aegix-scope-v2";

/// Append a length-prefixed field so delimiters inside values cannot create ambiguity.
fn push_canonical_field(buf: &mut String, value: &str) {
    use std::fmt::Write;
    let _ = write!(buf, "{}:{value}", value.len());
}

/// Generates a canonical hex HMAC-SHA256 signature for a `SecurityScope`.
///
/// Version 2 signs the engagement metadata, CIDRs, domains, and `authorized_ports`.
#[must_use]
pub fn generate_scope_hmac(scope: &SecurityScope, secret_key: &[u8]) -> String {
    let ports = scope
        .authorized_ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");

    let mut canonical = String::new();
    push_canonical_field(&mut canonical, SCOPE_HMAC_VERSION);
    push_canonical_field(&mut canonical, &scope.engagement_id);
    push_canonical_field(&mut canonical, scope.valid_from.as_deref().unwrap_or(""));
    push_canonical_field(&mut canonical, scope.valid_until.as_deref().unwrap_or(""));
    push_canonical_field(&mut canonical, &scope.authorized_cidrs.join(","));
    push_canonical_field(&mut canonical, &scope.excluded_cidrs.join(","));
    push_canonical_field(&mut canonical, &scope.authorized_domains.join(","));
    push_canonical_field(&mut canonical, &ports);

    let digest = hmac_sha256(secret_key, canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Constant-time comparison for lowercase hex signatures.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifies that a `SecurityScope` carries a valid HMAC-SHA256 signature.
pub fn verify_scope_hmac(scope: &SecurityScope, secret_key: &[u8]) -> Result<(), NetError> {
    let signature = scope
        .signature
        .as_deref()
        .ok_or(NetError::MissingSignature)?;
    let expected = generate_scope_hmac(scope, secret_key);

    if constant_time_eq(
        signature.to_ascii_lowercase().as_bytes(),
        expected.as_bytes(),
    ) {
        Ok(())
    } else {
        Err(NetError::InvalidSignature {
            engagement_id: scope.engagement_id.clone(),
        })
    }
}
