use crate::error::PipelineError;
use crate::models::{PipelineFinding, PipelineRuleId, ProvenanceVerification, SlsaStatement};
use crate::parser::PipelineParser;
use crate::traits::SlsaAuditor;
use sha2::{Digest, Sha256};

pub struct DefaultSlsaAuditor;

impl SlsaAuditor for DefaultSlsaAuditor {
    fn audit_slsa(
        &self,
        statement: &SlsaStatement,
        file_path: &str,
        raw_content: &str,
        target_artifact_digest: Option<&str>,
        trusted_builders: &[String],
        expected_source_repo: Option<&str>,
    ) -> Result<Vec<PipelineFinding>, PipelineError> {
        let mut findings = Vec::new();

        // --------------------------------------------------------------------
        // CG-PIPE-011: Unsigned or Unverifiable SLSA Provenance
        // --------------------------------------------------------------------
        let (line, col) = PipelineParser::calculate_line_hint(raw_content, "signature");
        match &statement.verification {
            ProvenanceVerification::Verified { .. } => {}
            ProvenanceVerification::Unsigned => {
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe011,
                    file_path,
                    line,
                    col,
                    "/signatures",
                    "SLSA provenance is a bare in-toto statement with no DSSE signature. Its builder identity and subject digests are unauthenticated.".to_string(),
                    "Wrap provenance in a DSSE envelope signed by a trusted builder key and verify it with --trusted-keyring.".to_string(),
                ));
            }
            ProvenanceVerification::Unverified(reason) => {
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe011,
                    file_path,
                    line,
                    col,
                    "/signatures",
                    format!(
                        "DSSE provenance signature could not be verified: {}.",
                        reason
                    ),
                    "Configure at least one trusted builder public key via --trusted-keyring before accepting provenance.".to_string(),
                ));
            }
            ProvenanceVerification::Invalid(reason) => {
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe011,
                    file_path,
                    line,
                    col,
                    "/signatures",
                    format!("DSSE provenance signature verification failed: {}.", reason),
                    "Reject the attestation and regenerate it from a trusted builder. Rotate the signing key if compromise is suspected.".to_string(),
                ));
            }
        }

        // --------------------------------------------------------------------
        // CG-PIPE-008: SLSA Artifact Digest Mismatch
        // --------------------------------------------------------------------
        if let Some(expected_digest) = target_artifact_digest {
            let clean_expected = expected_digest.trim().to_ascii_lowercase();
            let matches_subject = statement.subject.iter().any(|subj| {
                subj.digest
                    .values()
                    .any(|d| d.trim().to_ascii_lowercase() == clean_expected)
            });

            if !matches_subject {
                let (line, col) = PipelineParser::calculate_line_hint(raw_content, "digest");
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe008,
                    file_path,
                    line,
                    col,
                    "/subject/0/digest",
                    format!(
                        "Cryptographic digest mismatch: target artifact SHA-256 '{}' does not match any subject in provenance statement.",
                        clean_expected
                    ),
                    "Verify the integrity of the artifact and attestation. Re-generate provenance from the original builder.".to_string(),
                ));
            }
        } else {
            // Standalone attestation verification: ensure valid subject digests exist
            if statement.subject.is_empty() {
                let (line, col) = PipelineParser::calculate_line_hint(raw_content, "subject");
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe008,
                    file_path,
                    line,
                    col,
                    "/subject",
                    "SLSA provenance statement contains an empty `subject` list.".to_string(),
                    "Ensure release build targets are declared with cryptographic digests in `subject`.".to_string(),
                ));
            } else {
                for (idx, subj) in statement.subject.iter().enumerate() {
                    let has_valid_sha256 = subj.digest.iter().any(|(algo, val)| {
                        algo.eq_ignore_ascii_case("sha256")
                            && val.len() == 64
                            && val.chars().all(|c| c.is_ascii_hexdigit())
                    });

                    if !has_valid_sha256 {
                        let (line, col) =
                            PipelineParser::calculate_line_hint(raw_content, &subj.name);
                        findings.push(Self::build_finding(
                            PipelineRuleId::CgPipe008,
                            file_path,
                            line,
                            col,
                            format!("/subject/{}/digest", idx),
                            format!(
                                "Subject '{}' lacks a valid 64-character hexadecimal SHA-256 digest.",
                                subj.name
                            ),
                            "Provide an immutable 64-character SHA-256 hash for each provenance subject.".to_string(),
                        ));
                    }
                }
            }
        }

        // --------------------------------------------------------------------
        // CG-PIPE-009: Untrusted SLSA Builder Identity
        // --------------------------------------------------------------------
        if let Some(builder_id) = statement.predicate.builder_id() {
            let is_untrusted = if !trusted_builders.is_empty() {
                !trusted_builders
                    .iter()
                    .any(|tb| builder_matches_trusted(builder_id, tb))
            } else {
                // Default heuristic: flag empty, local, or placeholder builder IDs
                builder_id.is_empty()
                    || builder_id.contains("example.com")
                    || builder_id.contains("untrusted")
                    || builder_id.contains("localhost")
            };

            if is_untrusted {
                let (line, col) = PipelineParser::calculate_line_hint(raw_content, builder_id);
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe009,
                    file_path,
                    line,
                    col,
                    "/predicate/builder/id",
                    format!(
                        "Builder identity '{}' is not recognized as a trusted SLSA builder.",
                        builder_id
                    ),
                    "Configure trusted builder identities (e.g. GitHub Actions hosted builders, Google Cloud Build) in Aegix policy.".to_string(),
                ));
            }
        } else {
            let (line, col) = PipelineParser::calculate_line_hint(raw_content, "predicate");
            findings.push(Self::build_finding(
                PipelineRuleId::CgPipe009,
                file_path,
                line,
                col,
                "/predicate/builder",
                "SLSA provenance attestation omits required builder identity.".to_string(),
                "Include a valid builder identity URI in the provenance predicate.".to_string(),
            ));
        }

        // --------------------------------------------------------------------
        // CG-PIPE-010: Tampered Source Repository Materials
        // --------------------------------------------------------------------
        let materials = statement.predicate.materials();
        if let Some(expected_repo) = expected_source_repo {
            let has_matching_source = materials
                .iter()
                .any(|(uri, _)| material_matches_repo(uri, expected_repo));

            if materials.is_empty() || !has_matching_source {
                let (line, col) = PipelineParser::calculate_line_hint(raw_content, "materials");
                findings.push(Self::build_finding(
                    PipelineRuleId::CgPipe010,
                    file_path,
                    line,
                    col,
                    "/predicate/materials",
                    format!(
                        "SLSA materials do not match expected source repository '{}'.",
                        expected_repo
                    ),
                    "Verify that the build attestation originated from the official source repository.".to_string(),
                ));
            }
        }

        Ok(findings)
    }
}

/// Match a SLSA builder URI against a trusted builder identity without substring spoofing.
///
/// Allows exact matches or a trusted prefix bounded by `/` or `@`
/// (for example `https://github.com/slsa-framework/slsa-github-generator` matches
/// `.../slsa-github-generator/.github/workflows/...` but never `https://evil.test/?x=...`).
fn builder_matches_trusted(builder_id: &str, trusted: &str) -> bool {
    let builder = builder_id.trim();
    let trusted = trusted.trim().trim_end_matches('/');
    if builder.is_empty() || trusted.is_empty() || trusted == "*" {
        return false;
    }
    if builder.eq_ignore_ascii_case(trusted) {
        return true;
    }
    let builder_lower = builder.to_ascii_lowercase();
    let trusted_lower = trusted.to_ascii_lowercase();
    builder_lower
        .strip_prefix(&trusted_lower)
        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('@'))
}

/// Normalize a source repository URI for exact repo comparison.
fn normalize_repo_uri(uri: &str) -> String {
    let s = uri.trim();
    let s = s
        .strip_prefix("git+")
        .or_else(|| s.strip_prefix("GIT+"))
        .unwrap_or(s);
    let s = s.split_once('@').map(|(base, _)| base).unwrap_or(s);
    let s = s.split_once('#').map(|(base, _)| base).unwrap_or(s);
    let s = s.trim_end_matches('/');
    let s = s
        .strip_suffix(".git")
        .or_else(|| s.strip_suffix(".GIT"))
        .unwrap_or(s);
    s.to_ascii_lowercase()
}

fn material_matches_repo(material_uri: &str, expected_repo: &str) -> bool {
    let expected = normalize_repo_uri(expected_repo);
    !expected.is_empty() && normalize_repo_uri(material_uri) == expected
}

impl DefaultSlsaAuditor {
    fn build_finding(
        rule: PipelineRuleId,
        file_path: &str,
        line: usize,
        column: usize,
        location_path: impl Into<String>,
        description: String,
        remediation: String,
    ) -> PipelineFinding {
        let loc_str = location_path.into();
        let mut hasher = Sha256::new();
        hasher.update(rule.as_str().as_bytes());
        hasher.update(file_path.as_bytes());
        hasher.update(loc_str.as_bytes());
        hasher.update(description.as_bytes());
        let fingerprint = aegix_core::hex_lower(hasher.finalize());

        PipelineFinding {
            rule_id: rule.as_str().to_string(),
            title: rule.title().to_string(),
            description,
            severity: rule.severity(),
            confidence: rule.confidence(),
            cwe: rule.cwe(),
            file_path: file_path.to_string(),
            line,
            column,
            location_path: loc_str,
            remediation,
            fingerprint,
        }
    }
}
