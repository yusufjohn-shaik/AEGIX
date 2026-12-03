use aegix_pipeline::dsse::{pre_auth_encoding, TrustedKeyRing};
use aegix_pipeline::models::{PipelineRuleId, ProvenanceVerification};
use aegix_pipeline::parser::PipelineParser;
use aegix_pipeline::slsa::DefaultSlsaAuditor;
use aegix_pipeline::traits::SlsaAuditor;
use base64::prelude::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::path::Path;

const VALID_FIXTURE: &str = "../../tests/fixtures/vulnerable-pipeline/slsa-valid-provenance.json";
const TRUSTED_BUILDER: &str = "https://github.com/slsa-framework/slsa-github-generator";
const EXPECTED_REPO: &str = "https://github.com/yusufjohn-shaik/AEGIX";

fn audit(statement: &aegix_pipeline::SlsaStatement, raw: &str) -> Vec<String> {
    DefaultSlsaAuditor
        .audit_slsa(
            statement,
            VALID_FIXTURE,
            raw,
            None,
            &[TRUSTED_BUILDER.to_string()],
            Some(EXPECTED_REPO),
        )
        .expect("auditor runs")
        .into_iter()
        .map(|finding| finding.rule_id)
        .collect()
}

fn signed_envelope(payload: &[u8], keyid: &str) -> (String, TrustedKeyRing) {
    let key_pair =
        Ed25519KeyPair::from_seed_unchecked(&[42u8; 32]).expect("deterministic Ed25519 key");
    let payload_type = "application/vnd.in-toto+json";
    let pae = pre_auth_encoding(payload_type, payload);
    let signature = key_pair.sign(&pae);

    let envelope = serde_json::json!({
        "payloadType": payload_type,
        "payload": BASE64_STANDARD.encode(payload),
        "signatures": [{
            "keyid": keyid,
            "sig": BASE64_STANDARD.encode(signature.as_ref()),
        }],
    });

    let keyring_json = serde_json::json!({
        "keys": [{
            "keyid": keyid,
            "algorithm": "ed25519",
            "public_key": BASE64_STANDARD.encode(key_pair.public_key().as_ref()),
        }],
    });

    (
        serde_json::to_string(&envelope).expect("serialize envelope"),
        TrustedKeyRing::from_json_str(&keyring_json.to_string()).expect("valid keyring"),
    )
}

#[test]
fn test_unsigned_provenance_is_flagged() {
    let fixture_path = Path::new(VALID_FIXTURE);
    let doc = PipelineParser::parse_file(fixture_path).expect("Failed to parse SLSA fixture");
    let slsa = doc.slsa.expect("SLSA statement must be present");

    assert_eq!(slsa.verification, ProvenanceVerification::Unsigned);

    let rule_ids = audit(&slsa, &doc.raw_content);
    assert!(
        rule_ids.contains(&PipelineRuleId::CgPipe011.as_str().to_string()),
        "unsigned provenance must be flagged, got: {rule_ids:?}"
    );
}

#[test]
fn test_valid_dsse_signature_is_accepted() {
    let payload = std::fs::read(VALID_FIXTURE).expect("read fixture");
    let (envelope, keyring) = signed_envelope(&payload, "test-builder");

    let doc = PipelineParser::parse_str_with_keys(
        &envelope,
        Path::new("signed.provenance.json"),
        Some(&keyring),
    )
    .expect("parse signed envelope");

    let slsa = doc.slsa.expect("SLSA statement must be present");
    assert_eq!(
        slsa.verification,
        ProvenanceVerification::Verified {
            keyid: Some("test-builder".to_string())
        }
    );

    let rule_ids = audit(&slsa, &doc.raw_content);
    assert!(
        !rule_ids.contains(&PipelineRuleId::CgPipe011.as_str().to_string()),
        "verified provenance must not be flagged, got: {rule_ids:?}"
    );
    assert!(
        rule_ids.is_empty(),
        "fully trusted signed provenance should be clean, got: {rule_ids:?}"
    );
}

#[test]
fn test_tampered_dsse_payload_is_rejected() {
    let payload = std::fs::read(VALID_FIXTURE).expect("read fixture");
    let (envelope, keyring) = signed_envelope(&payload, "test-builder");

    // Swap the signed payload for a different statement while keeping the signature.
    let mut value: serde_json::Value = serde_json::from_str(&envelope).expect("envelope json");
    let tampered = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v0.1",
        "subject": [{
            "name": "aegix-cli",
            "digest": { "sha256": "0000000000000000000000000000000000000000000000000000000000000000" }
        }],
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "predicate": { "builder": { "id": TRUSTED_BUILDER } }
    });
    value["payload"] = serde_json::Value::String(BASE64_STANDARD.encode(tampered.to_string()));
    let tampered_envelope = serde_json::to_string(&value).expect("serialize tampered envelope");

    let doc = PipelineParser::parse_str_with_keys(
        &tampered_envelope,
        Path::new("tampered.provenance.json"),
        Some(&keyring),
    )
    .expect("parse tampered envelope");

    let slsa = doc.slsa.expect("SLSA statement must be present");
    assert!(
        matches!(slsa.verification, ProvenanceVerification::Invalid(_)),
        "tampered payload must fail signature verification, got: {:?}",
        slsa.verification
    );

    let rule_ids = audit(&slsa, &doc.raw_content);
    assert!(
        rule_ids.contains(&PipelineRuleId::CgPipe011.as_str().to_string()),
        "invalid signature must be flagged, got: {rule_ids:?}"
    );
}

#[test]
fn test_dsse_without_trusted_keys_is_unverified() {
    let payload = std::fs::read(VALID_FIXTURE).expect("read fixture");
    let (envelope, _keyring) = signed_envelope(&payload, "test-builder");

    let doc = PipelineParser::parse_str(&envelope, Path::new("signed.provenance.json"))
        .expect("parse envelope without keys");

    let slsa = doc.slsa.expect("SLSA statement must be present");
    assert!(
        matches!(slsa.verification, ProvenanceVerification::Unverified(_)),
        "missing trusted keys must fail closed, got: {:?}",
        slsa.verification
    );

    let rule_ids = audit(&slsa, &doc.raw_content);
    assert!(
        rule_ids.contains(&PipelineRuleId::CgPipe011.as_str().to_string()),
        "unverified provenance must be flagged, got: {rule_ids:?}"
    );
}

#[test]
fn test_slsa_tampered_provenance_flags_violations() {
    let fixture_path =
        Path::new("../../tests/fixtures/vulnerable-pipeline/slsa-tampered-digest.json");
    let doc = PipelineParser::parse_file(fixture_path).expect("Failed to parse tampered fixture");
    let slsa = doc.slsa.expect("SLSA statement must be present");

    let findings = DefaultSlsaAuditor
        .audit_slsa(
            &slsa,
            fixture_path.to_str().unwrap(),
            &doc.raw_content,
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            &[TRUSTED_BUILDER.to_string()],
            Some(EXPECTED_REPO),
        )
        .expect("Auditor failed");

    let rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();

    assert!(
        rule_ids.contains(&PipelineRuleId::CgPipe008.as_str()),
        "Should flag CG-PIPE-008 (digest mismatch)"
    );
    assert!(
        rule_ids.contains(&PipelineRuleId::CgPipe009.as_str()),
        "Should flag CG-PIPE-009 (untrusted builder)"
    );
    assert!(
        rule_ids.contains(&PipelineRuleId::CgPipe010.as_str()),
        "Should flag CG-PIPE-010 (tampered materials)"
    );
    assert!(
        rule_ids.contains(&PipelineRuleId::CgPipe011.as_str()),
        "Should flag CG-PIPE-011 (unsigned provenance)"
    );
}
