//! DSSE pre-authentication encoding and Ed25519 / ECDSA P-256 verification.

#![deny(unsafe_code)]

use crate::error::PipelineError;
use crate::models::{DsseEnvelope, ProvenanceVerification};
use base64::prelude::*;
use ring::signature::{self, UnparsedPublicKey};
use serde::Deserialize;
use std::path::Path;

/// Maximum size of an operator-supplied keyring document. A keyring holds a
/// handful of 32/65-byte public keys; 1 MiB leaves ample room for comments and
/// formatting while refusing an unbounded read.
pub const MAX_KEYRING_BYTES: u64 = 1024 * 1024;

/// Signature algorithm used by a trusted builder key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgorithm {
    Ed25519,
    /// ECDSA over NIST P-256 with SHA-256 and ASN.1 DER signatures.
    EcdsaP256,
}

/// A trusted builder public key from the operator's keyring.
#[derive(Debug, Clone, Deserialize)]
pub struct TrustedBuilderKey {
    /// Optional DSSE `keyid` binding. When present, only signatures carrying this
    /// keyid are checked against the key.
    #[serde(default)]
    pub keyid: Option<String>,
    pub algorithm: KeyAlgorithm,
    /// Base64-encoded raw public key: 32 bytes for Ed25519, or the 65-byte
    /// uncompressed SEC1 point for ECDSA P-256.
    pub public_key: String,
}

/// Operator-supplied keyring of trusted SLSA builders.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TrustedKeyRing {
    #[serde(default)]
    pub keys: Vec<TrustedBuilderKey>,
}

impl TrustedKeyRing {
    /// Parse and validate a keyring JSON document.
    pub fn from_json_str(json: &str) -> Result<Self, PipelineError> {
        let keyring: Self = serde_json::from_str(json)?;
        if keyring.keys.is_empty() {
            return Err(PipelineError::InvalidKeyring(
                "Trusted keyring contains no keys".to_string(),
            ));
        }

        for key in &keyring.keys {
            let decoded = BASE64_STANDARD.decode(key.public_key.trim()).map_err(|e| {
                PipelineError::InvalidKeyring(format!(
                    "Public key '{}' is not valid base64: {e}",
                    key.keyid.as_deref().unwrap_or("<unnamed>")
                ))
            })?;
            let expected_len = match key.algorithm {
                KeyAlgorithm::Ed25519 => 32,
                KeyAlgorithm::EcdsaP256 => 65,
            };
            if decoded.len() != expected_len {
                return Err(PipelineError::InvalidKeyring(format!(
                    "Public key '{}' has {} bytes; {:?} requires {}",
                    key.keyid.as_deref().unwrap_or("<unnamed>"),
                    decoded.len(),
                    key.algorithm,
                    expected_len
                )));
            }
        }

        Ok(keyring)
    }

    /// Load a keyring from a bounded, non-symlink JSON file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PipelineError> {
        let content = aegix_core::read_to_string_bounded(path.as_ref(), MAX_KEYRING_BYTES)?;
        Self::from_json_str(&content)
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Verify a DSSE envelope against the keyring.
    pub fn verify(&self, envelope: &DsseEnvelope, payload: &[u8]) -> ProvenanceVerification {
        if self.keys.is_empty() {
            return ProvenanceVerification::Unverified(
                "no trusted builder keys configured".to_string(),
            );
        }
        if envelope.signatures.is_empty() {
            return ProvenanceVerification::Unsigned;
        }

        let pae = pre_auth_encoding(&envelope.payload_type, payload);
        let mut errors = Vec::new();

        for signature in &envelope.signatures {
            let signature_bytes = match BASE64_STANDARD.decode(signature.sig.trim()) {
                Ok(bytes) => bytes,
                Err(e) => {
                    errors.push(format!("signature base64 decode failed: {e}"));
                    continue;
                }
            };

            for key in &self.keys {
                if let (Some(signature_id), Some(key_id)) =
                    (signature.keyid.as_deref(), key.keyid.as_deref())
                {
                    if signature_id != key_id {
                        continue;
                    }
                }

                let key_bytes = match BASE64_STANDARD.decode(key.public_key.trim()) {
                    Ok(bytes) => bytes,
                    Err(_) => continue,
                };

                let algorithm: &dyn signature::VerificationAlgorithm = match key.algorithm {
                    KeyAlgorithm::Ed25519 => &signature::ED25519,
                    KeyAlgorithm::EcdsaP256 => &signature::ECDSA_P256_SHA256_ASN1,
                };

                if UnparsedPublicKey::new(algorithm, &key_bytes)
                    .verify(&pae, &signature_bytes)
                    .is_ok()
                {
                    return ProvenanceVerification::Verified {
                        keyid: signature.keyid.clone().or_else(|| key.keyid.clone()),
                    };
                }
            }
        }

        ProvenanceVerification::Invalid(if errors.is_empty() {
            "no signature matched a trusted builder key".to_string()
        } else {
            errors.join("; ")
        })
    }
}

/// DSSE v1 pre-authentication encoding:
/// `"DSSEv1" SP len(payloadType) SP payloadType SP len(payload) SP payload`.
pub fn pre_auth_encoding(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut pae = Vec::with_capacity(payload_type.len() + payload.len() + 32);
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(payload_type.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload_type.as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload);
    pae
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("aegix-dsse-{name}-{nanos}.json"))
    }

    #[test]
    fn rejects_keyring_over_size_limit() {
        let path = temp_path("oversize");
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(b"{\"keys\":[]}").unwrap();
        file.write_all(&vec![b' '; MAX_KEYRING_BYTES as usize])
            .unwrap();
        drop(file);

        let err = TrustedKeyRing::from_file(&path).unwrap_err();
        assert!(
            matches!(err, PipelineError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidData),
            "expected bounded-read error, got {err}"
        );
        let _ = std::fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_keyring() {
        let target = temp_path("target");
        std::fs::write(&target, "{\"keys\":[]}").unwrap();
        let link = temp_path("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(TrustedKeyRing::from_file(&link).is_err());
        let _ = std::fs::remove_file(link);
        let _ = std::fs::remove_file(target);
    }
}
