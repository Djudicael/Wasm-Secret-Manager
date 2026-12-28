//! Envelope encryption (AES-256-GCM), redacted/zeroized secret bytes,
//! canonical length-framed AAD, audit hash chaining, and KMS abstraction (`[REQ CR-01..03]`).

pub mod aad;
pub mod envelope;
pub mod http_kms;
pub mod kms;
pub mod secret_bytes;

pub use aad::EnvelopeAad;
pub use envelope::{EncryptedEnvelope, decrypt_secret, encrypt_secret};
pub use http_kms::HttpKmsProvider;
pub use kms::{DevLocalKms, KmsProvider, WrappedKey};
pub use secret_bytes::SecretBytes;

use sha2::{Digest, Sha256};

/// Compute a deterministic SHA-256 hex digest for tamper-evident audit event chaining.
pub fn compute_audit_hash(prev_hash: &str, canonical_payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sm-audit-v1:");
    hasher.update(prev_hash.as_bytes());
    hasher.update(b":");
    hasher.update(canonical_payload.as_bytes());
    hex::encode(hasher.finalize())
}
