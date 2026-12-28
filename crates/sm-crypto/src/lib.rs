//! Envelope encryption (AES-256-GCM), redacted/zeroized secret bytes,
//! canonical length-framed AAD, audit hash chaining, and KMS abstraction (`[REQ CR-01..03]`).

pub mod aad;
pub mod cloud_kms;
pub mod envelope;
pub mod http_kms;
pub mod kms;
pub mod secret_bytes;
pub mod shamir;

pub use aad::EnvelopeAad;
pub use cloud_kms::{AwsKmsProvider, GcpKmsProvider, sign_aws_sigv4};
pub use envelope::{EncryptedEnvelope, decrypt_secret, encrypt_secret, rewrap_envelope};
pub use http_kms::HttpKmsProvider;
pub use kms::{DevLocalKms, KmsProvider, WrappedKey};
pub use secret_bytes::SecretBytes;
pub use shamir::{
    PlatformKekKms, QuorumSealedKms, QuorumUnsealStatus, ShamirShare, combine_shares,
    root_key_fingerprint, split_secret,
};

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Compute a deterministic SHA-256 hex digest for tamper-evident audit event chaining.
pub fn compute_audit_hash(prev_hash: &str, canonical_payload: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sm-audit-v1:");
    hasher.update(prev_hash.as_bytes());
    hasher.update(b":");
    hasher.update(canonical_payload.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute a keyed HMAC-SHA256 hex digest for idempotency fingerprints and signed audit checkpoints.
pub fn compute_keyed_mac(key: &[u8], domain: &str, payload: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(domain.as_bytes());
    mac.update(b":");
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}
