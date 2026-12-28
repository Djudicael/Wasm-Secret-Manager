//! Canonical, length-framed Additional Authenticated Data (AAD) (`[REQ CR-01]`).
//! AAD is always recomputed from authorized immutable resource identifiers, never trusted from storage.

use sm_core::{OrganizationId, SecretId, VersionId};

pub const ENVELOPE_DOMAIN: &[u8] = b"wasm-secret-manager:envelope:v1";
pub const ENVELOPE_FORMAT_VERSION: u16 = 1;
pub const ALGORITHM_AES_256_GCM: &str = "AES-256-GCM";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeAad {
    pub format_version: u16,
    pub algorithm_id: String,
    pub organization_id: OrganizationId,
    pub secret_id: SecretId,
    pub version_id: VersionId,
    pub payload_type: String,
}

impl EnvelopeAad {
    pub fn new(
        organization_id: OrganizationId,
        secret_id: SecretId,
        version_id: VersionId,
        payload_type: impl Into<String>,
    ) -> Self {
        Self {
            format_version: ENVELOPE_FORMAT_VERSION,
            algorithm_id: ALGORITHM_AES_256_GCM.to_string(),
            organization_id,
            secret_id,
            version_id,
            payload_type: payload_type.into(),
        }
    }

    /// Encode with unambiguous 4-byte big-endian length prefixes to prevent field-boundary collisions.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        push_field(&mut out, ENVELOPE_DOMAIN);
        push_field(&mut out, &self.format_version.to_be_bytes());
        push_field(&mut out, self.algorithm_id.as_bytes());
        push_field(&mut out, self.organization_id.as_uuid().as_bytes());
        push_field(&mut out, self.secret_id.as_uuid().as_bytes());
        push_field(&mut out, self.version_id.as_uuid().as_bytes());
        push_field(&mut out, self.payload_type.as_bytes());
        out
    }
}

fn push_field(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("AAD field length fits u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}
