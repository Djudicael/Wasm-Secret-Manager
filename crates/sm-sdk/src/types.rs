//! Security-hardened SDK domain types.
//!
//! Secret-bearing types (`SecretPayload`, `DynamicPgCredentials`) redact their contents in
//! `Debug`/`Display`, zeroize memory on drop, and intentionally do NOT derive `Serialize`.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sm_core::*;
use sm_crypto::SecretBytes;
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Immutable reference to a secret (and optional pinned version).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRef {
    pub organization_id: OrganizationId,
    pub secret_id: SecretId,
    pub version_id: Option<VersionId>,
}

/// Opaque capability handle for Harness / agentic credential brokering.
/// Carries only logical binding metadata — NEVER secret bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialHandle {
    pub organization_id: OrganizationId,
    pub run_id: RunId,
    pub credential_binding: String,
    pub tool: String,
    pub engine_name: Option<String>,
}

/// Decrypted raw secret payload returned ONLY by `access_raw_payload`.
/// Intentionally does NOT implement `Serialize`.
pub struct SecretPayload {
    pub version_id: VersionId,
    pub version_number: i64,
    bytes: SecretBytes,
}

impl SecretPayload {
    pub(crate) fn new(version_id: VersionId, version_number: i64, raw: Vec<u8>) -> Self {
        Self {
            version_id,
            version_number,
            bytes: SecretBytes::new(raw),
        }
    }

    pub fn expose_bytes(&self) -> &[u8] {
        self.bytes.expose()
    }

    pub fn expose_utf8(&self) -> Result<&str, SmError> {
        std::str::from_utf8(self.bytes.expose())
            .map_err(|_| SmError::InvalidInput("secret payload is not valid UTF-8".into()))
    }
}

impl fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretPayload")
            .field("version_id", &self.version_id)
            .field("version_number", &self.version_number)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// Short-lived dynamic PostgreSQL read-only credentials returned by `issue_lease`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DynamicPgCredentials {
    pub username: String,
    password: String,
    #[zeroize(skip)]
    pub expires_at: Timestamp,
}

impl DynamicPgCredentials {
    pub(crate) fn new(username: String, password: String, expires_at: Timestamp) -> Self {
        Self {
            username,
            password,
            expires_at,
        }
    }

    pub fn expose_password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for DynamicPgCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DynamicPgCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CreateRunGrantParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<RunId>,
    pub actor_id: String,
    pub approved_tools: Vec<String>,
    pub allowed_bindings: BTreeMap<String, SecretId>,
    pub max_uses: i32,
    pub ttl_seconds: i64,
}

/// Structured, filtered result returned by `POST /v1/organizations/{org}/credential-uses`.
/// Contains zero secret bytes (`disclosed_secret_bytes == 0`).
#[derive(Debug, Clone, Deserialize)]
pub struct CredentialUseOutcome {
    pub status: String,
    pub run_id: RunId,
    pub tool: String,
    pub operation: String,
    pub credential_binding: String,
    pub resolved_version_number: i64,
    pub credential_verified: bool,
    pub remaining_uses: i32,
    pub disclosed_secret_bytes: usize,
    pub upstream_status: Option<u16>,
    pub result: Option<serde_json::Value>,
}

#[derive(Debug)]
pub struct IssuedLease {
    pub lease: Lease,
    pub pg_credentials: Option<DynamicPgCredentials>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_payload_and_pg_creds_redact_debug_output() {
        let payload = SecretPayload::new(VersionId::new(), 1, b"canary-secret-xyz".to_vec());
        let dbg = format!("{payload:?}");
        assert!(!dbg.contains("canary-secret-xyz"));
        assert!(dbg.contains("[REDACTED]"));

        let creds = DynamicPgCredentials::new(
            "sm_ro_abcdef123456".into(),
            "super-secret-pg-pass".into(),
            Timestamp::now(),
        );
        let cdbg = format!("{creds:?}");
        assert!(!cdbg.contains("super-secret-pg-pass"));
        assert!(cdbg.contains("[REDACTED]"));
        assert!(cdbg.contains("sm_ro_abcdef123456"));
    }
}
