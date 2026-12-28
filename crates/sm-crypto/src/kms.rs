//! External KMS provider abstraction (`[REQ CR-03]`).
//!
//! Narrow operations: wrap, unwrap, key status, active version lookup.
//! `DevLocalKms` is strictly for local development and tests; production uses an external KMS adapter.

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use async_trait::async_trait;
use sm_core::{OrganizationId, SmError};
use zeroize::Zeroize;

#[derive(Debug, Clone)]
pub struct WrappedKey {
    pub provider_id: String,
    pub key_reference: String,
    pub key_version: String,
    pub wrapped_dek: Vec<u8>,
}

#[async_trait]
pub trait KmsProvider: Send + Sync {
    fn provider_id(&self) -> &str;

    /// Wrap a 32-byte DEK using the authorized tenant KEK, binding the wrapping context.
    async fn wrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        dek: &[u8; 32],
        context: &[u8],
    ) -> Result<WrappedKey, SmError>;

    /// Unwrap a wrapped DEK using the authorized tenant KEK and expected wrapping context.
    async fn unwrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        key_version: &str,
        wrapped_dek: &[u8],
        context: &[u8],
    ) -> Result<[u8; 32], SmError>;

    /// Verify KMS reachability / health.
    async fn health_check(&self) -> Result<(), SmError>;
}

/// Development & test software KMS wrapping provider using AES-256-GCM with per-tenant derived KEKs.
/// MUST NOT be enabled in production (`SM_ENVIRONMENT=production` rejects this provider).
pub struct DevLocalKms {
    master_key: [u8; 32],
    key_version: String,
}

impl Drop for DevLocalKms {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl DevLocalKms {
    pub fn from_hex(hex_key: &str) -> Result<Self, SmError> {
        let bytes = hex::decode(hex_key.trim())
            .map_err(|_| SmError::InvalidInput("SM_DEV_KMS_KEY_HEX must be valid hex".into()))?;
        let master_key: [u8; 32] = bytes.try_into().map_err(|_| {
            SmError::InvalidInput("SM_DEV_KMS_KEY_HEX must be 32 bytes (64 hex chars)".into())
        })?;
        Ok(Self {
            master_key,
            key_version: "v1".to_string(),
        })
    }

    fn derive_tenant_kek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        key_version: &str,
    ) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        type HmacSha256 = Hmac<Sha256>;

        let mut mac =
            HmacSha256::new_from_slice(&self.master_key).expect("HMAC accepts 32-byte key");
        mac.update(b"dev-local-kek-v1:");
        mac.update(org_id.as_uuid().as_bytes());
        mac.update(b":");
        mac.update(key_reference.as_bytes());
        mac.update(b":");
        mac.update(key_version.as_bytes());
        let result = mac.finalize().into_bytes();
        let mut kek = [0u8; 32];
        kek.copy_from_slice(&result);
        kek
    }
}

#[async_trait]
impl KmsProvider for DevLocalKms {
    fn provider_id(&self) -> &str {
        "dev-local"
    }

    async fn wrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        dek: &[u8; 32],
        context: &[u8],
    ) -> Result<WrappedKey, SmError> {
        let mut kek = self.derive_tenant_kek(org_id, key_reference, &self.key_version);
        let key = Key::<Aes256Gcm>::try_from(kek.as_slice())
            .map_err(|_| SmError::CryptoIntegrity("invalid KEK length".into()))?;
        let cipher = Aes256Gcm::new(&key);
        kek.zeroize();

        let mut nonce_bytes = [0u8; 12];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| SmError::CryptoIntegrity(format!("CSPRNG failure: {e}")))?;
        let nonce = Nonce::try_from(nonce_bytes.as_slice())
            .map_err(|_| SmError::CryptoIntegrity("invalid nonce length".into()))?;

        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: dek.as_slice(),
                    aad: context,
                },
            )
            .map_err(|_| SmError::CryptoIntegrity("DEK wrap failed".into()))?;

        let mut wrapped = Vec::with_capacity(12 + ciphertext.len());
        wrapped.extend_from_slice(&nonce_bytes);
        wrapped.extend_from_slice(&ciphertext);

        Ok(WrappedKey {
            provider_id: self.provider_id().to_string(),
            key_reference: key_reference.to_string(),
            key_version: self.key_version.clone(),
            wrapped_dek: wrapped,
        })
    }

    async fn unwrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        key_version: &str,
        wrapped_dek: &[u8],
        context: &[u8],
    ) -> Result<[u8; 32], SmError> {
        if wrapped_dek.len() < 12 + 32 + 16 {
            return Err(SmError::CryptoIntegrity(
                "wrapped DEK length invalid".into(),
            ));
        }
        let mut kek = self.derive_tenant_kek(org_id, key_reference, key_version);
        let key = Key::<Aes256Gcm>::try_from(kek.as_slice())
            .map_err(|_| SmError::CryptoIntegrity("invalid KEK length".into()))?;
        let cipher = Aes256Gcm::new(&key);
        kek.zeroize();

        let nonce = Nonce::try_from(&wrapped_dek[..12])
            .map_err(|_| SmError::CryptoIntegrity("invalid nonce length".into()))?;
        let ciphertext = &wrapped_dek[12..];

        let mut plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: context,
                },
            )
            .map_err(|_| SmError::CryptoIntegrity("DEK unwrap authentication failed".into()))?;

        let dek: [u8; 32] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| SmError::CryptoIntegrity("unwrapped DEK has invalid length".into()))?;
        plaintext.zeroize();
        Ok(dek)
    }

    async fn health_check(&self) -> Result<(), SmError> {
        Ok(())
    }
}
