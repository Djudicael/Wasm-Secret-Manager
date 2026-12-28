//! AES-256-GCM envelope encryption and authenticated decryption (`[REQ CR-01]`, `[REQ CR-02]`).
//!
//! Every secret version receives a fresh 256-bit DEK and 96-bit nonce from the OS CSPRNG.
//! DEKs are wrapped by the tenant KEK via [`KmsProvider`] and zeroized immediately after use.

use crate::aad::{ALGORITHM_AES_256_GCM, ENVELOPE_FORMAT_VERSION, EnvelopeAad};
use crate::kms::KmsProvider;
use crate::secret_bytes::SecretBytes;
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use sm_core::SmError;
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub format_version: u16,
    pub algorithm_id: String,
    pub kek_provider_id: String,
    pub kek_reference: String,
    pub kek_version: String,
    pub nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub ciphertext_with_tag: Vec<u8>,
}

impl EncryptedEnvelope {
    pub fn to_bytes(&self) -> Result<Vec<u8>, SmError> {
        serde_json::to_vec(self)
            .map_err(|e| SmError::Internal(format!("envelope encode failed: {e}")))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SmError> {
        let env: Self = serde_json::from_slice(bytes)
            .map_err(|_| SmError::CryptoIntegrity("corrupt envelope encoding".into()))?;
        if env.format_version != ENVELOPE_FORMAT_VERSION {
            return Err(SmError::CryptoIntegrity(
                "unsupported envelope format version".into(),
            ));
        }
        if env.algorithm_id != ALGORITHM_AES_256_GCM {
            return Err(SmError::CryptoIntegrity(
                "unsupported envelope algorithm".into(),
            ));
        }
        if env.nonce.len() != 12 {
            return Err(SmError::CryptoIntegrity("invalid nonce length".into()));
        }
        if env.ciphertext_with_tag.len() < 16 {
            return Err(SmError::CryptoIntegrity("ciphertext too short".into()));
        }
        Ok(env)
    }
}

/// Encrypt a secret payload into an authenticated envelope bound to `aad`.
pub async fn encrypt_secret(
    kms: &dyn KmsProvider,
    key_reference: &str,
    aad: &EnvelopeAad,
    plaintext: &SecretBytes,
) -> Result<EncryptedEnvelope, SmError> {
    let mut dek = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut dek)
        .map_err(|e| SmError::CryptoIntegrity(format!("DEK CSPRNG error: {e}")))?;
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| SmError::CryptoIntegrity(format!("nonce CSPRNG error: {e}")))?;

    let aad_bytes = aad.to_canonical_bytes();

    let key = Key::<Aes256Gcm>::try_from(dek.as_slice())
        .map_err(|_| SmError::CryptoIntegrity("invalid DEK length".into()))?;
    let nonce = Nonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| SmError::CryptoIntegrity("invalid nonce length".into()))?;
    let cipher = Aes256Gcm::new(&key);
    let encrypt_result = cipher.encrypt(
        &nonce,
        Payload {
            msg: plaintext.expose(),
            aad: &aad_bytes,
        },
    );

    let wrap_result = kms
        .wrap_dek(aad.organization_id, key_reference, &dek, &aad_bytes)
        .await;

    dek.zeroize();

    let ciphertext_with_tag =
        encrypt_result.map_err(|_| SmError::CryptoIntegrity("payload encryption failed".into()))?;
    let wrapped = wrap_result?;

    Ok(EncryptedEnvelope {
        format_version: aad.format_version,
        algorithm_id: aad.algorithm_id.clone(),
        kek_provider_id: wrapped.provider_id,
        kek_reference: wrapped.key_reference,
        kek_version: wrapped.key_version,
        nonce: nonce_bytes.to_vec(),
        wrapped_dek: wrapped.wrapped_dek,
        ciphertext_with_tag,
    })
}

/// Decrypt an authenticated envelope, verifying both wrapping context and ciphertext AAD.
/// Never releases unauthenticated plaintext (`[REQ CR-02]`).
pub async fn decrypt_secret(
    kms: &dyn KmsProvider,
    expected_key_reference: &str,
    expected_aad: &EnvelopeAad,
    envelope: &EncryptedEnvelope,
) -> Result<SecretBytes, SmError> {
    if envelope.format_version != expected_aad.format_version
        || envelope.algorithm_id != expected_aad.algorithm_id
    {
        return Err(SmError::CryptoIntegrity("envelope header mismatch".into()));
    }
    if envelope.kek_reference != expected_key_reference {
        return Err(SmError::CryptoIntegrity(
            "unauthorized KEK reference in envelope".into(),
        ));
    }
    if envelope.nonce.len() != 12 {
        return Err(SmError::CryptoIntegrity("invalid nonce length".into()));
    }

    let aad_bytes = expected_aad.to_canonical_bytes();

    let mut dek = kms
        .unwrap_dek(
            expected_aad.organization_id,
            &envelope.kek_reference,
            &envelope.kek_version,
            &envelope.wrapped_dek,
            &aad_bytes,
        )
        .await?;

    let key = Key::<Aes256Gcm>::try_from(dek.as_slice())
        .map_err(|_| SmError::CryptoIntegrity("invalid DEK length".into()))?;
    let cipher = Aes256Gcm::new(&key);
    dek.zeroize();

    let nonce = Nonce::try_from(envelope.nonce.as_slice())
        .map_err(|_| SmError::CryptoIntegrity("invalid nonce length".into()))?;
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &envelope.ciphertext_with_tag,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| SmError::CryptoIntegrity("ciphertext authentication failed".into()))?;

    Ok(SecretBytes::new(plaintext))
}

/// Re-wrap an existing envelope's DEK under the current active KEK without modifying ciphertext
/// or exposing plaintext (`Section 6.3`).
pub async fn rewrap_envelope(
    kms: &dyn KmsProvider,
    expected_key_reference: &str,
    expected_aad: &EnvelopeAad,
    envelope: &EncryptedEnvelope,
) -> Result<EncryptedEnvelope, SmError> {
    if envelope.kek_reference != expected_key_reference {
        return Err(SmError::CryptoIntegrity(
            "unauthorized KEK reference during rewrap".into(),
        ));
    }
    let aad_bytes = expected_aad.to_canonical_bytes();
    let mut dek = kms
        .unwrap_dek(
            expected_aad.organization_id,
            &envelope.kek_reference,
            &envelope.kek_version,
            &envelope.wrapped_dek,
            &aad_bytes,
        )
        .await?;

    let wrapped = kms
        .wrap_dek(
            expected_aad.organization_id,
            expected_key_reference,
            &dek,
            &aad_bytes,
        )
        .await;
    dek.zeroize();
    let wrapped = wrapped?;

    Ok(EncryptedEnvelope {
        format_version: envelope.format_version,
        algorithm_id: envelope.algorithm_id.clone(),
        kek_provider_id: wrapped.provider_id,
        kek_reference: wrapped.key_reference,
        kek_version: wrapped.key_version,
        nonce: envelope.nonce.clone(),
        wrapped_dek: wrapped.wrapped_dek,
        ciphertext_with_tag: envelope.ciphertext_with_tag.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::DevLocalKms;
    use sm_core::{OrganizationId, SecretId, VersionId};

    const TEST_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[tokio::test]
    async fn roundtrip_encrypt_and_decrypt_succeeds() {
        let kms = DevLocalKms::from_hex(TEST_KEY).unwrap();
        let org = OrganizationId::new();
        let secret = SecretId::new();
        let version = VersionId::new();
        let aad = EnvelopeAad::new(org, secret, version, "api-token");
        let plaintext = SecretBytes::new(b"ghp_canary_secret_value_999".to_vec());

        let env = encrypt_secret(&kms, "tenant-kek-1", &aad, &plaintext)
            .await
            .unwrap();
        let encoded = env.to_bytes().unwrap();
        let decoded = EncryptedEnvelope::from_bytes(&encoded).unwrap();
        let decrypted = decrypt_secret(&kms, "tenant-kek-1", &aad, &decoded)
            .await
            .unwrap();

        assert_eq!(decrypted.expose(), plaintext.expose());
    }

    #[tokio::test]
    async fn tampered_ciphertext_and_cross_tenant_aad_fail_closed() {
        let kms = DevLocalKms::from_hex(TEST_KEY).unwrap();
        let org_a = OrganizationId::new();
        let org_b = OrganizationId::new();
        let secret = SecretId::new();
        let version = VersionId::new();
        let aad_a = EnvelopeAad::new(org_a, secret, version, "opaque");
        let aad_b = EnvelopeAad::new(org_b, secret, version, "opaque");

        let plaintext = SecretBytes::new(b"top-secret".to_vec());
        let mut env = encrypt_secret(&kms, "tenant-kek-1", &aad_a, &plaintext)
            .await
            .unwrap();

        // Cross-tenant AAD substitution must fail
        assert!(
            decrypt_secret(&kms, "tenant-kek-1", &aad_b, &env)
                .await
                .is_err()
        );

        // Wrong KEK reference must fail
        assert!(
            decrypt_secret(&kms, "other-kek", &aad_a, &env)
                .await
                .is_err()
        );

        // Tampered ciphertext must fail
        env.ciphertext_with_tag[0] ^= 0xff;
        assert!(
            decrypt_secret(&kms, "tenant-kek-1", &aad_a, &env)
                .await
                .is_err()
        );
    }
}
