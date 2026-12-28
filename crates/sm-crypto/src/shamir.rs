//! Autonomous production KMS without external KMS dependency:
//! - GF(256) Shamir Secret Sharing (`t-of-n`) with zeroized shares.
//! - `QuorumSealedKms`: starts sealed in memory until `t` operator shares unseal the root KEK,
//!   and can be re-sealed at any time (immediately zeroizing the root KEK in memory).
//! - `PlatformKekKms`: production-safe autonomous KEK injected by `Wasm-Cloud-Platform`
//!   sealed runtime secrets (`SM_KMS_PROVIDER=platform-kek`).

use crate::kms::{KmsProvider, WrappedKey};
use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sm_core::{OrganizationId, SmError};
use std::collections::HashSet;
use std::sync::RwLock;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const SHARE_PREFIX: &str = "sm-share-v1:";

/// A single Shamir secret share (`index` in 1..=255, `data` same length as secret).
#[derive(Clone)]
pub struct ShamirShare {
    pub index: u8,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShamirShare")
            .field("index", &self.index)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl Drop for ShamirShare {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

impl ShamirShare {
    pub fn encode(&self) -> String {
        format!("{SHARE_PREFIX}{}:{}", self.index, hex::encode(&self.data))
    }

    pub fn decode(raw: &str) -> Result<Self, SmError> {
        let rest = raw
            .trim()
            .strip_prefix(SHARE_PREFIX)
            .ok_or_else(|| SmError::InvalidInput("invalid Shamir share prefix".into()))?;
        let (idx_str, hex_data) = rest
            .split_once(':')
            .ok_or_else(|| SmError::InvalidInput("malformed Shamir share format".into()))?;
        let index: u8 = idx_str
            .parse()
            .map_err(|_| SmError::InvalidInput("invalid Shamir share index".into()))?;
        if index == 0 {
            return Err(SmError::InvalidInput(
                "Shamir share index must be in 1..=255".into(),
            ));
        }
        let data = hex::decode(hex_data.trim())
            .map_err(|_| SmError::InvalidInput("invalid Shamir share hex payload".into()))?;
        if data.is_empty() {
            return Err(SmError::InvalidInput("empty Shamir share payload".into()));
        }
        Ok(Self { index, data })
    }
}

/// GF(256) multiplication with irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11b`).
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    acc
}

/// GF(256) multiplicative inverse via Fermat's little theorem (`a^254`).
fn gf256_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    // a^254 = a^(2+4+8+16+32+64+128)
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf256_mul(res, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf256_div(a: u8, b: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    gf256_mul(a, gf256_inv(b))
}

/// Split `secret` into `total_shares` shares where any `threshold` shares reconstruct it.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<ShamirShare>, SmError> {
    if secret.is_empty() {
        return Err(SmError::InvalidInput("secret must not be empty".into()));
    }
    if threshold < 2 || threshold > total_shares {
        return Err(SmError::InvalidInput(
            "threshold must satisfy 2 <= threshold <= total_shares <= 255".into(),
        ));
    }

    let mut shares: Vec<ShamirShare> = (1..=total_shares)
        .map(|idx| ShamirShare {
            index: idx,
            data: Vec::with_capacity(secret.len()),
        })
        .collect();

    let mut coeffs = vec![0u8; threshold as usize];
    for &byte in secret {
        coeffs[0] = byte;
        getrandom::fill(&mut coeffs[1..])
            .map_err(|e| SmError::CryptoIntegrity(format!("CSPRNG failure: {e}")))?;

        for share in &mut shares {
            // Evaluate polynomial at x = share.index via Horner's method
            let x = share.index;
            let mut y = 0u8;
            for &c in coeffs.iter().rev() {
                y = gf256_mul(y, x) ^ c;
            }
            share.data.push(y);
        }
    }
    coeffs.zeroize();

    Ok(shares)
}

/// Reconstruct the secret from `shares` using Lagrange interpolation at `x = 0` in GF(256).
pub fn combine_shares(shares: &[ShamirShare]) -> Result<Vec<u8>, SmError> {
    if shares.len() < 2 {
        return Err(SmError::InvalidInput(
            "at least 2 Shamir shares are required".into(),
        ));
    }
    let secret_len = shares[0].data.len();
    if secret_len == 0 {
        return Err(SmError::InvalidInput("empty Shamir share".into()));
    }
    let mut seen = HashSet::with_capacity(shares.len());
    for s in shares {
        if s.index == 0 {
            return Err(SmError::InvalidInput("invalid share index 0".into()));
        }
        if s.data.len() != secret_len {
            return Err(SmError::InvalidInput(
                "mismatched Shamir share lengths".into(),
            ));
        }
        if !seen.insert(s.index) {
            return Err(SmError::InvalidInput("duplicate Shamir share index".into()));
        }
    }

    let mut out = vec![0u8; secret_len];
    for (i, si) in shares.iter().enumerate() {
        // Compute Lagrange basis L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i))
        let mut basis = 1u8;
        for (j, sj) in shares.iter().enumerate() {
            if i == j {
                continue;
            }
            let num = sj.index;
            let den = sj.index ^ si.index;
            basis = gf256_mul(basis, gf256_div(num, den));
        }
        for (k, out_byte) in out.iter_mut().enumerate() {
            *out_byte ^= gf256_mul(si.data[k], basis);
        }
    }
    Ok(out)
}

/// Compute a non-secret SHA-256 hex fingerprint of a 32-byte root key to verify quorum reconstruction.
pub fn root_key_fingerprint(key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sm-quorum-root-kek-v1:");
    hasher.update(key);
    hex::encode(hasher.finalize())
}

#[derive(Debug, Clone, Serialize)]
pub struct QuorumUnsealStatus {
    pub sealed: bool,
    pub threshold: u8,
    pub progress: usize,
    pub key_fingerprint: Option<String>,
}

struct QuorumKmsInner {
    master_key: Option<[u8; 32]>,
    threshold: u8,
    expected_fingerprint: Option<String>,
    pending_shares: Vec<ShamirShare>,
}

impl Drop for QuorumKmsInner {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.master_key {
            k.zeroize();
        }
        self.pending_shares.clear();
    }
}

/// Autonomous production KMS protected by a `t-of-n` Shamir quorum in memory.
///
/// Starts sealed (`master_key = None`) until `threshold` distinct shares are submitted
/// (or `initialize_quorum` is called for first-time bootstrap). Calling `seal()` immediately
/// zeroizes the root key from memory.
pub struct QuorumSealedKms {
    inner: RwLock<QuorumKmsInner>,
    key_version: String,
}

impl QuorumSealedKms {
    pub fn new(threshold: u8, expected_fingerprint: Option<String>) -> Result<Self, SmError> {
        if threshold < 2 {
            return Err(SmError::InvalidInput(
                "SM_QUORUM_THRESHOLD must be >= 2".into(),
            ));
        }
        Ok(Self {
            inner: RwLock::new(QuorumKmsInner {
                master_key: None,
                threshold,
                expected_fingerprint: expected_fingerprint
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                pending_shares: Vec::new(),
            }),
            key_version: "v1".to_string(),
        })
    }

    /// Generate a fresh 32-byte root KEK, split it into `total_shares` (`threshold` required),
    /// unseal the KMS immediately, and return `(encoded_shares, key_fingerprint)`.
    pub fn initialize_quorum(
        &self,
        threshold: u8,
        total_shares: u8,
    ) -> Result<(Vec<String>, String), SmError> {
        let mut root_key = [0u8; 32];
        getrandom::fill(&mut root_key)
            .map_err(|e| SmError::CryptoIntegrity(format!("CSPRNG failure: {e}")))?;
        let shares = split_secret(&root_key, threshold, total_shares)?;
        let encoded: Vec<String> = shares.iter().map(ShamirShare::encode).collect();
        let fp = root_key_fingerprint(&root_key);

        let mut guard = self.inner.write().unwrap();
        if let Some(ref mut old) = guard.master_key {
            old.zeroize();
        }
        guard.master_key = Some(root_key);
        guard.threshold = threshold;
        guard.expected_fingerprint = Some(fp.clone());
        guard.pending_shares.clear();
        root_key.zeroize();

        Ok((encoded, fp))
    }

    /// Submit one Shamir unseal share. Once `threshold` distinct shares have been collected,
    /// reconstructs the root KEK and validates it against `expected_fingerprint` (if configured).
    pub fn submit_share(&self, encoded_share: &str) -> Result<QuorumUnsealStatus, SmError> {
        let share = ShamirShare::decode(encoded_share)?;
        if share.data.len() != 32 {
            return Err(SmError::InvalidInput(
                "Shamir unseal share must encode a 32-byte root key".into(),
            ));
        }

        let mut guard = self.inner.write().unwrap();
        if guard.master_key.is_some() {
            return Ok(QuorumUnsealStatus {
                sealed: false,
                threshold: guard.threshold,
                progress: guard.threshold as usize,
                key_fingerprint: guard.expected_fingerprint.clone(),
            });
        }

        if !guard.pending_shares.iter().any(|s| s.index == share.index) {
            guard.pending_shares.push(share);
        }

        if guard.pending_shares.len() >= guard.threshold as usize {
            let mut combined = combine_shares(&guard.pending_shares)?;
            let mut candidate: [u8; 32] = combined.as_slice().try_into().map_err(|_| {
                SmError::CryptoIntegrity("reconstructed root key length mismatch".into())
            })?;
            combined.zeroize();

            let fp = root_key_fingerprint(&candidate);
            if let Some(ref expected) = guard.expected_fingerprint
                && &fp != expected
            {
                candidate.zeroize();
                guard.pending_shares.clear();
                return Err(SmError::InvalidInput(
                    "unseal shares did not reconstruct the expected root key fingerprint".into(),
                ));
            }

            guard.master_key = Some(candidate);
            guard.expected_fingerprint = Some(fp.clone());
            guard.pending_shares.clear();
            candidate.zeroize();
        }

        Ok(QuorumUnsealStatus {
            sealed: guard.master_key.is_none(),
            threshold: guard.threshold,
            progress: if guard.master_key.is_some() {
                guard.threshold as usize
            } else {
                guard.pending_shares.len()
            },
            key_fingerprint: guard.expected_fingerprint.clone(),
        })
    }

    /// Immediately seal the KMS and zeroize the in-memory root KEK and pending shares.
    pub fn seal(&self) -> QuorumUnsealStatus {
        let mut guard = self.inner.write().unwrap();
        if let Some(ref mut k) = guard.master_key {
            k.zeroize();
        }
        guard.master_key = None;
        guard.pending_shares.clear();
        QuorumUnsealStatus {
            sealed: true,
            threshold: guard.threshold,
            progress: 0,
            key_fingerprint: guard.expected_fingerprint.clone(),
        }
    }

    pub fn status(&self) -> QuorumUnsealStatus {
        let guard = self.inner.read().unwrap();
        QuorumUnsealStatus {
            sealed: guard.master_key.is_none(),
            threshold: guard.threshold,
            progress: if guard.master_key.is_some() {
                guard.threshold as usize
            } else {
                guard.pending_shares.len()
            },
            key_fingerprint: guard.expected_fingerprint.clone(),
        }
    }

    fn derive_tenant_kek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        key_version: &str,
    ) -> Result<[u8; 32], SmError> {
        let guard = self.inner.read().unwrap();
        let master = guard.master_key.as_ref().ok_or_else(|| {
            SmError::Sealed(
                "quorum KMS is sealed; submit unseal shares via /v1/system/unseal".into(),
            )
        })?;
        Ok(derive_kek_hmac(
            master,
            b"quorum-kek-v1:",
            org_id,
            key_reference,
            key_version,
        ))
    }
}

#[async_trait]
impl KmsProvider for QuorumSealedKms {
    fn provider_id(&self) -> &str {
        "quorum-unseal"
    }

    async fn wrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        dek: &[u8; 32],
        context: &[u8],
    ) -> Result<WrappedKey, SmError> {
        let mut kek = self.derive_tenant_kek(org_id, key_reference, &self.key_version)?;
        let wrapped = aes_gcm_wrap(&kek, dek, context)?;
        kek.zeroize();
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
        let mut kek = self.derive_tenant_kek(org_id, key_reference, key_version)?;
        let dek = aes_gcm_unwrap(&kek, wrapped_dek, context)?;
        kek.zeroize();
        Ok(dek)
    }

    async fn health_check(&self) -> Result<(), SmError> {
        if self.inner.read().unwrap().master_key.is_none() {
            return Err(SmError::Sealed("quorum KMS is sealed".into()));
        }
        Ok(())
    }
}

/// Autonomous production KMS backed by a platform-injected sealed KEK (`SM_PLATFORM_KEK_HEX`).
///
/// Intended for `Wasm-Cloud-Platform` deployments where the platform host injects a
/// high-entropy 32-byte root KEK from its sealed workload secret store, with zero external
/// KMS network dependency.
pub struct PlatformKekKms {
    master_key: [u8; 32],
    key_version: String,
}

impl Drop for PlatformKekKms {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl PlatformKekKms {
    pub fn from_hex(hex_key: &str) -> Result<Self, SmError> {
        let bytes = hex::decode(hex_key.trim())
            .map_err(|_| SmError::InvalidInput("SM_PLATFORM_KEK_HEX must be valid hex".into()))?;
        let master_key: [u8; 32] = bytes.try_into().map_err(|_| {
            SmError::InvalidInput("SM_PLATFORM_KEK_HEX must be 32 bytes (64 hex chars)".into())
        })?;
        // Reject trivially weak / well-known dev keys
        if master_key == [0u8; 32]
            || hex_key.trim().eq_ignore_ascii_case(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
        {
            return Err(SmError::InvalidInput(
                "SM_PLATFORM_KEK_HEX must not use a zero or default development key".into(),
            ));
        }
        Ok(Self {
            master_key,
            key_version: "v1".to_string(),
        })
    }
}

#[async_trait]
impl KmsProvider for PlatformKekKms {
    fn provider_id(&self) -> &str {
        "platform-kek"
    }

    async fn wrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        dek: &[u8; 32],
        context: &[u8],
    ) -> Result<WrappedKey, SmError> {
        let mut kek = derive_kek_hmac(
            &self.master_key,
            b"platform-kek-v1:",
            org_id,
            key_reference,
            &self.key_version,
        );
        let wrapped = aes_gcm_wrap(&kek, dek, context)?;
        kek.zeroize();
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
        let mut kek = derive_kek_hmac(
            &self.master_key,
            b"platform-kek-v1:",
            org_id,
            key_reference,
            key_version,
        );
        let dek = aes_gcm_unwrap(&kek, wrapped_dek, context)?;
        kek.zeroize();
        Ok(dek)
    }

    async fn health_check(&self) -> Result<(), SmError> {
        Ok(())
    }
}

fn derive_kek_hmac(
    master_key: &[u8; 32],
    domain: &[u8],
    org_id: OrganizationId,
    key_reference: &str,
    key_version: &str,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(master_key).expect("HMAC accepts 32-byte key");
    mac.update(domain);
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

fn aes_gcm_wrap(kek: &[u8; 32], dek: &[u8; 32], context: &[u8]) -> Result<Vec<u8>, SmError> {
    let key = Key::<Aes256Gcm>::try_from(kek.as_slice())
        .map_err(|_| SmError::CryptoIntegrity("invalid KEK length".into()))?;
    let cipher = Aes256Gcm::new(&key);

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
    Ok(wrapped)
}

fn aes_gcm_unwrap(kek: &[u8; 32], wrapped_dek: &[u8], context: &[u8]) -> Result<[u8; 32], SmError> {
    if wrapped_dek.len() < 12 + 32 + 16 {
        return Err(SmError::CryptoIntegrity("wrapped DEK too short".into()));
    }
    let key = Key::<Aes256Gcm>::try_from(kek.as_slice())
        .map_err(|_| SmError::CryptoIntegrity("invalid KEK length".into()))?;
    let cipher = Aes256Gcm::new(&key);
    let nonce = Nonce::try_from(&wrapped_dek[..12])
        .map_err(|_| SmError::CryptoIntegrity("invalid nonce length".into()))?;

    let mut plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &wrapped_dek[12..],
                aad: context,
            },
        )
        .map_err(|_| SmError::CryptoIntegrity("DEK unwrap authentication failed".into()))?;
    let dek: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| SmError::CryptoIntegrity("unwrapped DEK length mismatch".into()))?;
    plaintext.zeroize();
    Ok(dek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_3_of_5_split_and_reconstruct_any_subset() {
        let secret = [0x42u8; 32];
        let shares = split_secret(&secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // Any 3 shares reconstruct the exact secret
        let r1 =
            combine_shares(&[shares[0].clone(), shares[2].clone(), shares[4].clone()]).unwrap();
        assert_eq!(r1, secret);

        let r2 =
            combine_shares(&[shares[1].clone(), shares[3].clone(), shares[4].clone()]).unwrap();
        assert_eq!(r2, secret);

        // 2 shares must NOT reconstruct the secret
        let wrong = combine_shares(&[shares[0].clone(), shares[1].clone()]).unwrap();
        assert_ne!(wrong, secret);

        // Round-trip share encoding
        let encoded = shares[2].encode();
        let decoded = ShamirShare::decode(&encoded).unwrap();
        assert_eq!(decoded.index, shares[2].index);
        assert_eq!(decoded.data, shares[2].data);
    }

    #[tokio::test]
    async fn quorum_kms_seal_unseal_wrap_unwrap_lifecycle() {
        let kms = QuorumSealedKms::new(3, None).unwrap();
        assert!(kms.status().sealed);

        let (shares, fp) = kms.initialize_quorum(3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        assert!(!kms.status().sealed);

        let org = OrganizationId::new();
        let dek = [0x99u8; 32];
        let wrapped = kms.wrap_dek(org, "kek-1", &dek, b"ctx").await.unwrap();

        // Seal -> wrap/unwrap rejected
        let s = kms.seal();
        assert!(s.sealed);
        assert!(
            kms.unwrap_dek(org, "kek-1", "v1", &wrapped.wrapped_dek, b"ctx")
                .await
                .is_err()
        );

        // Submit 2 shares -> still sealed
        assert!(kms.submit_share(&shares[0]).unwrap().sealed);
        assert!(kms.submit_share(&shares[2]).unwrap().sealed);
        assert_eq!(kms.status().progress, 2);

        // Submit 3rd share -> unsealed with matching fingerprint!
        let st = kms.submit_share(&shares[4]).unwrap();
        assert!(!st.sealed);
        assert_eq!(st.key_fingerprint.as_deref(), Some(fp.as_str()));

        let unwrapped = kms
            .unwrap_dek(org, "kek-1", "v1", &wrapped.wrapped_dek, b"ctx")
            .await
            .unwrap();
        assert_eq!(unwrapped, dek);
    }

    #[test]
    fn platform_kek_rejects_default_dev_key() {
        assert!(
            PlatformKekKms::from_hex(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .is_err()
        );
        assert!(
            PlatformKekKms::from_hex(
                "0000000000000000000000000000000000000000000000000000000000000000"
            )
            .is_err()
        );
        assert!(
            PlatformKekKms::from_hex(
                "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
            )
            .is_ok()
        );
    }
}
