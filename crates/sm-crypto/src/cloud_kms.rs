//! Optional native cloud KMS adapters (`wasm32-wasip3` + native, zero heavy cloud SDKs):
//! - `AwsKmsProvider`: AWS KMS (`TrentService.Encrypt` / `Decrypt` / `DescribeKey`) signed with
//!   pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
//! - `GcpKmsProvider`: Google Cloud KMS v1 REST API (`:encrypt` / `:decrypt`) with AAD binding.

use crate::kms::{KmsProvider, WrappedKey};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sm_core::{OrganizationId, SmError};
use std::time::Duration;
use url::Url;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const MAX_CLOUD_KMS_RESPONSE_BYTES: usize = 65_536;
const CLOUD_KMS_TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// AWS KMS (pure-Rust SigV4)
// ---------------------------------------------------------------------------

pub struct AwsKmsProvider {
    region: String,
    endpoint: String,
    host: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    default_key_id: Option<String>,
}

impl Drop for AwsKmsProvider {
    fn drop(&mut self) {
        self.secret_access_key.zeroize();
        if let Some(ref mut tok) = self.session_token {
            tok.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct AwsEncryptResponse {
    #[serde(rename = "CiphertextBlob")]
    ciphertext_blob: String,
    #[serde(rename = "KeyId", default)]
    key_id: Option<String>,
}

#[derive(Deserialize)]
struct AwsDecryptResponse {
    #[serde(rename = "Plaintext")]
    plaintext: String,
}

impl AwsKmsProvider {
    pub fn new(
        region: String,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        custom_endpoint: Option<String>,
        default_key_id: Option<String>,
    ) -> Result<Self, SmError> {
        let region = region.trim().to_string();
        if region.is_empty() {
            return Err(SmError::InvalidInput(
                "SM_AWS_KMS_REGION is required".into(),
            ));
        }
        if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
            return Err(SmError::InvalidInput(
                "SM_AWS_KMS_ACCESS_KEY_ID and SM_AWS_KMS_SECRET_ACCESS_KEY are required".into(),
            ));
        }
        let endpoint = custom_endpoint
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));

        let url = Url::parse(&endpoint)
            .map_err(|_| SmError::InvalidInput("invalid AWS KMS endpoint URL".into()))?;
        let loopback = url.host_str() == Some("localhost")
            || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
        let mesh =
            url.host_str().is_some_and(|h| h.ends_with(".internal")) && url.port() == Some(9080);
        if !(url.scheme() == "https" || (url.scheme() == "http" && (loopback || mesh))) {
            return Err(SmError::InvalidInput(
                "AWS KMS endpoint must use HTTPS (or loopback/mesh in dev)".into(),
            ));
        }
        let host = match url.port() {
            Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };

        Ok(Self {
            region,
            endpoint,
            host,
            access_key_id: access_key_id.trim().to_string(),
            secret_access_key: secret_access_key.trim().to_string(),
            session_token: session_token
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            default_key_id: default_key_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        })
    }

    fn resolve_key_id<'a>(&'a self, key_reference: &'a str) -> &'a str {
        if key_reference.starts_with("arn:")
            || key_reference.starts_with("alias/")
            || self.default_key_id.is_none()
        {
            key_reference
        } else {
            self.default_key_id.as_deref().unwrap_or(key_reference)
        }
    }

    async fn call_target(&self, target: &str, body: serde_json::Value) -> Result<Vec<u8>, SmError> {
        let payload = serde_json::to_vec(&body)
            .map_err(|e| SmError::Internal(format!("AWS KMS encode error: {e}")))?;
        let now = Timestamp::now();
        let amz_date = now.strftime("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = &amz_date[..8];

        let auth_header = sign_aws_sigv4(
            "POST",
            "/",
            &self.host,
            target,
            &payload,
            &amz_date,
            date_stamp,
            &self.region,
            "kms",
            &self.access_key_id,
            &self.secret_access_key,
            self.session_token.as_deref(),
        );

        let mut headers = vec![
            (
                "Content-Type".to_string(),
                "application/x-amz-json-1.1".to_string(),
            ),
            ("X-Amz-Target".to_string(), target.to_string()),
            ("X-Amz-Date".to_string(), amz_date),
            ("Authorization".to_string(), auth_header),
        ];
        if let Some(ref tok) = self.session_token {
            headers.push(("X-Amz-Security-Token".to_string(), tok.clone()));
        }

        cloud_http_post(&format!("{}/", self.endpoint), &headers, payload).await
    }
}

#[async_trait]
impl KmsProvider for AwsKmsProvider {
    fn provider_id(&self) -> &str {
        "aws-kms"
    }

    async fn wrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        dek: &[u8; 32],
        context: &[u8],
    ) -> Result<WrappedKey, SmError> {
        let key_id = self.resolve_key_id(key_reference);
        let body = json!({
            "KeyId": key_id,
            "Plaintext": BASE64.encode(dek),
            "EncryptionContext": {
                "org_id": org_id.to_string(),
                "aad": BASE64.encode(context),
            }
        });
        let raw = self.call_target("TrentService.Encrypt", body).await?;
        let parsed: AwsEncryptResponse = serde_json::from_slice(&raw)
            .map_err(|_| SmError::Unavailable("invalid AWS KMS Encrypt response".into()))?;
        let wrapped_dek = BASE64
            .decode(parsed.ciphertext_blob.trim())
            .map_err(|_| SmError::Unavailable("invalid AWS KMS CiphertextBlob".into()))?;

        Ok(WrappedKey {
            provider_id: self.provider_id().to_string(),
            key_reference: parsed.key_id.unwrap_or_else(|| key_id.to_string()),
            key_version: "aws-v1".to_string(),
            wrapped_dek,
        })
    }

    async fn unwrap_dek(
        &self,
        org_id: OrganizationId,
        key_reference: &str,
        _key_version: &str,
        wrapped_dek: &[u8],
        context: &[u8],
    ) -> Result<[u8; 32], SmError> {
        let key_id = self.resolve_key_id(key_reference);
        let body = json!({
            "KeyId": key_id,
            "CiphertextBlob": BASE64.encode(wrapped_dek),
            "EncryptionContext": {
                "org_id": org_id.to_string(),
                "aad": BASE64.encode(context),
            }
        });
        let raw = self.call_target("TrentService.Decrypt", body).await?;
        let parsed: AwsDecryptResponse = serde_json::from_slice(&raw)
            .map_err(|_| SmError::CryptoIntegrity("invalid AWS KMS Decrypt response".into()))?;
        let mut dek_bytes = BASE64
            .decode(parsed.plaintext.trim())
            .map_err(|_| SmError::CryptoIntegrity("invalid AWS KMS Plaintext base64".into()))?;
        let dek: [u8; 32] = dek_bytes.as_slice().try_into().map_err(|_| {
            SmError::CryptoIntegrity("unwrapped AWS KMS DEK length mismatch".into())
        })?;
        dek_bytes.zeroize();
        Ok(dek)
    }

    async fn health_check(&self) -> Result<(), SmError> {
        let Some(ref key_id) = self.default_key_id else {
            return Ok(());
        };
        let _ = self
            .call_target("TrentService.DescribeKey", json!({ "KeyId": key_id }))
            .await?;
        Ok(())
    }
}

/// Pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) Authorization header builder.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4(
    method: &str,
    canonical_uri: &str,
    host: &str,
    amz_target: &str,
    payload: &[u8],
    amz_date: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
) -> String {
    let payload_hash = hex::encode(Sha256::digest(payload));

    let (canonical_headers, signed_headers) = match session_token {
        Some(tok) => (
            format!(
                "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-security-token:{tok}\nx-amz-target:{amz_target}\n"
            ),
            "content-type;host;x-amz-date;x-amz-security-token;x-amz-target",
        ),
        None => (
            format!(
                "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-target:{amz_target}\n"
            ),
            "content-type;host;x-amz-date;x-amz-target",
        ),
    };

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

// ---------------------------------------------------------------------------
// Google Cloud KMS (v1 REST API)
// ---------------------------------------------------------------------------

pub struct GcpKmsProvider {
    endpoint: String,
    key_resource: String,
    access_token: String,
}

impl Drop for GcpKmsProvider {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

#[derive(Deserialize)]
struct GcpEncryptResponse {
    ciphertext: String,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct GcpDecryptResponse {
    plaintext: String,
}

impl GcpKmsProvider {
    pub fn new(
        endpoint: Option<String>,
        key_resource: String,
        access_token: String,
    ) -> Result<Self, SmError> {
        let endpoint = endpoint
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://cloudkms.googleapis.com".to_string());
        let url = Url::parse(&endpoint)
            .map_err(|_| SmError::InvalidInput("invalid GCP KMS endpoint URL".into()))?;
        let loopback = url.host_str() == Some("localhost")
            || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
        let mesh =
            url.host_str().is_some_and(|h| h.ends_with(".internal")) && url.port() == Some(9080);
        if !(url.scheme() == "https" || (url.scheme() == "http" && (loopback || mesh))) {
            return Err(SmError::InvalidInput(
                "GCP KMS endpoint must use HTTPS (or loopback/mesh in dev)".into(),
            ));
        }
        let key_resource = key_resource.trim().trim_start_matches('/').to_string();
        if key_resource.is_empty() || access_token.trim().is_empty() {
            return Err(SmError::InvalidInput(
                "SM_GCP_KMS_KEY_RESOURCE and SM_GCP_KMS_ACCESS_TOKEN are required".into(),
            ));
        }
        Ok(Self {
            endpoint,
            key_resource,
            access_token: access_token.trim().to_string(),
        })
    }
}

#[async_trait]
impl KmsProvider for GcpKmsProvider {
    fn provider_id(&self) -> &str {
        "gcp-kms"
    }

    async fn wrap_dek(
        &self,
        _org_id: OrganizationId,
        key_reference: &str,
        dek: &[u8; 32],
        context: &[u8],
    ) -> Result<WrappedKey, SmError> {
        let url = format!("{}/v1/{}:encrypt", self.endpoint, self.key_resource);
        let payload = serde_json::to_vec(&json!({
            "plaintext": BASE64.encode(dek),
            "additionalAuthenticatedData": BASE64.encode(context),
        }))
        .map_err(|e| SmError::Internal(format!("GCP KMS encode error: {e}")))?;

        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                format!("Bearer {}", self.access_token),
            ),
        ];
        let raw = cloud_http_post(&url, &headers, payload).await?;
        let parsed: GcpEncryptResponse = serde_json::from_slice(&raw)
            .map_err(|_| SmError::Unavailable("invalid GCP KMS encrypt response".into()))?;
        let wrapped_dek = BASE64
            .decode(parsed.ciphertext.trim())
            .map_err(|_| SmError::Unavailable("invalid GCP KMS ciphertext".into()))?;

        Ok(WrappedKey {
            provider_id: self.provider_id().to_string(),
            key_reference: parsed.name.unwrap_or_else(|| key_reference.to_string()),
            key_version: "gcp-v1".to_string(),
            wrapped_dek,
        })
    }

    async fn unwrap_dek(
        &self,
        _org_id: OrganizationId,
        _key_reference: &str,
        _key_version: &str,
        wrapped_dek: &[u8],
        context: &[u8],
    ) -> Result<[u8; 32], SmError> {
        let url = format!("{}/v1/{}:decrypt", self.endpoint, self.key_resource);
        let payload = serde_json::to_vec(&json!({
            "ciphertext": BASE64.encode(wrapped_dek),
            "additionalAuthenticatedData": BASE64.encode(context),
        }))
        .map_err(|e| SmError::Internal(format!("GCP KMS encode error: {e}")))?;

        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Authorization".to_string(),
                format!("Bearer {}", self.access_token),
            ),
        ];
        let raw = cloud_http_post(&url, &headers, payload).await?;
        let parsed: GcpDecryptResponse = serde_json::from_slice(&raw)
            .map_err(|_| SmError::CryptoIntegrity("invalid GCP KMS decrypt response".into()))?;
        let mut dek_bytes = BASE64
            .decode(parsed.plaintext.trim())
            .map_err(|_| SmError::CryptoIntegrity("invalid GCP KMS plaintext base64".into()))?;
        let dek: [u8; 32] = dek_bytes.as_slice().try_into().map_err(|_| {
            SmError::CryptoIntegrity("unwrapped GCP KMS DEK length mismatch".into())
        })?;
        dek_bytes.zeroize();
        Ok(dek)
    }

    async fn health_check(&self) -> Result<(), SmError> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Dual-target HTTP helper (native reqwest + wasm32-wasip3 sm-wasi-http)
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
async fn cloud_http_post(
    url: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> Result<Vec<u8>, SmError> {
    let client = reqwest::Client::builder()
        .timeout(CLOUD_KMS_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SmError::Unavailable(format!("cloud KMS HTTP client error: {e}")))?;

    let mut req = client.post(url);
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = req.body(body).send().await.map_err(|e| {
        tracing::error!(error = %e, "cloud KMS request failed");
        SmError::Unavailable("cloud KMS unavailable".into())
    })?;
    if !resp.status().is_success() {
        tracing::error!(status = %resp.status(), "cloud KMS returned error status");
        return Err(SmError::Unavailable("cloud KMS rejected request".into()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| SmError::Unavailable("cloud KMS response read failed".into()))?;
    if bytes.len() > MAX_CLOUD_KMS_RESPONSE_BYTES {
        return Err(SmError::Unavailable("cloud KMS response too large".into()));
    }
    Ok(bytes.to_vec())
}

#[cfg(target_arch = "wasm32")]
async fn cloud_http_post(
    url: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> Result<Vec<u8>, SmError> {
    let mut builder = sm_wasi_http::Request::post(url);
    for (k, v) in headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let req = builder
        .body(sm_wasi_http::Body::from(body))
        .map_err(|e| SmError::Unavailable(format!("invalid cloud KMS request: {e}")))?;

    let resp = sm_wasi_http::send_with_timeout(req, CLOUD_KMS_TIMEOUT)
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "WASI cloud KMS request failed");
            SmError::Unavailable("cloud KMS unavailable".into())
        })?;
    if !resp.status().is_success() {
        tracing::error!(status = %resp.status(), "WASI cloud KMS returned error status");
        return Err(SmError::Unavailable("cloud KMS rejected request".into()));
    }
    sm_wasi_http::read_body_limited(resp, MAX_CLOUD_KMS_RESPONSE_BYTES, CLOUD_KMS_TIMEOUT)
        .await
        .map(|b| b.to_vec())
        .map_err(|_| SmError::Unavailable("cloud KMS body read failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_produces_deterministic_authorization_header() {
        let auth = sign_aws_sigv4(
            "POST",
            "/",
            "kms.eu-west-1.amazonaws.com",
            "TrentService.Encrypt",
            br#"{"KeyId":"alias/sm"}"#,
            "20261228T200000Z",
            "20261228",
            "eu-west-1",
            "kms",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261228/eu-west-1/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="
        ));
        // Signature must be 64 hex chars
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
