//! External HTTP KMS provider (OpenBao / Vault Transit-compatible) for WASI 0.3 and native.
//!
//! Speaks:
//! - `POST {endpoint}/v1/transit/encrypt/{key_reference}` with `{ "plaintext": b64, "context": b64 }`
//! - `POST {endpoint}/v1/transit/decrypt/{key_reference}` with `{ "ciphertext": "...", "context": b64 }`
//! - `GET  {endpoint}/v1/sys/health`
//!
//! Works identically on `wasm32-wasip3` (via `sm-wasi-http`) and native (via `reqwest`),
//! with strict HTTPS / loopback / `.internal:9080` mesh URL validation (`[REQ CR-03]`).

use crate::kms::{KmsProvider, WrappedKey};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::Deserialize;
use serde_json::json;
use sm_core::{OrganizationId, SmError};
use std::time::Duration;
use url::Url;
use zeroize::Zeroize;

const MAX_KMS_RESPONSE_BYTES: usize = 65_536;
const KMS_TIMEOUT: Duration = Duration::from_secs(5);

pub struct HttpKmsProvider {
    endpoint: String,
    auth_token: String,
}

impl Drop for HttpKmsProvider {
    fn drop(&mut self) {
        self.auth_token.zeroize();
    }
}

#[derive(Deserialize)]
struct TransitEncryptResponse {
    data: TransitEncryptData,
}

#[derive(Deserialize)]
struct TransitEncryptData {
    ciphertext: String,
    #[serde(default)]
    key_version: Option<u64>,
}

#[derive(Deserialize)]
struct TransitDecryptResponse {
    data: TransitDecryptData,
}

#[derive(Deserialize)]
struct TransitDecryptData {
    plaintext: String,
}

impl HttpKmsProvider {
    pub fn new(endpoint: String, auth_token: String) -> Result<Self, SmError> {
        let trimmed = endpoint.trim().trim_end_matches('/').to_string();
        let url = Url::parse(&trimmed)
            .map_err(|_| SmError::InvalidInput("SM_KMS_ENDPOINT is not a valid URL".into()))?;
        let loopback = url.host_str() == Some("localhost")
            || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
            || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
        let mesh =
            url.host_str().is_some_and(|h| h.ends_with(".internal")) && url.port() == Some(9080);
        if !(url.scheme() == "https" || (url.scheme() == "http" && (loopback || mesh))) {
            return Err(SmError::InvalidInput(
                "SM_KMS_ENDPOINT must use HTTPS (or loopback/mesh in dev)".into(),
            ));
        }
        if auth_token.trim().is_empty() {
            return Err(SmError::InvalidInput(
                "SM_KMS_AUTH_TOKEN is required when SM_KMS_PROVIDER=http".into(),
            ));
        }
        Ok(Self {
            endpoint: trimmed,
            auth_token: auth_token.trim().to_string(),
        })
    }

    async fn post_json(&self, path: &str, body: serde_json::Value) -> Result<Vec<u8>, SmError> {
        let url = format!("{}{path}", self.endpoint);
        let payload = serde_json::to_vec(&body)
            .map_err(|e| SmError::Internal(format!("KMS request encode: {e}")))?;
        http_call("POST", &url, &self.auth_token, Some(payload)).await
    }
}

#[async_trait]
impl KmsProvider for HttpKmsProvider {
    fn provider_id(&self) -> &str {
        "http-transit"
    }

    async fn wrap_dek(
        &self,
        _org_id: OrganizationId,
        key_reference: &str,
        dek: &[u8; 32],
        context: &[u8],
    ) -> Result<WrappedKey, SmError> {
        let body = json!({
            "plaintext": BASE64.encode(dek),
            "context": BASE64.encode(context),
        });
        let raw = self
            .post_json(&format!("/v1/transit/encrypt/{key_reference}"), body)
            .await?;
        let parsed: TransitEncryptResponse = serde_json::from_slice(&raw)
            .map_err(|_| SmError::Unavailable("invalid KMS encrypt response".into()))?;
        let key_version = parsed
            .data
            .key_version
            .map(|v| format!("v{v}"))
            .unwrap_or_else(|| "v1".to_string());

        Ok(WrappedKey {
            provider_id: self.provider_id().to_string(),
            key_reference: key_reference.to_string(),
            key_version,
            wrapped_dek: parsed.data.ciphertext.into_bytes(),
        })
    }

    async fn unwrap_dek(
        &self,
        _org_id: OrganizationId,
        key_reference: &str,
        _key_version: &str,
        wrapped_dek: &[u8],
        context: &[u8],
    ) -> Result<[u8; 32], SmError> {
        let ciphertext = std::str::from_utf8(wrapped_dek)
            .map_err(|_| SmError::CryptoIntegrity("invalid KMS ciphertext encoding".into()))?;
        let body = json!({
            "ciphertext": ciphertext,
            "context": BASE64.encode(context),
        });
        let raw = self
            .post_json(&format!("/v1/transit/decrypt/{key_reference}"), body)
            .await?;
        let parsed: TransitDecryptResponse = serde_json::from_slice(&raw)
            .map_err(|_| SmError::CryptoIntegrity("invalid KMS decrypt response".into()))?;
        let mut dek_bytes = BASE64
            .decode(parsed.data.plaintext.trim())
            .map_err(|_| SmError::CryptoIntegrity("invalid KMS DEK base64".into()))?;
        let dek: [u8; 32] = dek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| SmError::CryptoIntegrity("unwrapped DEK length mismatch".into()))?;
        dek_bytes.zeroize();
        Ok(dek)
    }

    async fn health_check(&self) -> Result<(), SmError> {
        let url = format!("{}/v1/sys/health", self.endpoint);
        let _ = http_call("GET", &url, &self.auth_token, None).await?;
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn http_call(
    method: &str,
    url: &str,
    auth_token: &str,
    body: Option<Vec<u8>>,
) -> Result<Vec<u8>, SmError> {
    let client = reqwest::Client::builder()
        .timeout(KMS_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SmError::Unavailable(format!("KMS HTTP client error: {e}")))?;

    let mut req = match method {
        "POST" => client.post(url),
        _ => client.get(url),
    }
    .header("X-Vault-Token", auth_token)
    .header("Authorization", format!("Bearer {auth_token}"));

    if let Some(bytes) = body {
        req = req.header("Content-Type", "application/json").body(bytes);
    }

    let resp = req.send().await.map_err(|e| {
        tracing::error!(error = %e, "external KMS request failed");
        SmError::Unavailable("external KMS unavailable".into())
    })?;

    if !resp.status().is_success() {
        tracing::error!(status = %resp.status(), "external KMS returned error status");
        return Err(SmError::Unavailable("external KMS rejected request".into()));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|_| SmError::Unavailable("external KMS body read failed".into()))?;
    if bytes.len() > MAX_KMS_RESPONSE_BYTES {
        return Err(SmError::Unavailable(
            "KMS response exceeds size limit".into(),
        ));
    }
    Ok(bytes.to_vec())
}

#[cfg(target_arch = "wasm32")]
async fn http_call(
    method: &str,
    url: &str,
    auth_token: &str,
    body: Option<Vec<u8>>,
) -> Result<Vec<u8>, SmError> {
    let mut builder = sm_wasi_http::Request::builder()
        .method(method)
        .uri(url)
        .header("X-Vault-Token", auth_token)
        .header("Authorization", format!("Bearer {auth_token}"));

    let req = if let Some(bytes) = body {
        builder = builder.header("Content-Type", "application/json");
        builder
            .body(sm_wasi_http::Body::from(bytes))
            .map_err(|e| SmError::Unavailable(format!("KMS request build error: {e}")))?
    } else {
        builder
            .body(sm_wasi_http::Body::empty())
            .map_err(|e| SmError::Unavailable(format!("KMS request build error: {e}")))?
    };

    let resp = sm_wasi_http::send_with_timeout(req, KMS_TIMEOUT)
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "WASI external KMS request failed");
            SmError::Unavailable("external KMS unavailable".into())
        })?;

    if !resp.status().is_success() {
        tracing::error!(status = %resp.status(), "WASI external KMS returned error");
        return Err(SmError::Unavailable("external KMS rejected request".into()));
    }

    let bytes = sm_wasi_http::read_body_limited(resp, MAX_KMS_RESPONSE_BYTES, KMS_TIMEOUT)
        .await
        .map_err(|_| SmError::Unavailable("WASI KMS body read failed".into()))?;
    Ok(bytes.to_vec())
}
