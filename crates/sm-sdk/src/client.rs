//! Dual-target (`wasm32-wasip3` + native) HTTP client for Enterprise WASM Secret Manager.

use crate::types::*;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use sm_core::*;
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;

const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct SecretManagerClient {
    base_url: String,
    bearer_token: String,
    timeout: Duration,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    code: String,
    #[serde(default)]
    error: String,
}

impl SecretManagerClient {
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, SmError> {
        let base = base_url.into().trim().trim_end_matches('/').to_string();
        let url = Url::parse(&base)
            .map_err(|_| SmError::InvalidInput("invalid Secret Manager base URL".into()))?;
        if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
            return Err(SmError::InvalidInput(
                "Secret Manager base URL must be http(s)".into(),
            ));
        }
        Ok(Self {
            base_url: base,
            bearer_token: bearer_token.into(),
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Return a lightweight clone using a different Bearer token (e.g. a delegated agent run token).
    pub fn with_bearer_token(&self, bearer_token: impl Into<String>) -> Self {
        Self {
            base_url: self.base_url.clone(),
            bearer_token: bearer_token.into(),
            timeout: self.timeout,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    async fn request_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, SmError> {
        let url = format!("{}{path}", self.base_url);
        let payload = match body {
            Some(v) => Some(
                serde_json::to_vec(&v)
                    .map_err(|e| SmError::Internal(format!("encode request JSON: {e}")))?,
            ),
            None => None,
        };

        let (status, bytes) =
            transport_call(method, &url, &self.bearer_token, payload, self.timeout).await?;

        if !(200..300).contains(&status) {
            let err_body: ApiErrorBody = serde_json::from_slice(&bytes).unwrap_or(ApiErrorBody {
                code: "error".into(),
                error: format!("HTTP {status}"),
            });
            return Err(map_http_error(status, &err_body.code, err_body.error));
        }

        serde_json::from_slice(&bytes)
            .map_err(|e| SmError::Internal(format!("decode response JSON: {e}")))
    }

    // --- Organizations & Hierarchy ---

    pub async fn create_organization(
        &self,
        slug: &str,
        display_name: &str,
    ) -> Result<Organization, SmError> {
        self.request_json(
            "POST",
            "/v1/organizations",
            Some(json!({ "slug": slug, "display_name": display_name })),
        )
        .await
    }

    pub async fn create_project(
        &self,
        org_id: OrganizationId,
        slug: &str,
        display_name: &str,
        description: &str,
    ) -> Result<Project, SmError> {
        self.request_json(
            "POST",
            &format!("/v1/organizations/{org_id}/projects"),
            Some(json!({
                "slug": slug,
                "display_name": display_name,
                "description": description,
            })),
        )
        .await
    }

    pub async fn list_environments(
        &self,
        org_id: OrganizationId,
        project_id: ProjectId,
    ) -> Result<Vec<Environment>, SmError> {
        #[derive(Deserialize)]
        struct ListResp {
            items: Vec<Environment>,
        }
        let resp: ListResp = self
            .request_json(
                "GET",
                &format!("/v1/organizations/{org_id}/projects/{project_id}/environments"),
                None,
            )
            .await?;
        Ok(resp.items)
    }

    // --- Static Secrets & Versions ---

    #[allow(clippy::too_many_arguments)]
    pub async fn create_secret(
        &self,
        org_id: OrganizationId,
        project_id: ProjectId,
        environment_id: EnvironmentId,
        name: &str,
        description: &str,
        payload_type: &str,
        labels: BTreeMap<String, String>,
    ) -> Result<Secret, SmError> {
        self.request_json(
            "POST",
            &format!("/v1/organizations/{org_id}/projects/{project_id}/environments/{environment_id}/secrets"),
            Some(json!({
                "name": name,
                "description": description,
                "payload_type": payload_type,
                "labels": labels,
            })),
        )
        .await
    }

    pub async fn add_version(
        &self,
        org_id: OrganizationId,
        secret_id: SecretId,
        plaintext: &[u8],
    ) -> Result<SecretVersionMetadata, SmError> {
        self.request_json(
            "POST",
            &format!("/v1/organizations/{org_id}/secrets/{secret_id}/versions"),
            Some(json!({ "payload_base64": BASE64.encode(plaintext) })),
        )
        .await
    }

    /// Explicitly retrieve raw plaintext bytes (`secret.payload.access`).
    /// Never call this from untrusted agent code or pass the result to an LLM.
    pub async fn access_raw_payload(
        &self,
        secret_ref: SecretRef,
    ) -> Result<SecretPayload, SmError> {
        let version_id = secret_ref.version_id.ok_or_else(|| {
            SmError::InvalidInput(
                "access_raw_payload requires an explicit pinned version_id".into(),
            )
        })?;
        #[derive(Deserialize)]
        struct RevealResp {
            version_id: VersionId,
            version_number: i64,
            payload_base64: String,
        }
        let resp: RevealResp = self
            .request_json(
                "POST",
                &format!(
                    "/v1/organizations/{}/secrets/{}/versions/{}/access",
                    secret_ref.organization_id, secret_ref.secret_id, version_id
                ),
                None,
            )
            .await?;
        let raw = BASE64.decode(resp.payload_base64.trim()).map_err(|_| {
            SmError::CryptoIntegrity("invalid payload_base64 in reveal response".into())
        })?;
        Ok(SecretPayload::new(
            resp.version_id,
            resp.version_number,
            raw,
        ))
    }

    pub async fn promote_alias(
        &self,
        org_id: OrganizationId,
        secret_id: SecretId,
        alias: &str,
        version_id: VersionId,
        expected_revision: Option<i64>,
    ) -> Result<SecretAlias, SmError> {
        self.request_json(
            "PUT",
            &format!("/v1/organizations/{org_id}/secrets/{secret_id}/aliases/{alias}"),
            Some(json!({
                "version_id": version_id,
                "expected_revision": expected_revision,
            })),
        )
        .await
    }

    // --- Harness Run Grants & Opaque Credential Broker ---

    pub async fn create_run_grant(
        &self,
        org_id: OrganizationId,
        params: &CreateRunGrantParams,
    ) -> Result<RunGrant, SmError> {
        let body = serde_json::to_value(params)
            .map_err(|e| SmError::Internal(format!("serialize run grant: {e}")))?;
        self.request_json(
            "POST",
            &format!("/v1/organizations/{org_id}/run-grants"),
            Some(body),
        )
        .await
    }

    pub async fn revoke_run_grant(
        &self,
        org_id: OrganizationId,
        run_id: RunId,
    ) -> Result<RunGrant, SmError> {
        self.request_json(
            "POST",
            &format!("/v1/organizations/{org_id}/run-grants/{run_id}/revoke"),
            None,
        )
        .await
    }

    /// Execute a typed operation through the opaque credential broker without disclosing secret bytes.
    pub async fn execute_credential_use(
        &self,
        handle: &CredentialHandle,
        operation: &str,
        target_url: Option<&str>,
        parameters: serde_json::Value,
    ) -> Result<CredentialUseOutcome, SmError> {
        self.request_json(
            "POST",
            &format!(
                "/v1/organizations/{}/credential-uses",
                handle.organization_id
            ),
            Some(json!({
                "run_id": handle.run_id,
                "credential_binding": handle.credential_binding,
                "tool": handle.tool,
                "operation": operation,
                "engine_name": handle.engine_name,
                "target_url": target_url,
                "parameters": parameters,
            })),
        )
        .await
    }

    // --- Dynamic Leases ---

    pub async fn issue_lease(
        &self,
        org_id: OrganizationId,
        role_id: RoleId,
        ttl_seconds: Option<i32>,
    ) -> Result<IssuedLease, SmError> {
        #[derive(Deserialize)]
        struct RawCreds {
            username: String,
            password: String,
            expires_at: jiff::Timestamp,
        }
        #[derive(Deserialize)]
        struct LeaseResp {
            lease: Lease,
            credentials: Option<RawCreds>,
        }
        let resp: LeaseResp = self
            .request_json(
                "POST",
                &format!("/v1/organizations/{org_id}/engine-roles/{role_id}/leases"),
                Some(json!({ "ttl_seconds": ttl_seconds })),
            )
            .await?;
        Ok(IssuedLease {
            lease: resp.lease,
            pg_credentials: resp
                .credentials
                .map(|c| DynamicPgCredentials::new(c.username, c.password, c.expires_at)),
        })
    }

    pub async fn revoke_lease(
        &self,
        org_id: OrganizationId,
        lease_id: LeaseId,
    ) -> Result<Lease, SmError> {
        self.request_json(
            "POST",
            &format!("/v1/organizations/{org_id}/leases/{lease_id}/revoke"),
            None,
        )
        .await
    }
}

fn map_http_error(status: u16, code: &str, msg: String) -> SmError {
    match status {
        400 => SmError::InvalidInput(msg),
        401 => SmError::Unauthenticated(msg),
        403 => SmError::Forbidden(msg),
        404 => SmError::NotFound(msg),
        409 => SmError::Conflict(msg),
        412 => SmError::PreconditionFailed(msg),
        429 => SmError::QuotaExceeded(msg),
        502 => SmError::ProviderUncertain(msg),
        503 if code == "service_sealed" => SmError::Sealed(msg),
        503 => SmError::Unavailable(msg),
        _ => SmError::Internal(msg),
    }
}

#[cfg(not(target_arch = "wasm32"))]
async fn transport_call(
    method: &str,
    url: &str,
    bearer: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), SmError> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SmError::Unavailable(format!("SDK HTTP client error: {e}")))?;

    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| SmError::InvalidInput("invalid HTTP method".into()))?;
    let mut req = client
        .request(method, url)
        .header("Authorization", format!("Bearer {bearer}"))
        .header("Accept", "application/json");
    if let Some(bytes) = body {
        req = req.header("Content-Type", "application/json").body(bytes);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| SmError::Unavailable(format!("Secret Manager unreachable: {e}")))?;
    let status = resp.status().as_u16();
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| SmError::Unavailable("failed to read response body".into()))?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(SmError::QuotaExceeded("response body too large".into()));
    }
    Ok((status, bytes.to_vec()))
}

#[cfg(target_arch = "wasm32")]
async fn transport_call(
    method: &str,
    url: &str,
    bearer: &str,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), SmError> {
    let mut builder = sm_wasi_http::Request::builder()
        .method(method)
        .uri(url)
        .header("Authorization", format!("Bearer {bearer}"))
        .header("Accept", "application/json");

    let req = if let Some(bytes) = body {
        builder = builder.header("Content-Type", "application/json");
        builder
            .body(sm_wasi_http::Body::from(bytes))
            .map_err(|e| SmError::InvalidInput(format!("request build error: {e}")))?
    } else {
        builder
            .body(sm_wasi_http::Body::empty())
            .map_err(|e| SmError::InvalidInput(format!("request build error: {e}")))?
    };

    let resp = sm_wasi_http::send_with_timeout(req, timeout)
        .await
        .map_err(|e| SmError::Unavailable(format!("WASI HTTP error: {e:?}")))?;
    let status = resp.status().as_u16();
    let bytes = sm_wasi_http::read_body_limited(resp, MAX_RESPONSE_BYTES, timeout)
        .await
        .map_err(|_| SmError::Unavailable("failed to read WASI response body".into()))?;
    Ok((status, bytes.to_vec()))
}
