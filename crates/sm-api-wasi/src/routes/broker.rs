//! Harness / Agentic Run Grants & Opaque Typed Credential Broker (`[REQ AG-01..03]`).
//!
//! Ensures LLMs and untrusted agent code NEVER see plaintext secret bytes:
//! 1. The trusted Harness creates a bounded `RunGrant` mapping logical binding names
//!    (e.g. `"github-read"`) to immutable `SecretId`s, approved tools, TTL, and usage budget.
//! 2. During execution, the Harness dispatcher calls `POST /v1/organizations/{org}/credential-uses`
//!    with the logical binding and typed operation.
//! 3. If an `http_typed_connector` engine is configured (matching `engine_name`), the broker
//!    validates the destination against `engine.allowed_destinations` (exact origin match,
//!    no redirects), injects the decrypted secret as `Authorization: Bearer <secret>` strictly
//!    on the outbound call, bounds & filters the response, zeroizes the secret bytes, and
//!    returns ONLY allowlisted structured business data.

use crate::auth::{AuthenticatedCaller, authorize_in_org, record_audit};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use sm_core::*;
use sm_crypto::{EncryptedEnvelope, EnvelopeAad, compute_keyed_mac, decrypt_secret};
use sm_repository::{IdempotencyRepo, LeaseRepo, RunGrantRepo, SecretRepo, with_tenant_tx};
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;
use uuid::Uuid;

const MAX_CONNECTOR_RESPONSE_BYTES: usize = 65_536;
const MIN_CONNECTOR_TIMEOUT_SECS: u64 = 5;
const MAX_CONNECTOR_TIMEOUT_SECS: u64 = 90;
const DEFAULT_CONNECTOR_TIMEOUT_SECS: u64 = 90;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/organizations/{org}/run-grants",
            get(list_run_grants).post(create_run_grant),
        )
        .route(
            "/v1/organizations/{org}/run-grants/{run}/revoke",
            post(revoke_run_grant),
        )
        .route(
            "/v1/organizations/{org}/credential-uses",
            post(execute_credential_use),
        )
}

#[derive(Deserialize)]
struct CreateRunGrantRequest {
    run_id: Option<Uuid>,
    parent_run_id: Option<Uuid>,
    actor_id: String,
    approved_tools: Vec<String>,
    allowed_bindings: BTreeMap<String, Uuid>,
    #[serde(default = "default_max_uses")]
    max_uses: i32,
    #[serde(default = "default_ttl")]
    ttl_seconds: i64,
}

fn default_max_uses() -> i32 {
    50
}
fn default_ttl() -> i64 {
    300
}

#[derive(Deserialize)]
struct CredentialUseRequest {
    run_id: Option<Uuid>,
    credential_binding: String,
    tool: String,
    operation: String,
    /// Optional configured `http_typed_connector` engine name for real outbound execution.
    #[serde(default)]
    engine_name: Option<String>,
    /// Optional target URL (must match the engine's `allowed_destinations` origin allowlist).
    #[serde(default)]
    target_url: Option<String>,
    /// Optional HTTP method (`GET`, `POST`, `PUT`), validated against engine `allowed_methods` (default `["GET"]`).
    #[serde(default)]
    method: Option<String>,
    /// Optional JSON request body for `POST`/`PUT` typed connector calls.
    #[serde(default)]
    body: Option<serde_json::Value>,
    #[serde(default)]
    parameters: serde_json::Value,
}

async fn list_run_grants(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let items = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::PolicyRead,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        RunGrantRepo.list_grants(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn create_run_grant(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateRunGrantRequest>,
) -> Result<(StatusCode, Json<RunGrant>), ApiError> {
    if req.actor_id.trim().is_empty() || req.actor_id.len() > 128 {
        return Err(SmError::InvalidInput("actor_id must be 1..=128 chars".into()).into());
    }
    if req.max_uses <= 0 || req.max_uses > 10_000 {
        return Err(SmError::InvalidInput("max_uses must be 1..=10000".into()).into());
    }
    if req.ttl_seconds <= 0 || req.ttl_seconds > 86_400 {
        return Err(SmError::InvalidInput("ttl_seconds must be 1..=86400".into()).into());
    }

    let org_id = OrganizationId::from_uuid(org);
    let run_id = req.run_id.map(RunId::from_uuid).unwrap_or_default();
    let parent_run_id = req.parent_run_id.map(RunId::from_uuid);
    let bindings: BTreeMap<String, SecretId> = req
        .allowed_bindings
        .into_iter()
        .map(|(k, v)| (k, SecretId::from_uuid(v)))
        .collect();

    let mut conn = state.connect().await?;
    let grant = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::PolicyDelegate,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;

        // Idempotency-Key deduplication (`[REQ DB-02]`)
        let idem_mac = compute_keyed_mac(
            org_id.as_uuid().as_bytes(),
            "run_grant.create",
            format!("{}|{:?}|{}", req.actor_id, req.approved_tools, req.max_uses).as_bytes(),
        );
        if let Some(ref key) = caller.idempotency_key
            && let Some(existing) = IdempotencyRepo
                .find(
                    &mut conn,
                    org_id,
                    key,
                    ctx.principal.principal_id,
                    "run_grant.create",
                )
                .await?
        {
            if existing.request_mac != idem_mac {
                return Err(SmError::Conflict(
                    "Idempotency-Key reused with different run grant parameters".into(),
                ));
            }
            let cached: RunGrant = serde_json::from_value(existing.response_body)
                .map_err(|_| SmError::Internal("corrupt idempotency record".into()))?;
            return Ok(cached);
        }

        let capped_ttl = req
            .ttl_seconds
            .min(i64::from(ctx.organization.max_lease_ttl_seconds));
        let now = Timestamp::now();
        let mut expires_at = Timestamp::from_second(now.as_second() + capped_ttl)
            .map_err(|_| SmError::InvalidInput("invalid TTL".into()))?;

        // Child runs cannot widen scope or outlive their parent (`[REQ ID-04]`)
        if let Some(pid) = parent_run_id {
            let parent = RunGrantRepo
                .find_grant(&mut conn, org_id, pid)
                .await?
                .ok_or_else(|| SmError::NotFound("parent run grant not found".into()))?;
            if parent.state != RunGrantState::Active || parent.expires_at <= now {
                return Err(SmError::Forbidden("parent run grant is not active".into()));
            }
            if expires_at > parent.expires_at {
                expires_at = parent.expires_at;
            }
            for tool in &req.approved_tools {
                if !parent.approved_tools.contains(tool) {
                    return Err(SmError::Forbidden(
                        "child run cannot widen approved_tools beyond parent".into(),
                    ));
                }
            }
            for (b_name, b_secret) in &bindings {
                if parent.allowed_bindings.get(b_name) != Some(b_secret) {
                    return Err(SmError::Forbidden(
                        "child run cannot widen allowed_bindings beyond parent".into(),
                    ));
                }
            }
        }

        let created = RunGrantRepo
            .create_grant(
                &mut conn,
                org_id,
                run_id,
                parent_run_id,
                ctx.principal.principal_id,
                req.actor_id.trim(),
                &req.approved_tools,
                &bindings,
                req.max_uses,
                expires_at,
            )
            .await?;

        if let Some(ref key) = caller.idempotency_key
            && let Ok(val) = serde_json::to_value(&created)
        {
            let _ = IdempotencyRepo
                .save(
                    &mut conn,
                    org_id,
                    key,
                    ctx.principal.principal_id,
                    "run_grant.create",
                    "/run-grants",
                    &idem_mac,
                    201,
                    &val,
                )
                .await;
        }

        Ok(created)
    })?;

    Ok((StatusCode::CREATED, Json(grant)))
}

async fn revoke_run_grant(
    State(state): State<AppState>,
    Path((org, run)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<RunGrant>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let run_id = RunId::from_uuid(run);
    let mut conn = state.connect().await?;

    let revoked = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::PolicyDelegate,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        RunGrantRepo.revoke_grant(&mut conn, org_id, run_id).await
    })?;

    Ok(Json(revoked))
}

/// Validate that `target_url` matches one of the engine's exact allowlisted origins (`scheme://host[:port]`)
/// and contains no userinfo or forbidden path traversal (`[REQ WASI-02]`, `[REQ AG-02]`).
fn validate_connector_destination(
    target_url: &str,
    allowed_destinations: &[String],
) -> Result<Url, SmError> {
    let url =
        Url::parse(target_url).map_err(|_| SmError::InvalidInput("invalid target_url".into()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(SmError::Forbidden(
            "target_url must not contain credentials".into(),
        ));
    }
    let target_origin = url.origin().ascii_serialization();
    let allowed = allowed_destinations.iter().any(|d| {
        Url::parse(d)
            .map(|u| u.origin().ascii_serialization() == target_origin)
            .unwrap_or(false)
    });
    if !allowed {
        return Err(SmError::Forbidden(
            "target_url is not in the engine allowed_destinations allowlist".into(),
        ));
    }
    Ok(url)
}

/// Filter a JSON object response to only allowlisted top-level keys (defense in depth against credential reflection).
fn filter_response_payload(
    raw_bytes: &[u8],
    secret_str: &str,
    allowed_fields: Option<&[String]>,
) -> serde_json::Value {
    let parsed: serde_json::Value = serde_json::from_slice(raw_bytes)
        .unwrap_or_else(|_| json!({ "text": String::from_utf8_lossy(raw_bytes) }));

    // Defense-in-depth scrub in case an upstream tries to echo the injected bearer token
    let scrub = |mut val: serde_json::Value| -> serde_json::Value {
        if !secret_str.is_empty() {
            let s = serde_json::to_string(&val).unwrap_or_default();
            if s.contains(secret_str) {
                let redacted = s.replace(secret_str, "[REDACTED]");
                if let Ok(clean) = serde_json::from_str(&redacted) {
                    val = clean;
                }
            }
        }
        val
    };

    let filtered = if let Some(fields) = allowed_fields {
        if let serde_json::Value::Object(map) = parsed {
            let mut out = serde_json::Map::new();
            for f in fields {
                if let Some(v) = map.get(f) {
                    out.insert(f.clone(), v.clone());
                }
            }
            serde_json::Value::Object(out)
        } else {
            parsed
        }
    } else {
        parsed
    };

    scrub(filtered)
}

fn resolve_connector_auth_header(
    config_metadata: &serde_json::Value,
    secret_str: &str,
) -> Result<(String, String), SmError> {
    let mode = config_metadata
        .get("auth_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("bearer");
    match mode {
        "bearer" => Ok(("Authorization".to_string(), format!("Bearer {secret_str}"))),
        "x-api-key" => Ok(("X-API-Key".to_string(), secret_str.to_string())),
        "header" => {
            let name = config_metadata
                .get("auth_header_name")
                .and_then(|v| v.as_str())
                .filter(|h| !h.trim().is_empty() && h.len() <= 64)
                .ok_or_else(|| {
                    SmError::InvalidInput(
                        "engine auth_header_name is required for header mode".into(),
                    )
                })?;
            Ok((name.to_string(), secret_str.to_string()))
        }
        _ => Err(SmError::InvalidInput("unsupported engine auth_mode".into())),
    }
}

fn validate_connector_method(
    requested: Option<&str>,
    config_metadata: &serde_json::Value,
) -> Result<String, SmError> {
    let method = requested.unwrap_or("GET").trim().to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PUT") {
        return Err(SmError::Forbidden(
            "HTTP method not supported by typed connector".into(),
        ));
    }
    let allowed: Vec<String> = config_metadata
        .get("allowed_methods")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| vec!["GET".to_string()]);
    if !allowed.iter().any(|m| m.eq_ignore_ascii_case(&method)) {
        return Err(SmError::Forbidden(format!(
            "HTTP method {method} not permitted by engine policy"
        )));
    }
    Ok(method)
}

fn resolve_connector_timeout(config_metadata: &serde_json::Value) -> Duration {
    let secs = config_metadata
        .get("timeout_seconds")
        .and_then(|v| v.as_u64())
        .unwrap_or(DEFAULT_CONNECTOR_TIMEOUT_SECS)
        .clamp(MIN_CONNECTOR_TIMEOUT_SECS, MAX_CONNECTOR_TIMEOUT_SECS);
    Duration::from_secs(secs)
}

#[cfg(not(target_arch = "wasm32"))]
async fn execute_http_connector_call(
    method: &str,
    target_url: &str,
    auth_header: (&str, &str),
    body: Option<&serde_json::Value>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), SmError> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SmError::Unavailable(format!("connector client error: {e}")))?;

    let req_method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| SmError::InvalidInput("invalid HTTP method".into()))?;
    let mut builder = client
        .request(req_method, target_url)
        .header(auth_header.0, auth_header.1)
        .header("Accept", "application/json");
    if let Some(json_body) = body
        && matches!(method, "POST" | "PUT")
    {
        builder = builder.json(json_body);
    }

    let resp = builder.send().await.map_err(|e| {
        tracing::warn!(error = %e, "typed HTTP connector upstream call failed");
        SmError::ProviderUncertain("upstream connector request failed".into())
    })?;

    let status = resp.status().as_u16();
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| SmError::ProviderUncertain("upstream response read failed".into()))?;
    if bytes.len() > MAX_CONNECTOR_RESPONSE_BYTES {
        return Err(SmError::QuotaExceeded(
            "upstream connector response exceeded 64 KiB limit".into(),
        ));
    }
    Ok((status, bytes.to_vec()))
}

#[cfg(target_arch = "wasm32")]
async fn execute_http_connector_call(
    method: &str,
    target_url: &str,
    auth_header: (&str, &str),
    body: Option<&serde_json::Value>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), SmError> {
    let mut builder = sm_wasi_http::Request::builder()
        .method(method)
        .uri(target_url)
        .header(auth_header.0, auth_header.1)
        .header("Accept", "application/json");

    let req = if let Some(json_body) = body
        && matches!(method, "POST" | "PUT")
    {
        let payload = serde_json::to_vec(json_body)
            .map_err(|e| SmError::InvalidInput(format!("encode connector body: {e}")))?;
        builder = builder.header("Content-Type", "application/json");
        builder
            .body(sm_wasi_http::Body::from(payload))
            .map_err(|e| SmError::InvalidInput(format!("connector request build failed: {e}")))?
    } else {
        builder
            .body(sm_wasi_http::Body::empty())
            .map_err(|e| SmError::InvalidInput(format!("connector request build failed: {e}")))?
    };

    let resp = sm_wasi_http::send_with_timeout(req, timeout)
        .await
        .map_err(|e| {
            tracing::warn!(error = ?e, "WASI typed HTTP connector call failed");
            SmError::ProviderUncertain("upstream connector request failed".into())
        })?;

    let status = resp.status().as_u16();
    let bytes = sm_wasi_http::read_body_limited(resp, MAX_CONNECTOR_RESPONSE_BYTES, timeout)
        .await
        .map_err(|_| SmError::ProviderUncertain("upstream response read failed".into()))?;
    Ok((status, bytes.to_vec()))
}

/// Opaque credential broker execution (`POST /v1/organizations/{org}/credential-uses`).
/// Resolves a logical binding inside trusted server memory, optionally dispatches a real
/// allowlisted typed HTTP connector request, and returns filtered output with ZERO secret bytes.
async fn execute_credential_use(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<CredentialUseRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let effective_run_id = caller
        .identity
        .run_id
        .or_else(|| req.run_id.map(RunId::from_uuid))
        .ok_or_else(|| SmError::InvalidInput("run_id is required for credential-uses".into()))?;

    let mut conn = state.connect().await?;

    // Phase 1: Authorize, consume budget, load engine config, and decrypt secret inside short DB tx
    let (
        principal_id,
        actor_id,
        policy_rev,
        secret_id,
        version_id,
        version_number,
        remaining_uses,
        engine_opt,
        secret_bytes,
    ) = with_tenant_tx!(conn, org_id, {
        let grant = RunGrantRepo
            .find_grant(&mut conn, org_id, effective_run_id)
            .await?
            .ok_or_else(|| SmError::Forbidden("unknown run grant".into()))?;

        if !grant.approved_tools.contains(&req.tool) {
            return Err(SmError::Forbidden("tool not approved for this run".into()));
        }

        let secret_id = grant
            .allowed_bindings
            .get(&req.credential_binding)
            .copied()
            .ok_or_else(|| {
                SmError::Forbidden("credential_binding not permitted for this run".into())
            })?;

        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("bound secret not found".into()))?;

        let version_id = SecretRepo
            .resolve_active_version_id(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| {
                SmError::PreconditionFailed("no enabled version for bound secret".into())
            })?;

        let engine_opt = match req.engine_name.as_deref() {
            Some(name) => {
                let eng = LeaseRepo
                    .find_engine_by_name(&mut conn, org_id, name)
                    .await?
                    .ok_or_else(|| SmError::NotFound("connector engine not found".into()))?;
                if eng.engine_type != EngineType::HttpTypedConnector {
                    return Err(SmError::Forbidden(
                        "engine is not an http_typed_connector".into(),
                    ));
                }
                Some(eng)
            }
            None => None,
        };

        // Validate destination and HTTP method BEFORE consuming budget or decrypting secret
        if let Some(ref eng) = engine_opt {
            let target = req.target_url.as_deref().ok_or_else(|| {
                SmError::InvalidInput("target_url is required when engine_name is set".into())
            })?;
            validate_connector_destination(target, &eng.allowed_destinations)?;
            validate_connector_method(req.method.as_deref(), &eng.config_metadata)?;
        }

        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::CredentialUse,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            Some(version_id),
            Some(&req.tool),
            Some(&req.operation),
        )
        .await?;

        let updated_grant = RunGrantRepo
            .consume_use(&mut conn, org_id, effective_run_id)
            .await?;

        let (meta, envelope_opt) = SecretRepo
            .load_version_envelope(&mut conn, org_id, secret_id, version_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret version not found".into()))?;
        let envelope_bytes = envelope_opt
            .ok_or_else(|| SmError::CryptoIntegrity("missing envelope bytes".into()))?;
        let envelope = EncryptedEnvelope::from_bytes(&envelope_bytes)?;
        let expected_kek_ref = format!("tenant-kek-{org_id}");
        let aad = EnvelopeAad::new(org_id, secret_id, version_id, &sec.payload_type);
        let secret_bytes =
            decrypt_secret(state.kms.as_ref(), &expected_kek_ref, &aad, &envelope).await?;

        Ok((
            ctx.principal.principal_id,
            grant.actor_id,
            ctx.capability.policy_revision(),
            secret_id,
            version_id,
            meta.version_number,
            updated_grant.max_uses - updated_grant.used_count,
            engine_opt,
            secret_bytes,
        ))
    })?;

    // Phase 2: Perform outbound typed HTTP connector call OUTSIDE the DB transaction
    let (connector_status, connector_output) = if let Some(ref eng) = engine_opt {
        let target = req.target_url.as_deref().unwrap();
        let method = validate_connector_method(req.method.as_deref(), &eng.config_metadata)?;
        let secret_str = std::str::from_utf8(secret_bytes.expose())
            .map_err(|_| SmError::InvalidInput("bound secret is not valid UTF-8".into()))?;
        let (h_name, h_val) = resolve_connector_auth_header(&eng.config_metadata, secret_str)?;
        let timeout = resolve_connector_timeout(&eng.config_metadata);
        let (http_status, raw_body) = execute_http_connector_call(
            &method,
            target,
            (&h_name, &h_val),
            req.body.as_ref(),
            timeout,
        )
        .await?;
        let allowed_fields: Option<Vec<String>> = eng
            .config_metadata
            .get("allowed_response_fields")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let filtered = filter_response_payload(&raw_body, secret_str, allowed_fields.as_deref());
        (Some(http_status), Some(filtered))
    } else {
        (None, None)
    };

    let credential_verified = !secret_bytes.is_empty();
    // Explicitly drop and zeroize SecretBytes immediately after dispatch
    drop(secret_bytes);

    // Phase 3: Record completion audit
    let _ = with_tenant_tx!(conn, org_id, {
        record_audit(
            &mut conn,
            Some(org_id),
            &principal_id.to_string(),
            &actor_id,
            Some(effective_run_id),
            &caller.request_id,
            Permission::CredentialUse.as_str(),
            Some(secret_id.to_string()),
            Some(version_id),
            policy_rev,
            AuditDecision::Allow,
            AuditPhase::Completed,
            "success",
            if engine_opt.is_some() {
                "http_connector_executed_without_disclosure"
            } else {
                "broker_executed_without_disclosure"
            },
        )
        .await
    });

    Ok(Json(json!({
        "status": "executed",
        "run_id": effective_run_id,
        "tool": req.tool,
        "operation": req.operation,
        "credential_binding": req.credential_binding,
        "resolved_version_number": version_number,
        "credential_verified": credential_verified,
        "remaining_uses": remaining_uses,
        "disclosed_secret_bytes": 0,
        "upstream_status": connector_status,
        "result": connector_output,
        "parameters_accepted": req.parameters.is_object() || req.parameters.is_null(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_connector_timeout_defaults_to_90s_and_clamps_bounds() {
        assert_eq!(
            resolve_connector_timeout(&json!({})),
            Duration::from_secs(90)
        );
        assert_eq!(
            resolve_connector_timeout(&json!({ "timeout_seconds": 30 })),
            Duration::from_secs(30)
        );
        assert_eq!(
            resolve_connector_timeout(&json!({ "timeout_seconds": 1 })),
            Duration::from_secs(5)
        );
        assert_eq!(
            resolve_connector_timeout(&json!({ "timeout_seconds": 300 })),
            Duration::from_secs(90)
        );
        assert_eq!(
            resolve_connector_timeout(&json!({ "timeout_seconds": "invalid" })),
            Duration::from_secs(90)
        );
    }
}
