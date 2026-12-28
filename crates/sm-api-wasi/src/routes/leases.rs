//! Dynamic credential engine configuration, roles, and durable lease lifecycle endpoints.
//!
//! Includes a real `postgres_readonly` dynamic credential engine over `wasi-pg-client`
//! (works identically on `wasm32-wasip3` and native) that provisions and revokes temporary
//! PostgreSQL read-only roles with bounded `VALID UNTIL` expiry and active-session termination.

use crate::auth::{AuthenticatedCaller, authorize_in_org};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use sm_core::validation::validate_slug;
use sm_core::*;
use sm_crypto::{EncryptedEnvelope, EnvelopeAad, decrypt_secret};
use sm_repository::{Connection, LeaseRepo, OrgRepo, SecretRepo, with_tenant_tx};
use std::time::Duration;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/organizations/{org}/engines",
            get(list_engines).post(create_engine),
        )
        .route("/v1/organizations/{org}/engine-roles", get(list_roles))
        .route(
            "/v1/organizations/{org}/engines/{engine}/roles",
            post(create_role),
        )
        .route("/v1/organizations/{org}/leases", get(list_leases))
        .route(
            "/v1/organizations/{org}/leases/reconcile",
            post(reconcile_expired_leases),
        )
        .route(
            "/v1/organizations/{org}/engine-roles/{role}/leases",
            post(issue_lease),
        )
        .route(
            "/v1/organizations/{org}/leases/{lease}/renew",
            post(renew_lease),
        )
        .route(
            "/v1/organizations/{org}/leases/{lease}/revoke",
            post(revoke_lease),
        )
}

#[derive(Deserialize)]
struct CreateEngineRequest {
    name: String,
    engine_type: EngineType,
    credential_secret_id: Option<Uuid>,
    #[serde(default)]
    config_metadata: serde_json::Value,
    #[serde(default)]
    allowed_destinations: Vec<String>,
}

#[derive(Deserialize)]
struct CreateRoleRequest {
    name: String,
    #[serde(default)]
    allowed_operations: Vec<String>,
    #[serde(default = "default_ttl")]
    default_ttl_seconds: i32,
    #[serde(default = "default_max_ttl")]
    max_ttl_seconds: i32,
    #[serde(default = "default_true")]
    renewable: bool,
}

fn default_ttl() -> i32 {
    300
}
fn default_max_ttl() -> i32 {
    3600
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct IssueLeaseRequest {
    ttl_seconds: Option<i32>,
}

#[derive(Deserialize)]
struct RenewLeaseRequest {
    increment_seconds: Option<i32>,
}

async fn list_engines(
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
            Permission::SecretList,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        LeaseRepo.list_engines(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn list_roles(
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
            Permission::SecretList,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        LeaseRepo.list_roles(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

/// Reconcile and clean up expired active leases (e.g. drop orphaned PostgreSQL roles).
async fn reconcile_expired_leases(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    let expired: Vec<(Lease, Option<EngineConfig>)> = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::LeaseRevoke,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let leases = LeaseRepo
            .list_expired_active_leases(&mut conn, org_id)
            .await?;
        let mut out = Vec::with_capacity(leases.len());
        for lease in leases {
            let eng = if let Some(role) = LeaseRepo
                .find_role(&mut conn, org_id, lease.role_id)
                .await?
            {
                LeaseRepo
                    .find_engine(&mut conn, org_id, role.engine_id)
                    .await?
            } else {
                None
            };
            out.push((lease, eng));
        }
        Ok(out)
    })?;

    let mut reconciled = 0u64;
    let mut failed = 0u64;
    for (lease, eng_opt) in expired {
        let mut external_ok = true;
        if let Some(eng) = eng_opt
            && eng.engine_type == EngineType::PostgresReadonly
            && let Some(db_url) = eng
                .config_metadata
                .get("database_url")
                .and_then(|v| v.as_str())
            && revoke_pg_readonly_role(db_url, &lease.provider_resource_ref)
                .await
                .is_err()
        {
            external_ok = false;
        }
        if external_ok {
            if with_tenant_tx!(conn, org_id, {
                LeaseRepo
                    .revoke_lease(&mut conn, org_id, lease.lease_id)
                    .await
            })
            .is_ok()
            {
                reconciled += 1;
            } else {
                failed += 1;
            }
        } else {
            failed += 1;
        }
    }

    Ok(Json(json!({
        "reconciled": reconciled,
        "failed": failed,
    })))
}

async fn create_engine(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateEngineRequest>,
) -> Result<(StatusCode, Json<EngineConfig>), ApiError> {
    validate_slug(&req.name, "name")?;
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let metadata = if req.config_metadata.is_null() {
        json!({})
    } else {
        req.config_metadata
    };
    let engine = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::EngineConfigure,
            None,
            None,
            req.credential_secret_id.map(SecretId::from_uuid),
            None,
            None,
            None,
        )
        .await?;
        LeaseRepo
            .create_engine(
                &mut conn,
                org_id,
                &req.name,
                req.engine_type,
                req.credential_secret_id.map(SecretId::from_uuid),
                &metadata,
                &req.allowed_destinations,
            )
            .await
    })?;
    Ok((StatusCode::CREATED, Json(engine)))
}

async fn create_role(
    State(state): State<AppState>,
    Path((org, engine)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateRoleRequest>,
) -> Result<(StatusCode, Json<EngineRole>), ApiError> {
    validate_slug(&req.name, "name")?;
    if req.default_ttl_seconds <= 0 || req.max_ttl_seconds < req.default_ttl_seconds {
        return Err(SmError::InvalidInput("invalid TTL bounds".into()).into());
    }
    let org_id = OrganizationId::from_uuid(org);
    let engine_id = EngineId::from_uuid(engine);
    let mut conn = state.connect().await?;
    let role = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::RoleManage,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        LeaseRepo
            .create_role(
                &mut conn,
                org_id,
                engine_id,
                &req.name,
                &req.allowed_operations,
                req.default_ttl_seconds,
                req.max_ttl_seconds,
                req.renewable,
            )
            .await
    })?;
    Ok((StatusCode::CREATED, Json(role)))
}

async fn list_leases(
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
            Permission::SecretList,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        LeaseRepo.list_leases(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

/// Generate a safe strictly-alphanumeric PostgreSQL temporary role name (`sm_ro_<12hex>`)
/// and a 32-byte CSPRNG hex password.
fn generate_pg_readonly_creds() -> Result<(String, String), SmError> {
    let mut id_bytes = [0u8; 6];
    let mut pw_bytes = [0u8; 24];
    getrandom::fill(&mut id_bytes)
        .map_err(|e| SmError::CryptoIntegrity(format!("CSPRNG error: {e}")))?;
    getrandom::fill(&mut pw_bytes)
        .map_err(|e| SmError::CryptoIntegrity(format!("CSPRNG error: {e}")))?;
    let username = format!("sm_ro_{}", hex::encode(id_bytes));
    let password = hex::encode(pw_bytes);
    Ok((username, password))
}

fn is_safe_generated_pg_role(name: &str) -> bool {
    name.starts_with("sm_ro_")
        && name.len() == 18
        && name[6..].bytes().all(|b| b.is_ascii_hexdigit())
}

async fn provision_pg_readonly_role(
    target_db_url: &str,
    expires_at: Timestamp,
) -> Result<(String, String), SmError> {
    let (username, password) = generate_pg_readonly_creds()?;
    let cfg = wasi_pg_client::Config::from_uri(target_db_url)
        .map_err(|_| SmError::InvalidInput("engine database_url is invalid".into()))?;
    let mut target_conn = Connection::connect(&cfg).await?;

    // Identifier and password are strictly generated hex strings — never user-supplied SQL
    let valid_until = expires_at.to_string();
    let ddl = format!(
        "CREATE ROLE {username} LOGIN PASSWORD '{password}' VALID UNTIL '{valid_until}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; \
         GRANT pg_read_all_data TO {username};"
    );
    target_conn.execute(&ddl).await.map_err(|e| {
        tracing::error!(error = %e, "postgres_readonly role provisioning failed");
        SmError::ProviderUncertain("failed to provision dynamic PostgreSQL role".into())
    })?;
    let _ = target_conn.close().await;
    Ok((username, password))
}

async fn revoke_pg_readonly_role(target_db_url: &str, username: &str) -> Result<(), SmError> {
    if !is_safe_generated_pg_role(username) {
        return Ok(());
    }
    let cfg = wasi_pg_client::Config::from_uri(target_db_url)
        .map_err(|_| SmError::InvalidInput("engine database_url is invalid".into()))?;
    let mut target_conn = Connection::connect(&cfg).await?;

    // Terminate any active sessions held by the temporary role before dropping it
    let _ = target_conn
        .query_params(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1",
            &[&username],
        )
        .await;

    let ddl = format!("REVOKE pg_read_all_data FROM {username}; DROP ROLE IF EXISTS {username};");
    target_conn.execute(&ddl).await.map_err(|e| {
        tracing::error!(error = %e, role = %username, "postgres_readonly role revocation failed");
        SmError::ProviderUncertain("failed to revoke dynamic PostgreSQL role".into())
    })?;
    let _ = target_conn.close().await;
    Ok(())
}

async fn issue_lease(
    State(state): State<AppState>,
    Path((org, role)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    body: Option<Json<IssueLeaseRequest>>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let role_id = RoleId::from_uuid(role);
    let requested_ttl = body.and_then(|b| b.ttl_seconds);
    let mut conn = state.connect().await?;

    // Step 1: Authorize and resolve role + engine config inside short DB tx
    let (principal_id, engine, engine_role, expires_at, max_expires_at, oauth_secret_bundle) =
        with_tenant_tx!(conn, org_id, {
            let ctx = authorize_in_org(
                &mut conn,
                &caller,
                org_id,
                Permission::LeaseIssue,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await?;

            // Enforce organization max_active_leases quota (`429 QuotaExceeded`)
            let active_leases = OrgRepo.count_active_leases(&mut conn, org_id).await?;
            if active_leases >= i64::from(ctx.organization.max_active_leases) {
                return Err(SmError::QuotaExceeded(
                    "organization max_active_leases quota exceeded".into(),
                ));
            }
            let engine_role = LeaseRepo
                .find_role(&mut conn, org_id, role_id)
                .await?
                .ok_or_else(|| SmError::NotFound("engine role not found".into()))?;
            let engine = LeaseRepo
                .find_engine(&mut conn, org_id, engine_role.engine_id)
                .await?
                .ok_or_else(|| SmError::NotFound("engine not found".into()))?;

            // Bound TTL by min(requested, role.max, org.max, run_grant remaining) (`[REQ LEASE-01]`)
            let now = Timestamp::now();
            let mut effective_ttl = requested_ttl
                .unwrap_or(engine_role.default_ttl_seconds)
                .clamp(1, engine_role.max_ttl_seconds)
                .min(ctx.organization.max_lease_ttl_seconds);
            let max_ttl = engine_role
                .max_ttl_seconds
                .min(ctx.organization.max_lease_ttl_seconds);

            if let Some(ref run) = ctx.run_grant {
                let run_remaining = (run.expires_at.as_second() - now.as_second()).max(1) as i32;
                effective_ttl = effective_ttl.min(run_remaining);
            }

            let expires_at = Timestamp::from_second(now.as_second() + i64::from(effective_ttl))
                .map_err(|_| SmError::InvalidInput("invalid expiry".into()))?;
            let max_expires_at = Timestamp::from_second(now.as_second() + i64::from(max_ttl))
                .map_err(|_| SmError::InvalidInput("invalid max expiry".into()))?;

            let oauth_secret_bundle = if engine.engine_type == EngineType::OauthClient
                && let Some(cred_secret_id) = engine.credential_secret_id
            {
                let secret = SecretRepo
                    .find_secret(&mut conn, org_id, cred_secret_id)
                    .await?
                    .ok_or_else(|| {
                        SmError::NotFound("engine credential secret not found".into())
                    })?;
                let active_vid = SecretRepo
                    .resolve_active_version_id(&mut conn, org_id, cred_secret_id)
                    .await?
                    .ok_or_else(|| {
                        SmError::PreconditionFailed(
                            "engine credential secret has no enabled version".into(),
                        )
                    })?;
                let (_meta, envelope_opt) = SecretRepo
                    .load_version_envelope(&mut conn, org_id, cred_secret_id, active_vid)
                    .await?
                    .ok_or_else(|| {
                        SmError::NotFound("engine credential version not found".into())
                    })?;
                let envelope_bytes = envelope_opt
                    .ok_or_else(|| SmError::CryptoIntegrity("missing envelope bytes".into()))?;
                let envelope = EncryptedEnvelope::from_bytes(&envelope_bytes)?;
                Some((
                    format!("tenant-kek-{org_id}"),
                    cred_secret_id,
                    active_vid,
                    secret.payload_type,
                    envelope,
                ))
            } else {
                None
            };

            Ok((
                ctx.principal.principal_id,
                engine,
                engine_role,
                expires_at,
                max_expires_at,
                oauth_secret_bundle,
            ))
        })?;

    // Step 2: Provision external dynamic credential OUTSIDE DB transaction
    let (provider_ref, issued_credentials) = if engine.engine_type == EngineType::PostgresReadonly
        && let Some(db_url) = engine
            .config_metadata
            .get("database_url")
            .and_then(|v| v.as_str())
    {
        let (username, password) = provision_pg_readonly_role(db_url, expires_at).await?;
        let creds = json!({
            "username": username,
            "password": password,
            "expires_at": expires_at,
        });
        (username, Some(creds))
    } else if engine.engine_type == EngineType::OauthClient {
        let token_endpoint = engine
            .config_metadata
            .get("token_endpoint")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                SmError::InvalidInput(
                    "oauth_client engine requires config_metadata.token_endpoint".into(),
                )
            })?;
        validate_oauth_endpoint(token_endpoint, &engine.allowed_destinations)?;

        let (mut client_id, mut client_secret) = if let Some((
            kek_ref,
            cred_secret_id,
            active_vid,
            payload_type,
            env,
        )) = oauth_secret_bundle
        {
            let aad = EnvelopeAad::new(org_id, cred_secret_id, active_vid, &payload_type);
            let plain = decrypt_secret(state.kms.as_ref(), &kek_ref, &aad, &env).await?;
            let parsed: serde_json::Value =
                serde_json::from_slice(plain.expose()).map_err(|_| {
                    SmError::InvalidInput("oauth_client credential secret must be JSON".into())
                })?;
            let cid = parsed
                .get("client_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    SmError::InvalidInput("missing client_id in credential secret".into())
                })?
                .to_string();
            let csec = parsed
                .get("client_secret")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    SmError::InvalidInput("missing client_secret in credential secret".into())
                })?
                .to_string();
            (cid, csec)
        } else {
            let cid = engine
                .config_metadata
                .get("client_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    SmError::InvalidInput(
                        "oauth_client requires credential_secret_id or config_metadata.client_id"
                            .into(),
                    )
                })?
                .to_string();
            let csec = engine
                .config_metadata
                .get("client_secret")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    SmError::InvalidInput("oauth_client requires credential_secret_id or config_metadata.client_secret".into())
                })?
                .to_string();
            (cid, csec)
        };

        let scope = engine
            .config_metadata
            .get("scope")
            .and_then(|v| v.as_str())
            .or_else(|| engine_role.allowed_operations.first().map(String::as_str));
        let audience = engine
            .config_metadata
            .get("audience")
            .and_then(|v| v.as_str());

        let token_res = provision_oauth2_client_credentials(
            token_endpoint,
            &client_id,
            &client_secret,
            scope,
            audience,
        )
        .await;
        client_id.zeroize();
        client_secret.zeroize();
        let creds = token_res?;
        (
            format!("oauth2-{}-{}", engine_role.name, Uuid::now_v7()),
            Some(creds),
        )
    } else {
        (
            format!("lease-{}-{}", engine_role.name, Uuid::now_v7()),
            None,
        )
    };

    // Step 3: Persist lease record
    let lease = with_tenant_tx!(conn, org_id, {
        LeaseRepo
            .create_lease(
                &mut conn,
                org_id,
                role_id,
                principal_id,
                caller.identity.actor_subject.as_deref(),
                caller.identity.run_id,
                &provider_ref,
                engine_role.renewable,
                expires_at,
                max_expires_at,
            )
            .await
    })?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "lease": lease,
            "credentials": issued_credentials,
        })),
    ))
}

async fn renew_lease(
    State(state): State<AppState>,
    Path((org, lease)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    body: Option<Json<RenewLeaseRequest>>,
) -> Result<Json<Lease>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let lease_id = LeaseId::from_uuid(lease);
    let inc = body
        .and_then(|b| b.increment_seconds)
        .unwrap_or(300)
        .clamp(30, 3600);
    let mut conn = state.connect().await?;

    let updated = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::LeaseRenew,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let capped = inc.min(ctx.organization.max_lease_ttl_seconds);
        let new_exp = Timestamp::from_second(Timestamp::now().as_second() + i64::from(capped))
            .map_err(|_| SmError::InvalidInput("invalid expiry".into()))?;
        LeaseRepo
            .renew_lease(&mut conn, org_id, lease_id, new_exp)
            .await
    })?;

    Ok(Json(updated))
}

async fn revoke_lease(
    State(state): State<AppState>,
    Path((org, lease)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<Lease>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let lease_id = LeaseId::from_uuid(lease);
    let mut conn = state.connect().await?;

    // Step 1: Authorize and load lease + engine metadata
    let (existing_lease, engine) = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::LeaseRevoke,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let existing = LeaseRepo
            .find_lease(&mut conn, org_id, lease_id)
            .await?
            .ok_or_else(|| SmError::NotFound("lease not found".into()))?;
        let role = LeaseRepo
            .find_role(&mut conn, org_id, existing.role_id)
            .await?
            .ok_or_else(|| SmError::NotFound("engine role not found".into()))?;
        let engine = LeaseRepo
            .find_engine(&mut conn, org_id, role.engine_id)
            .await?
            .ok_or_else(|| SmError::NotFound("engine not found".into()))?;
        Ok((existing, engine))
    })?;

    // Step 2: Revoke external dynamic PostgreSQL role OUTSIDE DB transaction
    if engine.engine_type == EngineType::PostgresReadonly
        && let Some(db_url) = engine
            .config_metadata
            .get("database_url")
            .and_then(|v| v.as_str())
    {
        revoke_pg_readonly_role(db_url, &existing_lease.provider_resource_ref).await?;
    }

    // Step 3: Mark lease revoked in DB
    let revoked = with_tenant_tx!(conn, org_id, {
        LeaseRepo.revoke_lease(&mut conn, org_id, lease_id).await
    })?;

    Ok(Json(revoked))
}

fn validate_oauth_endpoint(raw: &str, allowed_destinations: &[String]) -> Result<(), SmError> {
    let url = Url::parse(raw)
        .map_err(|_| SmError::InvalidInput("invalid oauth_client token_endpoint URL".into()))?;
    let loopback = url.host_str() == Some("localhost")
        || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    let mesh = url.host_str().is_some_and(|h| h.ends_with(".internal")) && url.port() == Some(9080);
    if !(url.scheme() == "https" || (url.scheme() == "http" && (loopback || mesh))) {
        return Err(SmError::InvalidInput(
            "oauth_client token_endpoint must use HTTPS (or loopback/mesh in dev)".into(),
        ));
    }
    if !allowed_destinations.is_empty() {
        let origin = url.origin().ascii_serialization();
        if !allowed_destinations
            .iter()
            .any(|d| d.trim().trim_end_matches('/') == origin)
        {
            return Err(SmError::Forbidden(
                "oauth_client token_endpoint is not in engine allowed_destinations".into(),
            ));
        }
    }
    Ok(())
}

async fn provision_oauth2_client_credentials(
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
    audience: Option<&str>,
) -> Result<serde_json::Value, SmError> {
    let mut form_pairs: Vec<(&str, &str)> = vec![
        ("grant_type", "client_credentials"),
        ("client_id", client_id),
        ("client_secret", client_secret),
    ];
    if let Some(s) = scope.filter(|s| !s.trim().is_empty()) {
        form_pairs.push(("scope", s));
    }
    if let Some(a) = audience.filter(|a| !a.trim().is_empty()) {
        form_pairs.push(("audience", a));
    }
    let body_str = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form_pairs)
        .finish();

    let raw = oauth_http_post(token_endpoint, body_str.into_bytes()).await?;
    let parsed: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| SmError::ProviderUncertain("invalid OAuth2 token response JSON".into()))?;
    let access_token = parsed
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SmError::ProviderUncertain("OAuth2 response missing access_token".into()))?;

    Ok(json!({
        "access_token": access_token,
        "token_type": parsed.get("token_type").and_then(|v| v.as_str()).unwrap_or("Bearer"),
        "expires_in": parsed.get("expires_in").and_then(|v| v.as_i64()),
        "scope": parsed.get("scope").and_then(|v| v.as_str()),
    }))
}

#[cfg(not(target_arch = "wasm32"))]
async fn oauth_http_post(url: &str, body: Vec<u8>) -> Result<Vec<u8>, SmError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SmError::Unavailable(format!("OAuth2 HTTP client error: {e}")))?;
    let resp = client
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|_| SmError::Unavailable("OAuth2 token endpoint unavailable".into()))?;
    if !resp.status().is_success() {
        return Err(SmError::ProviderUncertain(format!(
            "OAuth2 token endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|_| SmError::Unavailable("OAuth2 response read failed".into()))?;
    if bytes.len() > 65_536 {
        return Err(SmError::Unavailable("OAuth2 response too large".into()));
    }
    Ok(bytes.to_vec())
}

#[cfg(target_arch = "wasm32")]
async fn oauth_http_post(url: &str, body: Vec<u8>) -> Result<Vec<u8>, SmError> {
    let req = sm_wasi_http::Request::post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .body(sm_wasi_http::Body::from(body))
        .map_err(|e| SmError::Unavailable(format!("invalid OAuth2 request: {e}")))?;
    let resp = sm_wasi_http::send_with_timeout(req, Duration::from_secs(5))
        .await
        .map_err(|_| SmError::Unavailable("OAuth2 token endpoint unavailable".into()))?;
    if !resp.status().is_success() {
        return Err(SmError::ProviderUncertain(format!(
            "OAuth2 token endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    sm_wasi_http::read_body_limited(resp, 65_536, Duration::from_secs(5))
        .await
        .map(|b| b.to_vec())
        .map_err(|_| SmError::Unavailable("OAuth2 body read failed".into()))
}
