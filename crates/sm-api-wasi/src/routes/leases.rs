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
use sm_repository::{Connection, LeaseRepo, OrgRepo, with_tenant_tx};
use uuid::Uuid;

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
    let (principal_id, engine, engine_role, expires_at, max_expires_at) =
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

            Ok((
                ctx.principal.principal_id,
                engine,
                engine_role,
                expires_at,
                max_expires_at,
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
