//! Tenant-scoped audit query and system lock/seal control endpoints.

use crate::auth::{AuthenticatedCaller, authorize_in_org, record_audit};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sm_core::*;
use sm_repository::{AuditRepo, SystemRepo, with_tenant_tx};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/organizations/{org}/audit-events",
            get(list_audit_events),
        )
        .route(
            "/v1/organizations/{org}/audit-events/verify",
            get(verify_audit_chain),
        )
        .route(
            "/v1/organizations/{org}/metrics",
            get(get_organization_metrics),
        )
        .route("/v1/system/seal", get(get_seal_status))
        .route("/v1/system/quorum", get(get_quorum_status))
        .route("/v1/organizations/{org}/system/lock", post(lock_system))
        .route("/v1/organizations/{org}/system/unseal", post(unseal_system))
        .route(
            "/v1/organizations/{org}/system/quorum/init",
            post(init_quorum_kms),
        )
        .route(
            "/v1/organizations/{org}/system/quorum/unseal",
            post(submit_quorum_share),
        )
        .route(
            "/v1/organizations/{org}/system/quorum/seal",
            post(seal_quorum_kms),
        )
}

#[derive(Deserialize)]
struct AuditQuery {
    action: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Deserialize)]
struct MetricsQuery {
    window_hours: Option<i32>,
}

#[derive(Deserialize)]
struct SealChangeRequest {
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct QuorumInitRequest {
    threshold: u8,
    total_shares: u8,
}

#[derive(Deserialize)]
struct QuorumShareRequest {
    share: String,
}

async fn list_audit_events(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(q): Query<AuditQuery>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let limit = q.limit.unwrap_or(50).clamp(1, 100);
    let offset = q.offset.unwrap_or(0).max(0);
    let mut conn = state.connect().await?;

    let (items, total) = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::AuditRead,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        AuditRepo
            .list_events(&mut conn, org_id, q.action.as_deref(), limit, offset)
            .await
    })?;

    Ok(Json(json!({ "items": items, "total": total })))
}

async fn verify_audit_chain(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    let events = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::AuditRead,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        AuditRepo
            .list_events_chronological(&mut conn, org_id, 500)
            .await
    })?;

    let mut valid = true;
    let mut expected_prev = "genesis".to_string();
    let mut broken_at: Option<String> = None;
    for ev in &events {
        if ev.event_hash.is_empty() || ev.prev_hash != expected_prev {
            valid = false;
            broken_at = Some(ev.event_id.to_string());
            break;
        }
        expected_prev = ev.event_hash.clone();
    }

    Ok(Json(json!({
        "valid": valid,
        "checked_events": events.len(),
        "latest_hash": events.last().map(|e| e.event_hash.as_str()).unwrap_or("genesis"),
        "broken_at": broken_at,
    })))
}

async fn get_organization_metrics(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(q): Query<MetricsQuery>,
    caller: AuthenticatedCaller,
) -> Result<Json<OrgMetricsSummary>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let window_hours = q.window_hours.unwrap_or(24).clamp(1, 720);
    let mut conn = state.connect().await?;

    let summary = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::AuditRead,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        AuditRepo
            .summarize_org_metrics(&mut conn, org_id, window_hours)
            .await
    })?;

    Ok(Json(summary))
}

async fn get_seal_status(
    State(state): State<AppState>,
    _caller: AuthenticatedCaller,
) -> Result<Json<SystemSealStatus>, ApiError> {
    let mut conn = state.connect().await?;
    let status = SystemRepo.get_seal_status(&mut conn).await?;
    Ok(Json(status))
}

async fn lock_system(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<SealChangeRequest>,
) -> Result<Json<SystemSealStatus>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let reason = if req.reason.trim().is_empty() {
        "operator emergency lock"
    } else {
        req.reason.trim()
    };

    let status = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::KeySeal,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let status = SystemRepo
            .set_seal_state(
                &mut conn,
                SealState::Locked,
                reason,
                &ctx.principal.principal_id.to_string(),
            )
            .await?;
        record_audit(
            &mut conn,
            Some(org_id),
            &ctx.principal.principal_id.to_string(),
            &caller.identity.subject,
            None,
            &caller.request_id,
            "key.seal.lock",
            None,
            None,
            ctx.capability.policy_revision(),
            AuditDecision::Allow,
            AuditPhase::Completed,
            "locked",
            "operator_lock",
        )
        .await?;
        Ok(status)
    })?;

    Ok(Json(status))
}

async fn unseal_system(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<SealChangeRequest>,
) -> Result<Json<SystemSealStatus>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let reason = if req.reason.trim().is_empty() {
        "operator unseal"
    } else {
        req.reason.trim()
    };

    // Verify KMS health before unsealing
    state.kms.health_check().await?;

    let status = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::KeySeal,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let status = SystemRepo
            .set_seal_state(
                &mut conn,
                SealState::Ready,
                reason,
                &ctx.principal.principal_id.to_string(),
            )
            .await?;
        record_audit(
            &mut conn,
            Some(org_id),
            &ctx.principal.principal_id.to_string(),
            &caller.identity.subject,
            None,
            &caller.request_id,
            "key.seal.unseal",
            None,
            None,
            ctx.capability.policy_revision(),
            AuditDecision::Allow,
            AuditPhase::Completed,
            "ready",
            "operator_unseal",
        )
        .await?;
        Ok(status)
    })?;

    Ok(Json(status))
}

async fn get_quorum_status(
    State(state): State<AppState>,
    _caller: AuthenticatedCaller,
) -> Result<Json<sm_crypto::QuorumUnsealStatus>, ApiError> {
    let q = state
        .quorum_kms
        .as_ref()
        .ok_or_else(|| SmError::InvalidInput("quorum-unseal KMS provider is not enabled".into()))?;
    Ok(Json(q.status()))
}

async fn init_quorum_kms(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<QuorumInitRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let q = state
        .quorum_kms
        .as_ref()
        .ok_or_else(|| SmError::InvalidInput("quorum-unseal KMS provider is not enabled".into()))?;
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::KeySeal,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        record_audit(
            &mut conn,
            Some(org_id),
            &ctx.principal.principal_id.to_string(),
            &caller.identity.subject,
            None,
            &caller.request_id,
            "key.quorum.init",
            None,
            None,
            ctx.capability.policy_revision(),
            AuditDecision::Allow,
            AuditPhase::Completed,
            "initialized",
            "quorum_init",
        )
        .await
    })?;

    let (shares, key_fingerprint) = q.initialize_quorum(req.threshold, req.total_shares)?;
    Ok(Json(json!({
        "shares": shares,
        "key_fingerprint": key_fingerprint,
        "status": q.status(),
    })))
}

async fn submit_quorum_share(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<QuorumShareRequest>,
) -> Result<Json<sm_crypto::QuorumUnsealStatus>, ApiError> {
    let q = state
        .quorum_kms
        .as_ref()
        .ok_or_else(|| SmError::InvalidInput("quorum-unseal KMS provider is not enabled".into()))?;
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::KeySeal,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        record_audit(
            &mut conn,
            Some(org_id),
            &ctx.principal.principal_id.to_string(),
            &caller.identity.subject,
            None,
            &caller.request_id,
            "key.quorum.share",
            None,
            None,
            ctx.capability.policy_revision(),
            AuditDecision::Allow,
            AuditPhase::Completed,
            "submitted",
            "quorum_share",
        )
        .await
    })?;

    let status = q.submit_share(&req.share)?;
    Ok(Json(status))
}

async fn seal_quorum_kms(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
) -> Result<Json<sm_crypto::QuorumUnsealStatus>, ApiError> {
    let q = state
        .quorum_kms
        .as_ref()
        .ok_or_else(|| SmError::InvalidInput("quorum-unseal KMS provider is not enabled".into()))?;
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::KeySeal,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        record_audit(
            &mut conn,
            Some(org_id),
            &ctx.principal.principal_id.to_string(),
            &caller.identity.subject,
            None,
            &caller.request_id,
            "key.quorum.seal",
            None,
            None,
            ctx.capability.policy_revision(),
            AuditDecision::Allow,
            AuditPhase::Completed,
            "sealed",
            "quorum_seal",
        )
        .await
    })?;

    Ok(Json(q.seal()))
}
