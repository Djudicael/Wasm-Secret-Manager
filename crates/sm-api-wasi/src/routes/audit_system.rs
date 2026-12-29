//! Tenant-scoped audit query and system lock/seal control endpoints.

use crate::auth::{AuthenticatedCaller, authorize_in_org, canonical_audit_payload, record_audit};
use crate::error::ApiError;
use crate::observability::{deliver_signed_webhook, validate_webhook_url};
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use sm_core::validation::validate_slug;
use sm_core::*;
use sm_crypto::compute_audit_hash;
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
        .route(
            "/v1/organizations/{org}/webhooks",
            get(list_webhooks).post(create_webhook),
        )
        .route(
            "/v1/organizations/{org}/webhooks/{webhook}",
            delete(delete_webhook),
        )
        .route(
            "/v1/organizations/{org}/webhooks/{webhook}/test",
            post(test_webhook),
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
    decision: Option<String>,
    actor_id: Option<String>,
    trace_id: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Deserialize)]
struct MetricsQuery {
    window_hours: Option<i32>,
}

#[derive(Deserialize)]
struct CreateWebhookRequest {
    name: String,
    endpoint_url: String,
    #[serde(default)]
    event_patterns: Vec<String>,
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
        let action_f = q.action.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let decision_f = q
            .decision
            .as_deref()
            .map(str::trim)
            .filter(|s| matches!(*s, "allow" | "deny"));
        let actor_f = q
            .actor_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let trace_f = q
            .trace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        AuditRepo
            .list_events(
                &mut conn, org_id, action_f, decision_f, actor_f, trace_f, limit, offset,
            )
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
    let mut broken_reason: Option<&'static str> = None;
    for ev in &events {
        if ev.event_hash.is_empty() || ev.prev_hash != expected_prev {
            valid = false;
            broken_at = Some(ev.event_id.to_string());
            broken_reason = Some("prev_hash_mismatch");
            break;
        }
        if ev.schema_version >= 2 {
            let recomputed = compute_audit_hash(&ev.prev_hash, &canonical_audit_payload(ev));
            if recomputed != ev.event_hash {
                valid = false;
                broken_at = Some(ev.event_id.to_string());
                broken_reason = Some("payload_hash_tampered");
                break;
            }
        }
        expected_prev = ev.event_hash.clone();
    }

    Ok(Json(json!({
        "valid": valid,
        "checked_events": events.len(),
        "cryptographic_recomputation": true,
        "latest_hash": events.last().map(|e| e.event_hash.as_str()).unwrap_or("genesis"),
        "broken_at": broken_at,
        "broken_reason": broken_reason,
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

async fn list_webhooks(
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
            Permission::AuditRead,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        AuditRepo.list_webhooks(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn create_webhook(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    validate_slug(&req.name, "name")?;
    let endpoint_url = validate_webhook_url(&req.endpoint_url)?;
    let patterns = if req.event_patterns.is_empty() {
        vec![
            "deny".to_string(),
            "secret.payload.access".to_string(),
            "key.seal.*".to_string(),
        ]
    } else {
        req.event_patterns
    };

    let mut raw_secret = [0u8; 32];
    getrandom::fill(&mut raw_secret)
        .map_err(|e| SmError::CryptoIntegrity(format!("CSPRNG error: {e}")))?;
    let signing_secret = format!("whsec_{}", hex::encode(raw_secret));

    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let sub = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::PolicyManage,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        AuditRepo
            .create_webhook(
                &mut conn,
                org_id,
                &req.name,
                &endpoint_url,
                &patterns,
                &signing_secret,
                ctx.principal.principal_id,
            )
            .await
    })?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "webhook": sub,
            "signing_secret": signing_secret,
        })),
    ))
}

async fn delete_webhook(
    State(state): State<AppState>,
    Path((org, webhook)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<StatusCode, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let webhook_id = WebhookId::from_uuid(webhook);
    let mut conn = state.connect().await?;
    let deleted = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::PolicyManage,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        AuditRepo
            .delete_webhook(&mut conn, org_id, webhook_id)
            .await
    })?;
    if !deleted {
        return Err(SmError::NotFound("webhook subscription not found".into()).into());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn test_webhook(
    State(state): State<AppState>,
    Path((org, webhook)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let webhook_id = WebhookId::from_uuid(webhook);
    let mut conn = state.connect().await?;
    let (sub, secret) = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::PolicyManage,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        AuditRepo
            .find_webhook_with_secret(&mut conn, org_id, webhook_id)
            .await?
            .ok_or_else(|| SmError::NotFound("webhook subscription not found".into()))
    })?;

    let synthetic = AuditEvent {
        event_id: AuditEventId::new(),
        schema_version: 2,
        occurred_at: Timestamp::now(),
        organization_id: Some(org_id),
        subject_id: caller.identity.subject.clone(),
        actor_id: caller
            .identity
            .actor_subject
            .clone()
            .unwrap_or_else(|| caller.identity.subject.clone()),
        run_id: caller.identity.run_id,
        request_id: caller.request_id.clone(),
        action: "webhook.test".into(),
        resource_id: Some(webhook_id.to_string()),
        version_id: None,
        policy_revision: 0,
        decision: AuditDecision::Allow,
        phase: AuditPhase::Completed,
        outcome: "test_alert".into(),
        reason_code: "operator_webhook_test".into(),
        client_ip: caller.client_ip.clone(),
        mtls_thumbprint: caller.identity.cnf_x5t_s256.clone(),
        trace_id: caller.trace_id.clone(),
        prev_hash: "test".into(),
        event_hash: "test".into(),
    };
    deliver_signed_webhook(&sub.endpoint_url, &secret, &synthetic).await;
    Ok(Json(json!({
        "dispatched": true,
        "webhook_id": webhook_id,
        "event_id": synthetic.event_id,
    })))
}
