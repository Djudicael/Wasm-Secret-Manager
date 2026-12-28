//! Enterprise governance endpoints:
//! - Organization guardrails, quotas & lifecycle (`PATCH /v1/organizations/{org}`)
//! - KEK rotation & DEK envelope re-wrap (`POST /v1/organizations/{org}/keys/rotate`)
//! - Rotation job orchestration (`GET .../rotation-jobs`, `POST .../rotation-jobs/{job}/advance`)
//! - Two-person approval workflows (`GET/POST .../approvals`, `POST .../approve`, `POST .../reject`)
//! - Signed audit checkpoints & SIEM export (`POST .../audit-events/checkpoint`, `GET .../audit-events/export`)

use crate::auth::{AuthenticatedCaller, authorize_in_org, record_audit};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;
use sm_core::*;
use sm_crypto::{
    EncryptedEnvelope, EnvelopeAad, SecretBytes, compute_keyed_mac, encrypt_secret, rewrap_envelope,
};
use sm_repository::{AuditRepo, GovernanceRepo, OrgRepo, SecretRepo, with_tenant_tx};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/organizations/{org}", patch(update_organization))
        .route(
            "/v1/organizations/{org}/keys/rotate",
            post(rotate_tenant_kek),
        )
        .route(
            "/v1/organizations/{org}/rotation-jobs",
            get(list_rotation_jobs),
        )
        .route(
            "/v1/organizations/{org}/rotation-jobs/{job}/advance",
            post(advance_rotation_job),
        )
        .route(
            "/v1/organizations/{org}/approvals",
            get(list_approvals).post(create_approval),
        )
        .route(
            "/v1/organizations/{org}/approvals/{approval}/approve",
            post(approve_request),
        )
        .route(
            "/v1/organizations/{org}/approvals/{approval}/reject",
            post(reject_request),
        )
        .route(
            "/v1/organizations/{org}/audit-events/checkpoint",
            post(create_audit_checkpoint),
        )
        .route(
            "/v1/organizations/{org}/audit-events/checkpoints",
            get(list_audit_checkpoints),
        )
        .route(
            "/v1/organizations/{org}/audit-events/export",
            get(export_audit_siem),
        )
}

#[derive(Deserialize)]
struct UpdateOrgRequest {
    display_name: Option<String>,
    status: Option<OrgStatus>,
    allow_raw_payload_access: Option<bool>,
    max_payload_bytes: Option<i32>,
    max_lease_ttl_seconds: Option<i32>,
    max_secrets: Option<i32>,
    max_active_leases: Option<i32>,
}

#[derive(Deserialize)]
struct AdvanceRotationRequest {
    /// Optional explicit new payload; if omitted, generates a fresh 32-byte CSPRNG credential.
    new_payload_base64: Option<String>,
}

#[derive(Deserialize)]
struct CreateApprovalRequest {
    action: String,
    resource_id: String,
    version_id: Option<Uuid>,
    #[serde(default)]
    reason: String,
    #[serde(default = "default_approval_ttl")]
    ttl_seconds: i64,
}

fn default_approval_ttl() -> i64 {
    3600
}

async fn update_organization(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<UpdateOrgRequest>,
) -> Result<Json<Organization>, ApiError> {
    if let Some(bytes) = req.max_payload_bytes
        && !(1..=1_048_576).contains(&bytes)
    {
        return Err(SmError::InvalidInput("max_payload_bytes must be 1..=1048576".into()).into());
    }
    if let Some(ttl) = req.max_lease_ttl_seconds
        && !(30..=86_400).contains(&ttl)
    {
        return Err(
            SmError::InvalidInput("max_lease_ttl_seconds must be 30..=86400".into()).into(),
        );
    }
    if let Some(ms) = req.max_secrets
        && ms <= 0
    {
        return Err(SmError::InvalidInput("max_secrets must be > 0".into()).into());
    }
    if let Some(ml) = req.max_active_leases
        && ml <= 0
    {
        return Err(SmError::InvalidInput("max_active_leases must be > 0".into()).into());
    }

    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let updated = with_tenant_tx!(conn, org_id, {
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
        OrgRepo
            .update_organization(
                &mut conn,
                org_id,
                req.display_name.as_deref(),
                req.status,
                req.allow_raw_payload_access,
                req.max_payload_bytes,
                req.max_lease_ttl_seconds,
                req.max_secrets,
                req.max_active_leases,
            )
            .await
    })?;
    Ok(Json(updated))
}

/// Rotate the tenant's active KEK version and re-wrap all non-destroyed DEK envelopes (`Section 6.3`).
async fn rotate_tenant_kek(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    // Phase 1: Authorize & fetch all non-destroyed envelopes
    let (principal_id, policy_rev, key_ref, envelopes) = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::KeyRotate,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let key_ref = OrgRepo
            .ensure_active_key_ref(
                &mut conn,
                org_id,
                state.kms.provider_id(),
                &format!("tenant-kek-{org_id}"),
                "v1",
            )
            .await?;
        let envelopes = SecretRepo
            .list_envelopes_for_rewrap(&mut conn, org_id)
            .await?;
        Ok((
            ctx.principal.principal_id,
            ctx.capability.policy_revision(),
            key_ref,
            envelopes,
        ))
    })?;

    // Phase 2: Re-wrap DEKs via KMS outside open DB transaction
    let mut rewrapped_items = Vec::with_capacity(envelopes.len());
    let mut new_kek_version = key_ref.active_key_version.clone();
    for (secret_id, version_id, payload_type, raw_bytes) in envelopes {
        let env = EncryptedEnvelope::from_bytes(&raw_bytes)?;
        let aad = EnvelopeAad::new(org_id, secret_id, version_id, &payload_type);
        let new_env =
            rewrap_envelope(state.kms.as_ref(), &key_ref.key_reference, &aad, &env).await?;
        new_kek_version = new_env.kek_version.clone();
        let encoded = new_env.to_bytes()?;
        rewrapped_items.push((secret_id, version_id, encoded, new_env.kek_version));
    }

    let rewrapped_count = rewrapped_items.len();

    // Phase 3: Persist updated envelopes and KEK version atomically
    let rotated_ref = with_tenant_tx!(conn, org_id, {
        for (secret_id, version_id, encoded, ver) in rewrapped_items {
            SecretRepo
                .update_version_envelope(&mut conn, org_id, secret_id, version_id, &encoded, &ver)
                .await?;
        }
        let updated_ref = OrgRepo
            .rotate_tenant_key_ref(&mut conn, org_id, &new_kek_version)
            .await?;
        record_audit(
            &mut conn,
            Some(org_id),
            &principal_id.to_string(),
            &caller.identity.subject,
            caller.identity.run_id,
            &caller.request_id,
            Permission::KeyRotate.as_str(),
            Some(updated_ref.key_reference.clone()),
            None,
            policy_rev,
            AuditDecision::Allow,
            AuditPhase::Completed,
            "rotated",
            "kek_rewrap_completed",
        )
        .await?;
        Ok(updated_ref)
    })?;

    Ok(Json(json!({
        "status": "rotated",
        "key_reference": rotated_ref.key_reference,
        "active_key_version": rotated_ref.active_key_version,
        "rewrapped_versions": rewrapped_count,
    })))
}

async fn list_rotation_jobs(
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
        SecretRepo.list_rotation_jobs(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

/// Execute a scheduled rotation job: generate/encrypt a new version, promote `current` alias,
/// and transition the job to `completed` (`Section 10.2`).
async fn advance_rotation_job(
    State(state): State<AppState>,
    Path((org, job)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    body: Option<Json<AdvanceRotationRequest>>,
) -> Result<Json<RotationJob>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let job_id = RotationJobId::from_uuid(job);

    let new_plaintext = if let Some(b64) = body.and_then(|b| b.0.new_payload_base64) {
        let bytes = BASE64
            .decode(b64.trim())
            .map_err(|_| SmError::InvalidInput("invalid new_payload_base64".into()))?;
        SecretBytes::new(bytes)
    } else {
        let mut rand_bytes = [0u8; 32];
        getrandom::fill(&mut rand_bytes)
            .map_err(|e| SmError::CryptoIntegrity(format!("CSPRNG error: {e}")))?;
        SecretBytes::new(hex::encode(rand_bytes).into_bytes())
    };
    let payload_size = i32::try_from(new_plaintext.len())
        .map_err(|_| SmError::InvalidInput("rotated payload too large".into()))?;

    let mut conn = state.connect().await?;
    let new_version_id = VersionId::new();

    let completed = with_tenant_tx!(conn, org_id, {
        let existing = SecretRepo
            .find_rotation_job(&mut conn, org_id, job_id)
            .await?
            .ok_or_else(|| SmError::NotFound("rotation job not found".into()))?;
        if existing.state == "completed" {
            return Ok(existing);
        }

        let sec = SecretRepo
            .find_secret(&mut conn, org_id, existing.secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;

        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretRotate,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(sec.secret_id),
            Some(new_version_id),
            None,
            None,
        )
        .await?;

        let key_ref = OrgRepo
            .ensure_active_key_ref(
                &mut conn,
                org_id,
                state.kms.provider_id(),
                &format!("tenant-kek-{org_id}"),
                "v1",
            )
            .await?;

        let aad = EnvelopeAad::new(org_id, sec.secret_id, new_version_id, &sec.payload_type);
        let envelope = encrypt_secret(
            state.kms.as_ref(),
            &key_ref.key_reference,
            &aad,
            &new_plaintext,
        )
        .await?;
        let encoded = envelope.to_bytes()?;
        let version_number = SecretRepo
            .allocate_version_number(&mut conn, org_id, sec.secret_id)
            .await?;

        SecretRepo
            .insert_version(
                &mut conn,
                org_id,
                sec.secret_id,
                new_version_id,
                version_number,
                &encoded,
                &envelope.kek_provider_id,
                &envelope.kek_reference,
                &envelope.kek_version,
                payload_size,
                ctx.principal.principal_id,
            )
            .await?;

        SecretRepo
            .upsert_alias(
                &mut conn,
                org_id,
                sec.secret_id,
                "current",
                new_version_id,
                None,
            )
            .await?;

        SecretRepo
            .update_rotation_job(&mut conn, org_id, job_id, "completed", Some(new_version_id))
            .await
    })?;

    Ok(Json(completed))
}

async fn list_approvals(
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
        GovernanceRepo.list_approvals(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn create_approval(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateApprovalRequest>,
) -> Result<(StatusCode, Json<ApprovalRequest>), ApiError> {
    if req.action.trim().is_empty() || req.resource_id.trim().is_empty() {
        return Err(SmError::InvalidInput("action and resource_id are required".into()).into());
    }
    let ttl = req.ttl_seconds.clamp(60, 86_400);
    let expires_at = Timestamp::from_second(Timestamp::now().as_second() + ttl)
        .map_err(|_| SmError::InvalidInput("invalid approval TTL".into()))?;
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    let approval = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretMetadataRead,
            None,
            None,
            None,
            req.version_id.map(VersionId::from_uuid),
            None,
            None,
        )
        .await?;
        GovernanceRepo
            .create_approval(
                &mut conn,
                org_id,
                ctx.principal.principal_id,
                req.action.trim(),
                req.resource_id.trim(),
                req.version_id.map(VersionId::from_uuid),
                ctx.capability.policy_revision(),
                req.reason.trim(),
                expires_at,
            )
            .await
    })?;

    Ok((StatusCode::CREATED, Json(approval)))
}

async fn approve_request(
    State(state): State<AppState>,
    Path((org, approval)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<ApprovalRequest>, ApiError> {
    decide_approval_handler(state, org, approval, caller, true).await
}

async fn reject_request(
    State(state): State<AppState>,
    Path((org, approval)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<ApprovalRequest>, ApiError> {
    decide_approval_handler(state, org, approval, caller, false).await
}

async fn decide_approval_handler(
    state: AppState,
    org: Uuid,
    approval: Uuid,
    caller: AuthenticatedCaller,
    approve: bool,
) -> Result<Json<ApprovalRequest>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let approval_id = ApprovalId::from_uuid(approval);
    let mut conn = state.connect().await?;

    let decided = with_tenant_tx!(conn, org_id, {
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
        GovernanceRepo
            .decide_approval(
                &mut conn,
                org_id,
                approval_id,
                ctx.principal.principal_id,
                approve,
            )
            .await
    })?;

    Ok(Json(decided))
}

async fn create_audit_checkpoint(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
) -> Result<(StatusCode, Json<AuditCheckpoint>), ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    let checkpoint = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::AuditExport,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let events = AuditRepo
            .list_events_chronological(&mut conn, org_id, 10_000)
            .await?;
        let latest_hash = events
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| "genesis".to_string());
        let event_count = i64::try_from(events.len()).unwrap_or(0);
        let signing_key = state
            .config
            .dev_kms_key_hex
            .as_deref()
            .unwrap_or("sm-audit-checkpoint-key");
        let sig_payload = format!("{org_id}|{event_count}|{latest_hash}");
        let signature = compute_keyed_mac(
            signing_key.as_bytes(),
            "sm-checkpoint-v1",
            sig_payload.as_bytes(),
        );
        GovernanceRepo
            .create_checkpoint(
                &mut conn,
                org_id,
                event_count,
                &latest_hash,
                &signature,
                ctx.principal.principal_id,
            )
            .await
    })?;

    Ok((StatusCode::CREATED, Json(checkpoint)))
}

async fn list_audit_checkpoints(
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
        GovernanceRepo.list_checkpoints(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

/// Export tenant-scoped SIEM JSON bundle with signed checkpoint metadata (`audit.export`).
async fn export_audit_siem(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;

    let bundle = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::AuditExport,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let events = AuditRepo
            .list_events_chronological(&mut conn, org_id, 500)
            .await?;
        let checkpoints = GovernanceRepo.list_checkpoints(&mut conn, org_id).await?;
        Ok(json!({
            "schema": "sm-siem-export/v1",
            "organization_id": org_id,
            "exported_at": Timestamp::now(),
            "event_count": events.len(),
            "latest_checkpoint": checkpoints.first(),
            "events": events,
        }))
    })?;

    Ok(Json(bundle))
}
