//! Versioned static secret lifecycle, envelope encryption, aliases, and rotation jobs.

use crate::auth::{AuthenticatedCaller, authorize_in_org, record_audit};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde::Deserialize;
use serde_json::json;
use sm_core::validation::{validate_alias_name, validate_secret_name};
use sm_core::*;
use sm_crypto::{
    EncryptedEnvelope, EnvelopeAad, SecretBytes, compute_keyed_mac, decrypt_secret, encrypt_secret,
};
use sm_repository::{IdempotencyRepo, OrgRepo, SecretRepo, with_tenant_tx};
use std::collections::BTreeMap;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/organizations/{org}/secrets", get(list_secrets))
        .route(
            "/v1/organizations/{org}/projects/{project}/environments/{env}/secrets",
            post(create_secret),
        )
        .route("/v1/organizations/{org}/secrets/{secret}", get(get_secret))
        .route(
            "/v1/organizations/{org}/secrets/{secret}/versions",
            post(add_version),
        )
        .route(
            "/v1/organizations/{org}/secrets/{secret}/versions/{version}",
            get(get_version),
        )
        .route(
            "/v1/organizations/{org}/secrets/{secret}/versions/{version}/access",
            post(access_version_payload),
        )
        .route(
            "/v1/organizations/{org}/secrets/{secret}/versions/{version}/disable",
            post(disable_version),
        )
        .route(
            "/v1/organizations/{org}/secrets/{secret}/versions/{version}/enable",
            post(enable_version),
        )
        .route(
            "/v1/organizations/{org}/secrets/{secret}/versions/{version}/destroy",
            post(destroy_version),
        )
        .route(
            "/v1/organizations/{org}/secrets/{secret}/aliases/{alias}",
            put(upsert_alias),
        )
        .route(
            "/v1/organizations/{org}/secrets/{secret}/rotate",
            post(start_rotation),
        )
}

#[derive(Deserialize)]
struct ListSecretsQuery {
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Deserialize)]
struct CreateSecretRequest {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "default_payload_type")]
    payload_type: String,
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

fn default_payload_type() -> String {
    "opaque".to_string()
}

#[derive(Deserialize)]
struct AddVersionRequest {
    /// Base64-encoded binary-safe secret payload.
    payload_base64: String,
}

#[derive(Deserialize)]
struct UpsertAliasRequest {
    version_id: Uuid,
    expected_revision: Option<i64>,
}

#[derive(Deserialize)]
struct DestroyRequest {
    #[serde(default)]
    immediate: bool,
}

async fn list_secrets(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(q): Query<ListSecretsQuery>,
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
            Permission::SecretList,
            q.project_id.map(ProjectId::from_uuid),
            q.environment_id.map(EnvironmentId::from_uuid),
            None,
            None,
            None,
            None,
        )
        .await?;
        SecretRepo
            .list_secrets(
                &mut conn,
                org_id,
                q.project_id.map(ProjectId::from_uuid),
                q.environment_id.map(EnvironmentId::from_uuid),
                limit,
                offset,
            )
            .await
    })?;

    Ok(Json(json!({ "items": items, "total": total })))
}

async fn create_secret(
    State(state): State<AppState>,
    Path((org, project, env)): Path<(Uuid, Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateSecretRequest>,
) -> Result<(StatusCode, Json<Secret>), ApiError> {
    validate_secret_name(&req.name)?;
    let org_id = OrganizationId::from_uuid(org);
    let project_id = ProjectId::from_uuid(project);
    let env_id = EnvironmentId::from_uuid(env);
    let mut conn = state.connect().await?;

    let secret = with_tenant_tx!(conn, org_id, {
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretCreate,
            Some(project_id),
            Some(env_id),
            None,
            None,
            None,
            None,
        )
        .await?;

        // Idempotency-Key deduplication (`[REQ DB-02]`)
        let idem_mac = compute_keyed_mac(
            org_id.as_uuid().as_bytes(),
            "secret.create",
            format!("{project_id}|{env_id}|{}|{}", req.name, req.payload_type).as_bytes(),
        );
        if let Some(ref key) = caller.idempotency_key
            && let Some(existing) = IdempotencyRepo
                .find(
                    &mut conn,
                    org_id,
                    key,
                    ctx.principal.principal_id,
                    "secret.create",
                )
                .await?
        {
            if existing.request_mac != idem_mac {
                return Err(SmError::Conflict(
                    "Idempotency-Key reused with different request parameters".into(),
                ));
            }
            let cached: Secret = serde_json::from_value(existing.response_body)
                .map_err(|_| SmError::Internal("corrupt idempotency record".into()))?;
            return Ok(cached);
        }

        // Enforce organization max_secrets quota (`429 QuotaExceeded`)
        let current_count = OrgRepo.count_secrets(&mut conn, org_id).await?;
        if current_count >= i64::from(ctx.organization.max_secrets) {
            return Err(SmError::QuotaExceeded(
                "organization max_secrets quota exceeded".into(),
            ));
        }

        let created = SecretRepo
            .create_secret(
                &mut conn,
                org_id,
                project_id,
                env_id,
                &req.name,
                req.description.trim(),
                req.payload_type.trim(),
                &req.labels,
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
                    "secret.create",
                    "/secrets",
                    &idem_mac,
                    201,
                    &val,
                )
                .await;
        }

        Ok(created)
    })?;

    Ok((StatusCode::CREATED, Json(secret)))
}

async fn get_secret(
    State(state): State<AppState>,
    Path((org, secret)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let secret_id = SecretId::from_uuid(secret);
    let mut conn = state.connect().await?;

    let (sec, versions, aliases) = with_tenant_tx!(conn, org_id, {
        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretMetadataRead,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            None,
            None,
            None,
        )
        .await?;
        let versions = SecretRepo
            .list_versions(&mut conn, org_id, secret_id)
            .await?;
        let aliases = SecretRepo
            .list_aliases(&mut conn, org_id, secret_id)
            .await?;
        Ok((sec, versions, aliases))
    })?;

    Ok(Json(json!({
        "secret": sec,
        "versions": versions,
        "aliases": aliases,
    })))
}

async fn add_version(
    State(state): State<AppState>,
    Path((org, secret)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    Json(req): Json<AddVersionRequest>,
) -> Result<(StatusCode, Json<SecretVersionMetadata>), ApiError> {
    let raw_bytes = BASE64
        .decode(req.payload_base64.trim())
        .map_err(|_| SmError::InvalidInput("payload_base64 is not valid base64".into()))?;
    if raw_bytes.is_empty() || raw_bytes.len() > state.config.max_payload_bytes {
        return Err(SmError::InvalidInput(format!(
            "payload size must be between 1 and {} bytes",
            state.config.max_payload_bytes
        ))
        .into());
    }
    let payload_size = i32::try_from(raw_bytes.len())
        .map_err(|_| SmError::InvalidInput("payload too large".into()))?;
    let plaintext = SecretBytes::new(raw_bytes);

    let org_id = OrganizationId::from_uuid(org);
    let secret_id = SecretId::from_uuid(secret);
    let version_id = VersionId::new();
    let mut conn = state.connect().await?;

    let meta = with_tenant_tx!(conn, org_id, {
        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;

        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretVersionAdd,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            Some(version_id),
            None,
            None,
        )
        .await?;

        if payload_size > ctx.organization.max_payload_bytes {
            return Err(SmError::QuotaExceeded(
                "payload exceeds organization max_payload_bytes".into(),
            ));
        }

        let key_ref = OrgRepo
            .ensure_active_key_ref(
                &mut conn,
                org_id,
                state.kms.provider_id(),
                &format!("tenant-kek-{org_id}"),
                "v1",
            )
            .await?;

        let aad = EnvelopeAad::new(org_id, secret_id, version_id, &sec.payload_type);
        let envelope =
            encrypt_secret(state.kms.as_ref(), &key_ref.key_reference, &aad, &plaintext).await?;
        let envelope_bytes = envelope.to_bytes()?;

        let version_number = SecretRepo
            .allocate_version_number(&mut conn, org_id, secret_id)
            .await?;

        let meta = SecretRepo
            .insert_version(
                &mut conn,
                org_id,
                secret_id,
                version_id,
                version_number,
                &envelope_bytes,
                &envelope.kek_provider_id,
                &envelope.kek_reference,
                &envelope.kek_version,
                payload_size,
                ctx.principal.principal_id,
            )
            .await?;

        // Automatically point `current` alias if this is version 1
        if version_number == 1 {
            let _ = SecretRepo
                .upsert_alias(&mut conn, org_id, secret_id, "current", version_id, None)
                .await;
        }

        Ok(meta)
    })?;

    Ok((StatusCode::CREATED, Json(meta)))
}

async fn get_version(
    State(state): State<AppState>,
    Path((org, secret, version)): Path<(Uuid, Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<SecretVersionMetadata>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let secret_id = SecretId::from_uuid(secret);
    let version_id = VersionId::from_uuid(version);
    let mut conn = state.connect().await?;

    let meta = with_tenant_tx!(conn, org_id, {
        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretMetadataRead,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            Some(version_id),
            None,
            None,
        )
        .await?;
        SecretRepo
            .find_version_metadata(&mut conn, org_id, secret_id, version_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret version not found".into()))
    })?;

    Ok(Json(meta))
}

/// Explicit raw plaintext reveal (`secret.payload.access`).
/// Requires durable audit admission BEFORE decryption and sets `Cache-Control: no-store`.
async fn access_version_payload(
    State(state): State<AppState>,
    Path((org, secret, version)): Path<(Uuid, Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let secret_id = SecretId::from_uuid(secret);
    let version_id = VersionId::from_uuid(version);
    let mut conn = state.connect().await?;

    let (meta, plaintext) = with_tenant_tx!(conn, org_id, {
        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;

        // Durable audit admission happens inside authorize_in_org BEFORE any decrypt!
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretPayloadAccess,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            Some(version_id),
            None,
            None,
        )
        .await?;

        let (meta, envelope_opt) = SecretRepo
            .load_version_envelope(&mut conn, org_id, secret_id, version_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret version not found".into()))?;

        if meta.state != VersionState::Enabled {
            return Err(SmError::PreconditionFailed(format!(
                "version is in '{}' state and cannot be accessed",
                meta.state.as_str()
            )));
        }

        let envelope_bytes = envelope_opt
            .ok_or_else(|| SmError::CryptoIntegrity("missing envelope bytes".into()))?;
        let envelope = EncryptedEnvelope::from_bytes(&envelope_bytes)?;

        let expected_kek_ref = format!("tenant-kek-{org_id}");
        let aad = EnvelopeAad::new(org_id, secret_id, version_id, &sec.payload_type);
        let plaintext =
            decrypt_secret(state.kms.as_ref(), &expected_kek_ref, &aad, &envelope).await?;

        record_audit(
            &mut conn,
            Some(org_id),
            &ctx.principal.principal_id.to_string(),
            caller
                .identity
                .actor_subject
                .as_deref()
                .unwrap_or(&caller.identity.subject),
            caller.identity.run_id,
            &caller.request_id,
            Permission::SecretPayloadAccess.as_str(),
            Some(secret_id.to_string()),
            Some(version_id),
            ctx.capability.policy_revision(),
            AuditDecision::Allow,
            AuditPhase::Completed,
            "success",
            "payload_decrypted",
        )
        .await?;

        Ok((meta, plaintext))
    })?;

    let payload_b64 = BASE64.encode(plaintext.expose());
    Ok(Json(json!({
        "version_id": meta.version_id,
        "version_number": meta.version_number,
        "payload_base64": payload_b64,
    })))
}

async fn disable_version(
    State(state): State<AppState>,
    Path((org, secret, version)): Path<(Uuid, Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<SecretVersionMetadata>, ApiError> {
    transition_version(
        state,
        org,
        secret,
        version,
        caller,
        VersionState::Disabled,
        Permission::SecretVersionDisable,
    )
    .await
}

async fn enable_version(
    State(state): State<AppState>,
    Path((org, secret, version)): Path<(Uuid, Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<SecretVersionMetadata>, ApiError> {
    transition_version(
        state,
        org,
        secret,
        version,
        caller,
        VersionState::Enabled,
        Permission::SecretVersionEnable,
    )
    .await
}

async fn destroy_version(
    State(state): State<AppState>,
    Path((org, secret, version)): Path<(Uuid, Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    body: Option<Json<DestroyRequest>>,
) -> Result<Json<SecretVersionMetadata>, ApiError> {
    let target = if body.is_some_and(|b| b.immediate) {
        VersionState::Destroyed
    } else {
        VersionState::DestroyPending
    };
    transition_version(
        state,
        org,
        secret,
        version,
        caller,
        target,
        Permission::SecretVersionDestroy,
    )
    .await
}

async fn transition_version(
    state: AppState,
    org: Uuid,
    secret: Uuid,
    version: Uuid,
    caller: AuthenticatedCaller,
    target_state: VersionState,
    permission: Permission,
) -> Result<Json<SecretVersionMetadata>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let secret_id = SecretId::from_uuid(secret);
    let version_id = VersionId::from_uuid(version);
    let mut conn = state.connect().await?;

    let updated = with_tenant_tx!(conn, org_id, {
        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            permission,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            Some(version_id),
            None,
            None,
        )
        .await?;

        let current = SecretRepo
            .find_version_metadata(&mut conn, org_id, secret_id, version_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret version not found".into()))?;

        if !current.state.can_transition_to(target_state) {
            return Err(SmError::Conflict(format!(
                "invalid version state transition: {} -> {}",
                current.state.as_str(),
                target_state.as_str()
            )));
        }

        SecretRepo
            .update_version_state(&mut conn, org_id, secret_id, version_id, target_state)
            .await
    })?;

    Ok(Json(updated))
}

async fn upsert_alias(
    State(state): State<AppState>,
    Path((org, secret, alias)): Path<(Uuid, Uuid, String)>,
    caller: AuthenticatedCaller,
    Json(req): Json<UpsertAliasRequest>,
) -> Result<Json<SecretAlias>, ApiError> {
    validate_alias_name(&alias)?;
    let org_id = OrganizationId::from_uuid(org);
    let secret_id = SecretId::from_uuid(secret);
    let version_id = VersionId::from_uuid(req.version_id);
    let mut conn = state.connect().await?;

    let updated = with_tenant_tx!(conn, org_id, {
        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretAliasUpdate,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            Some(version_id),
            None,
            None,
        )
        .await?;

        let target = SecretRepo
            .find_version_metadata(&mut conn, org_id, secret_id, version_id)
            .await?
            .ok_or_else(|| SmError::NotFound("target version not found".into()))?;
        if target.state != VersionState::Enabled {
            return Err(SmError::Conflict(
                "alias target must be an enabled version".into(),
            ));
        }

        SecretRepo
            .upsert_alias(
                &mut conn,
                org_id,
                secret_id,
                &alias,
                version_id,
                req.expected_revision,
            )
            .await
    })?;

    Ok(Json(updated))
}

async fn start_rotation(
    State(state): State<AppState>,
    Path((org, secret)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<(StatusCode, Json<RotationJob>), ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let secret_id = SecretId::from_uuid(secret);
    let mut conn = state.connect().await?;

    let job = with_tenant_tx!(conn, org_id, {
        let sec = SecretRepo
            .find_secret(&mut conn, org_id, secret_id)
            .await?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;
        let ctx = authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretRotate,
            Some(sec.project_id),
            Some(sec.environment_id),
            Some(secret_id),
            None,
            None,
            None,
        )
        .await?;
        SecretRepo
            .create_rotation_job(&mut conn, org_id, secret_id, ctx.principal.principal_id)
            .await
    })?;

    Ok((StatusCode::ACCEPTED, Json(job)))
}
