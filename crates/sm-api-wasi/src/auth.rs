//! OIDC Bearer extractor, authorization enforcement contract, and durable audit admission.

use crate::error::ApiError;
use crate::observability::{
    deliver_signed_webhook, extract_client_ip, extract_trace_id, metrics, webhook_pattern_matches,
};
use crate::state::AppState;
use axum::extract::FromRequestParts;
use axum::http::header;
use axum::http::request::Parts;
use jiff::Timestamp;
use sm_authn_oidc::{VerifiedIdentity, verify_certificate_binding};
use sm_core::*;
use sm_crypto::compute_audit_hash;
use sm_repository::{
    AuditRepo, Connection, IamRepo, OrgRepo, RunGrantRepo, SystemRepo, with_tenant_tx,
};

/// Authenticated caller extracted from `Authorization: Bearer <access_token>`.
#[derive(Debug, Clone)]
pub struct AuthenticatedCaller {
    pub identity: VerifiedIdentity,
    pub request_id: String,
    pub idempotency_key: Option<String>,
    pub client_ip: Option<String>,
    pub trace_id: Option<String>,
    pub mtls_bound: bool,
}

impl FromRequestParts<AppState> for AuthenticatedCaller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let request_id = parts
            .headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
        let client_ip = extract_client_ip(&parts.headers);
        let trace_id = extract_trace_id(&parts.headers);

        let auth_header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                metrics().record_auth_failure("missing_header");
                tracing::warn!(
                    request_id = %request_id,
                    client_ip = client_ip.as_deref().unwrap_or("-"),
                    reason = "missing_header",
                    "authentication failed"
                );
                ApiError::new(
                    SmError::Unauthenticated("missing Authorization header".into()),
                    &request_id,
                )
            })?;

        let token = auth_header
            .strip_prefix("Bearer ")
            .or_else(|| auth_header.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                metrics().record_auth_failure("invalid_scheme");
                tracing::warn!(
                    request_id = %request_id,
                    client_ip = client_ip.as_deref().unwrap_or("-"),
                    reason = "invalid_scheme",
                    "authentication failed"
                );
                ApiError::new(
                    SmError::Unauthenticated("invalid Authorization scheme".into()),
                    &request_id,
                )
            })?;

        let idempotency_key = parts
            .headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .map(ToOwned::to_owned);

        let identity = state.oidc.verify_access_token(token).await.map_err(|e| {
            metrics().record_auth_failure("jwt_invalid");
            tracing::warn!(
                request_id = %request_id,
                client_ip = client_ip.as_deref().unwrap_or("-"),
                reason = "jwt_invalid",
                "authentication failed"
            );
            ApiError::new(e, &request_id)
        })?;

        let cert_header = parts
            .headers
            .get(state.config.mtls.cert_header_name.as_str())
            .and_then(|v| v.to_str().ok());
        let verify_header = state
            .config
            .mtls
            .verify_header_name
            .as_deref()
            .and_then(|name| parts.headers.get(name))
            .and_then(|v| v.to_str().ok());
        verify_certificate_binding(
            &state.config.mtls,
            identity.cnf_x5t_s256.as_deref(),
            cert_header,
            verify_header,
        )
        .map_err(|e| {
            metrics().record_auth_failure("mtls_binding_failed");
            tracing::warn!(
                request_id = %request_id,
                client_ip = client_ip.as_deref().unwrap_or("-"),
                subject = %identity.subject,
                reason = "mtls_binding_failed",
                "mTLS certificate binding verification failed"
            );
            ApiError::new(e, &request_id)
        })?;

        let mtls_bound = identity.cnf_x5t_s256.is_some();
        metrics().record_auth_success(mtls_bound);

        Ok(Self {
            identity,
            request_id,
            idempotency_key,
            client_ip,
            trace_id,
            mtls_bound,
        })
    }
}

pub struct AuthorizedContext {
    pub organization: Organization,
    pub principal: Principal,
    pub capability: AuthorizedCapability,
    pub run_grant: Option<RunGrant>,
}

/// Shared authorization enforcement contract (`[REQ IAM-01]`, `[REQ SEAL-01]`, `[REQ AUD-02]`):
/// 1. Verifies system seal state (unless `allow_when_sealed` for emergency remediation).
/// 2. Resolves principal `(issuer, subject)` and organization.
/// 3. Loads membership, bindings, and optional Harness `RunGrant`.
/// 4. Evaluates deterministic RBAC/ABAC policy.
/// 5. Persists a hash-chained durable audit admission event before returning capability.
#[allow(clippy::too_many_arguments)]
pub async fn authorize_in_org(
    conn: &mut Connection,
    caller: &AuthenticatedCaller,
    org_id: OrganizationId,
    action: Permission,
    target_project_id: Option<ProjectId>,
    target_environment_id: Option<EnvironmentId>,
    target_secret_id: Option<SecretId>,
    version_id: Option<VersionId>,
    connector: Option<&str>,
    operation: Option<&str>,
) -> Result<AuthorizedContext, SmError> {
    // 1. Check seal state
    let seal = SystemRepo.get_seal_status(conn).await?;
    if !seal.state.allows_data_plane()
        && !matches!(action, Permission::KeySeal | Permission::AuditRead)
    {
        return Err(SmError::Sealed(format!(
            "service is in '{}' state",
            seal.state.as_str()
        )));
    }

    // If token is pinned to an org_id, enforce exact match (`[REQ TEN-01]`)
    if let Some(token_org) = caller.identity.org_id
        && token_org != org_id
    {
        return Err(SmError::Forbidden(
            "token organization scope mismatch".into(),
        ));
    }

    // 2. Resolve principal and organization
    let kind = if caller.identity.run_id.is_some() {
        PrincipalKind::AgentRun
    } else if caller.identity.client_id.is_some() && caller.identity.display_name.is_none() {
        PrincipalKind::Service
    } else {
        PrincipalKind::Human
    };
    let display = caller
        .identity
        .display_name
        .as_deref()
        .unwrap_or(&caller.identity.subject);
    let principal = IamRepo
        .upsert_principal(
            conn,
            kind,
            &caller.identity.issuer,
            &caller.identity.subject,
            display,
        )
        .await?;

    let organization = OrgRepo
        .find_organization(conn, org_id)
        .await?
        .ok_or_else(|| SmError::NotFound("organization not found".into()))?;

    // 3. Load tenant membership, bindings, and optional run grant
    let membership = IamRepo
        .find_membership(conn, org_id, principal.principal_id)
        .await?;
    let bindings = IamRepo
        .list_bindings_for_principal(conn, org_id, principal.principal_id)
        .await?;
    let run_grant = match caller.identity.run_id {
        Some(rid) => RunGrantRepo.find_grant(conn, org_id, rid).await?,
        None => None,
    };

    // 4. Evaluate policy
    let now = Timestamp::now();
    let decision = evaluate_policy(&PolicyInput {
        organization: &organization,
        principal: &principal,
        membership: membership.as_ref(),
        bindings: &bindings,
        action,
        target_project_id,
        target_environment_id,
        target_secret_id,
        connector,
        operation,
        run_grant: run_grant.as_ref(),
        token_scopes: &caller.identity.scopes,
        now,
    });

    // 5. Record metrics, structured decision log, and durable audit admission (`[REQ AUD-02]`)
    metrics().record_policy_decision(action.as_str(), decision.allowed);
    let actor = caller
        .identity
        .actor_subject
        .as_deref()
        .unwrap_or(&caller.identity.subject);
    if decision.allowed {
        tracing::info!(
            request_id = %caller.request_id,
            org_id = %org_id,
            subject = %caller.identity.subject,
            actor = %actor,
            run_id = ?caller.identity.run_id,
            action = action.as_str(),
            decision = "allow",
            reason_code = decision.reason_code,
            mtls_bound = caller.mtls_bound,
            client_ip = caller.client_ip.as_deref().unwrap_or("-"),
            "authorization decision"
        );
    } else {
        tracing::warn!(
            request_id = %caller.request_id,
            org_id = %org_id,
            subject = %caller.identity.subject,
            actor = %actor,
            run_id = ?caller.identity.run_id,
            action = action.as_str(),
            decision = "deny",
            reason_code = decision.reason_code,
            mtls_bound = caller.mtls_bound,
            client_ip = caller.client_ip.as_deref().unwrap_or("-"),
            "authorization denied"
        );
    }

    let resource_id = target_secret_id
        .map(|s| s.to_string())
        .or_else(|| target_environment_id.map(|e| e.to_string()))
        .or_else(|| target_project_id.map(|p| p.to_string()));

    if !decision.allowed {
        // Roll back the caller's speculative transaction so no partial mutations survive,
        // then durably commit the `deny` audit event in its own tenant-scoped transaction
        // so denials are never lost to transaction rollback (`[REQ AUD-02]`).
        let _ = conn.rollback().await;
        let subject_str = principal.principal_id.to_string();
        let actor_str = caller
            .identity
            .actor_subject
            .as_deref()
            .unwrap_or(&caller.identity.subject);
        let deny_and_hooks = with_tenant_tx!(conn, org_id, {
            let ev = record_audit_with_forensics(
                conn,
                Some(org_id),
                &subject_str,
                actor_str,
                caller.identity.run_id,
                &caller.request_id,
                action.as_str(),
                resource_id.clone(),
                version_id,
                decision.policy_revision,
                AuditDecision::Deny,
                AuditPhase::Completed,
                "denied",
                decision.reason_code,
                caller.client_ip.clone(),
                caller.identity.cnf_x5t_s256.clone(),
                caller.trace_id.clone(),
            )
            .await?;
            let hooks = AuditRepo
                .list_enabled_webhooks_with_secret(conn, org_id)
                .await
                .unwrap_or_default();
            Ok((ev, hooks))
        });
        // Deliver matching HMAC-signed alert webhooks OUTSIDE the DB transaction (fail-open).
        if let Ok((ev, hooks)) = deny_and_hooks {
            for (sub, secret) in hooks {
                if webhook_pattern_matches(&sub.event_patterns, &ev) {
                    deliver_signed_webhook(&sub.endpoint_url, &secret, &ev).await;
                }
            }
        }
        return Err(SmError::Forbidden(decision.reason_code.into()));
    }

    if action.requires_durable_audit() {
        record_audit_with_forensics(
            conn,
            Some(org_id),
            &principal.principal_id.to_string(),
            caller
                .identity
                .actor_subject
                .as_deref()
                .unwrap_or(&caller.identity.subject),
            caller.identity.run_id,
            &caller.request_id,
            action.as_str(),
            resource_id,
            version_id,
            decision.policy_revision,
            AuditDecision::Allow,
            AuditPhase::Admitted,
            "admitted",
            decision.reason_code,
            caller.client_ip.clone(),
            caller.identity.cnf_x5t_s256.clone(),
            caller.trace_id.clone(),
        )
        .await?;
    }

    let Some(capability) = decision.capability else {
        return Err(SmError::Forbidden(decision.reason_code.into()));
    };

    Ok(AuthorizedContext {
        organization,
        principal,
        capability,
        run_grant,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn record_audit(
    conn: &mut Connection,
    organization_id: Option<OrganizationId>,
    subject_id: &str,
    actor_id: &str,
    run_id: Option<RunId>,
    request_id: &str,
    action: &str,
    resource_id: Option<String>,
    version_id: Option<VersionId>,
    policy_revision: i64,
    decision: AuditDecision,
    phase: AuditPhase,
    outcome: &str,
    reason_code: &str,
) -> Result<(), SmError> {
    let _ = record_audit_with_forensics(
        conn,
        organization_id,
        subject_id,
        actor_id,
        run_id,
        request_id,
        action,
        resource_id,
        version_id,
        policy_revision,
        decision,
        phase,
        outcome,
        reason_code,
        None,
        None,
        None,
    )
    .await?;
    Ok(())
}

/// Build the deterministic canonical string hashed into `audit_events.event_hash`.
pub fn canonical_audit_payload(event: &AuditEvent) -> String {
    format!(
        "{}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        event.event_id,
        event.occurred_at.as_microsecond(),
        event.organization_id,
        event.subject_id,
        event.actor_id,
        event.request_id,
        event.action,
        event.decision.as_str(),
        event.phase.as_str(),
        event.outcome,
        event.client_ip.as_deref().unwrap_or(""),
        event.mtls_thumbprint.as_deref().unwrap_or(""),
        event.trace_id.as_deref().unwrap_or(""),
    )
}

#[allow(clippy::too_many_arguments)]
pub async fn record_audit_with_forensics(
    conn: &mut Connection,
    organization_id: Option<OrganizationId>,
    subject_id: &str,
    actor_id: &str,
    run_id: Option<RunId>,
    request_id: &str,
    action: &str,
    resource_id: Option<String>,
    version_id: Option<VersionId>,
    policy_revision: i64,
    decision: AuditDecision,
    phase: AuditPhase,
    outcome: &str,
    reason_code: &str,
    client_ip: Option<String>,
    mtls_thumbprint: Option<String>,
    trace_id: Option<String>,
) -> Result<AuditEvent, SmError> {
    let prev_hash = AuditRepo.latest_hash(conn, organization_id).await?;
    let event_id = AuditEventId::new();
    // Truncate to microsecond precision to match PostgreSQL TIMESTAMPTZ round-trip exactly
    let now = Timestamp::now();
    let occurred_at = Timestamp::from_microsecond(now.as_microsecond()).unwrap_or(now);

    let mut event = AuditEvent {
        event_id,
        schema_version: 2,
        occurred_at,
        organization_id,
        subject_id: subject_id.to_string(),
        actor_id: actor_id.to_string(),
        run_id,
        request_id: request_id.to_string(),
        action: action.to_string(),
        resource_id,
        version_id,
        policy_revision,
        decision,
        phase,
        outcome: outcome.to_string(),
        reason_code: reason_code.to_string(),
        client_ip,
        mtls_thumbprint,
        trace_id,
        prev_hash: prev_hash.clone(),
        event_hash: String::new(),
    };
    let canonical = canonical_audit_payload(&event);
    event.event_hash = compute_audit_hash(&prev_hash, &canonical);

    AuditRepo.record_event(conn, &event).await?;
    metrics().record_audit_event_written();
    Ok(event)
}
