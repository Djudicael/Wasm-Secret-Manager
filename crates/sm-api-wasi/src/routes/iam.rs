//! Tenant IAM membership and policy binding administration endpoints.

use crate::auth::{AuthenticatedCaller, authorize_in_org};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::routing::{get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sm_core::*;
use sm_repository::{IamRepo, OrgRepo, with_tenant_tx};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/organizations/{org}/memberships",
            get(list_memberships).put(upsert_membership),
        )
        .route(
            "/v1/organizations/{org}/policy-bindings",
            get(list_bindings),
        )
        .route(
            "/v1/organizations/{org}/policy-bindings/{binding}",
            put(upsert_binding),
        )
}

#[derive(Deserialize)]
struct UpsertMembershipRequest {
    issuer: String,
    subject: String,
    #[serde(default)]
    display_name: String,
    #[serde(default = "default_kind")]
    kind: PrincipalKind,
    role: BuiltInRole,
    #[serde(default = "default_true")]
    active: bool,
}

fn default_kind() -> PrincipalKind {
    PrincipalKind::Human
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct UpsertBindingRequest {
    principal_id: Uuid,
    effect: PolicyEffect,
    actions: Vec<Permission>,
    #[serde(default)]
    resource_scope: ResourceScope,
    #[serde(default)]
    conditions: PolicyConditions,
    expected_revision: Option<i64>,
}

async fn list_memberships(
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
        IamRepo.list_memberships(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn upsert_membership(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<UpsertMembershipRequest>,
) -> Result<Json<TenantMembership>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let membership = with_tenant_tx!(conn, org_id, {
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
        let principal = IamRepo
            .upsert_principal(
                &mut conn,
                req.kind,
                req.issuer.trim(),
                req.subject.trim(),
                if req.display_name.trim().is_empty() {
                    req.subject.trim()
                } else {
                    req.display_name.trim()
                },
            )
            .await?;
        let membership = IamRepo
            .upsert_membership(
                &mut conn,
                org_id,
                principal.principal_id,
                req.role,
                req.active,
            )
            .await?;
        OrgRepo.bump_policy_revision(&mut conn, org_id).await?;
        Ok(membership)
    })?;
    Ok(Json(membership))
}

async fn list_bindings(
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
        IamRepo.list_bindings(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn upsert_binding(
    State(state): State<AppState>,
    Path((org, binding)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    Json(req): Json<UpsertBindingRequest>,
) -> Result<Json<PolicyBinding>, ApiError> {
    if req.actions.is_empty() {
        return Err(SmError::InvalidInput("binding actions cannot be empty".into()).into());
    }
    let org_id = OrganizationId::from_uuid(org);
    let binding_id = BindingId::from_uuid(binding);
    let principal_id = PrincipalId::from_uuid(req.principal_id);
    let mut conn = state.connect().await?;

    let saved = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::PolicyManage,
            req.resource_scope.project_id,
            req.resource_scope.environment_id,
            req.resource_scope.secret_id,
            None,
            None,
            None,
        )
        .await?;
        let b = IamRepo
            .upsert_binding(
                &mut conn,
                org_id,
                binding_id,
                principal_id,
                req.effect,
                &req.actions,
                &req.resource_scope,
                &req.conditions,
                req.expected_revision,
            )
            .await?;
        OrgRepo.bump_policy_revision(&mut conn, org_id).await?;
        Ok(b)
    })?;

    Ok(Json(saved))
}
