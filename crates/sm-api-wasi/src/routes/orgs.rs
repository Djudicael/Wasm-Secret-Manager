//! Organization, project, and environment management endpoints.

use crate::auth::{AuthenticatedCaller, authorize_in_org};
use crate::error::ApiError;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sm_core::validation::validate_slug;
use sm_core::*;
use sm_repository::{IamRepo, OrgRepo, with_tenant_tx};
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/v1/organizations", get(list_orgs).post(create_org))
        .route(
            "/v1/organizations/{org}/projects",
            get(list_projects).post(create_project),
        )
        .route(
            "/v1/organizations/{org}/projects/{project}/environments",
            get(list_environments).post(create_environment),
        )
}

#[derive(Deserialize)]
struct CreateOrgRequest {
    slug: String,
    display_name: String,
}

#[derive(Deserialize)]
struct CreateProjectRequest {
    slug: String,
    display_name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct CreateEnvRequest {
    slug: String,
    display_name: String,
}

async fn list_orgs(
    State(state): State<AppState>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let mut conn = state.connect().await?;
    let display = caller
        .identity
        .display_name
        .as_deref()
        .unwrap_or(&caller.identity.subject);
    let principal = IamRepo
        .upsert_principal(
            &mut conn,
            PrincipalKind::Human,
            &caller.identity.issuer,
            &caller.identity.subject,
            display,
        )
        .await?;
    let orgs = OrgRepo
        .list_organizations_for_principal(&mut conn, principal.principal_id)
        .await?;
    Ok(Json(json!({ "items": orgs, "total": orgs.len() })))
}

async fn create_org(
    State(state): State<AppState>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateOrgRequest>,
) -> Result<(StatusCode, Json<Organization>), ApiError> {
    validate_slug(&req.slug, "slug")?;
    if req.display_name.trim().is_empty() || req.display_name.len() > 128 {
        return Err(SmError::InvalidInput("display_name must be 1..=128 chars".into()).into());
    }

    let mut conn = state.connect().await?;
    let org_id = OrganizationId::new();
    let display = caller
        .identity
        .display_name
        .as_deref()
        .unwrap_or(&caller.identity.subject);

    let org = with_tenant_tx!(conn, org_id, {
        let principal = IamRepo
            .upsert_principal(
                &mut conn,
                PrincipalKind::Human,
                &caller.identity.issuer,
                &caller.identity.subject,
                display,
            )
            .await?;

        let org = OrgRepo
            .create_organization(&mut conn, org_id, &req.slug, req.display_name.trim())
            .await?;

        // Provision tenant KEK reference before activation
        let kek_ref = format!("tenant-kek-{}", org_id);
        OrgRepo
            .ensure_active_key_ref(&mut conn, org_id, state.kms.provider_id(), &kek_ref, "v1")
            .await?;

        // Grant creator secret_manager membership in the new organization
        IamRepo
            .upsert_membership(
                &mut conn,
                org_id,
                principal.principal_id,
                BuiltInRole::SecretManager,
                true,
            )
            .await?;

        // Also grant policy/audit management binding to the founding creator
        IamRepo
            .upsert_binding(
                &mut conn,
                org_id,
                BindingId::new(),
                principal.principal_id,
                PolicyEffect::Allow,
                &[
                    Permission::PolicyRead,
                    Permission::PolicyManage,
                    Permission::PolicyDelegate,
                    Permission::AuditRead,
                    Permission::AuditExport,
                    Permission::EngineConfigure,
                    Permission::RoleManage,
                    Permission::KeyConfigure,
                    Permission::KeyRotate,
                    Permission::KeySeal,
                ],
                &ResourceScope::default(),
                &PolicyConditions::default(),
                None,
            )
            .await?;

        Ok(org)
    })?;

    Ok((StatusCode::CREATED, Json(org)))
}

async fn list_projects(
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
        OrgRepo.list_projects(&mut conn, org_id).await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn create_project(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateProjectRequest>,
) -> Result<(StatusCode, Json<Project>), ApiError> {
    validate_slug(&req.slug, "slug")?;
    if req.display_name.trim().is_empty() || req.display_name.len() > 128 {
        return Err(SmError::InvalidInput("display_name must be 1..=128 chars".into()).into());
    }
    let org_id = OrganizationId::from_uuid(org);
    let mut conn = state.connect().await?;
    let project = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretCreate,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        let project = OrgRepo
            .create_project(
                &mut conn,
                org_id,
                &req.slug,
                req.display_name.trim(),
                req.description.trim(),
            )
            .await?;
        // Auto-create standard production and staging environments
        let _ = OrgRepo
            .create_environment(
                &mut conn,
                org_id,
                project.project_id,
                "production",
                "Production",
            )
            .await;
        let _ = OrgRepo
            .create_environment(&mut conn, org_id, project.project_id, "staging", "Staging")
            .await;
        Ok(project)
    })?;
    Ok((StatusCode::CREATED, Json(project)))
}

async fn list_environments(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
) -> Result<Json<serde_json::Value>, ApiError> {
    let org_id = OrganizationId::from_uuid(org);
    let project_id = ProjectId::from_uuid(project);
    let mut conn = state.connect().await?;
    let items = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretList,
            Some(project_id),
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        OrgRepo
            .list_environments(&mut conn, org_id, project_id)
            .await
    })?;
    Ok(Json(json!({ "items": items, "total": items.len() })))
}

async fn create_environment(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    caller: AuthenticatedCaller,
    Json(req): Json<CreateEnvRequest>,
) -> Result<(StatusCode, Json<Environment>), ApiError> {
    validate_slug(&req.slug, "slug")?;
    let org_id = OrganizationId::from_uuid(org);
    let project_id = ProjectId::from_uuid(project);
    let mut conn = state.connect().await?;
    let env = with_tenant_tx!(conn, org_id, {
        authorize_in_org(
            &mut conn,
            &caller,
            org_id,
            Permission::SecretCreate,
            Some(project_id),
            None,
            None,
            None,
            None,
            None,
        )
        .await?;
        OrgRepo
            .create_environment(
                &mut conn,
                org_id,
                project_id,
                &req.slug,
                req.display_name.trim(),
            )
            .await
    })?;
    Ok((StatusCode::CREATED, Json(env)))
}
