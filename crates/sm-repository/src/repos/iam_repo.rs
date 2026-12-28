//! Principals, tenant memberships, and policy bindings repository.

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use wasi_pg_client::Row;

const PRINCIPAL_COLS: &str =
    "principal_id, kind, issuer, subject, display_name, active, created_at, updated_at";
const MEMBERSHIP_COLS: &str = "organization_id, principal_id, role, active, created_at, updated_at";
const BINDING_COLS: &str = "organization_id, binding_id, principal_id, effect, actions, resource_scope, conditions, revision, created_at, updated_at";

pub struct IamRepo;

impl IamRepo {
    fn map_principal(row: &Row) -> Result<Principal, SmError> {
        let kind_str = mapper::string(row, 1)?;
        let kind = PrincipalKind::from_db(&kind_str)
            .ok_or_else(|| SmError::Internal(format!("unknown principal kind: {kind_str}")))?;
        Ok(Principal {
            principal_id: PrincipalId::from_uuid(mapper::uuid(row, 0)?),
            kind,
            issuer: mapper::string(row, 2)?,
            subject: mapper::string(row, 3)?,
            display_name: mapper::string(row, 4)?,
            active: mapper::bool_(row, 5)?,
            created_at: mapper::ts(row, 6)?,
            updated_at: mapper::ts(row, 7)?,
        })
    }

    fn map_membership(row: &Row) -> Result<TenantMembership, SmError> {
        let role_str = mapper::string(row, 2)?;
        let role = BuiltInRole::from_db(&role_str)
            .ok_or_else(|| SmError::Internal(format!("unknown role: {role_str}")))?;
        Ok(TenantMembership {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            principal_id: PrincipalId::from_uuid(mapper::uuid(row, 1)?),
            role,
            active: mapper::bool_(row, 3)?,
            created_at: mapper::ts(row, 4)?,
            updated_at: mapper::ts(row, 5)?,
        })
    }

    fn map_binding(row: &Row) -> Result<PolicyBinding, SmError> {
        let effect_str = mapper::string(row, 3)?;
        let effect = PolicyEffect::from_db(&effect_str)
            .ok_or_else(|| SmError::Internal(format!("unknown policy effect: {effect_str}")))?;
        let actions: Vec<Permission> = serde_json::from_value(mapper::json(row, 4)?)
            .map_err(|e| SmError::Internal(format!("corrupt binding actions: {e}")))?;
        let resource_scope: ResourceScope = serde_json::from_value(mapper::json(row, 5)?)
            .map_err(|e| SmError::Internal(format!("corrupt binding scope: {e}")))?;
        let conditions: PolicyConditions = serde_json::from_value(mapper::json(row, 6)?)
            .map_err(|e| SmError::Internal(format!("corrupt binding conditions: {e}")))?;
        Ok(PolicyBinding {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            binding_id: BindingId::from_uuid(mapper::uuid(row, 1)?),
            principal_id: PrincipalId::from_uuid(mapper::uuid(row, 2)?),
            effect,
            actions,
            resource_scope,
            conditions,
            revision: mapper::i64_(row, 7)?,
            created_at: mapper::ts(row, 8)?,
            updated_at: mapper::ts(row, 9)?,
        })
    }

    /// Resolve or provision an external OIDC identity keyed immutably by `(issuer, subject)`.
    pub async fn upsert_principal(
        &self,
        conn: &mut Connection,
        kind: PrincipalKind,
        issuer: &str,
        subject: &str,
        display_name: &str,
    ) -> Result<Principal, SmError> {
        let pid = PrincipalId::new().as_uuid();
        let kind_str = kind.as_str();
        let sql = format!(
            "INSERT INTO principals (principal_id, kind, issuer, subject, display_name) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (issuer, subject) DO UPDATE SET display_name = EXCLUDED.display_name, updated_at = NOW() \
             RETURNING {PRINCIPAL_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&pid, &kind_str, &issuer, &subject, &display_name])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("principal upsert returned no row".into()))?;
        Self::map_principal(&row)
    }

    pub async fn upsert_membership(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        principal_id: PrincipalId,
        role: BuiltInRole,
        active: bool,
    ) -> Result<TenantMembership, SmError> {
        let oid = org_id.as_uuid();
        let pid = principal_id.as_uuid();
        let role_str = role.as_str();
        let sql = format!(
            "INSERT INTO tenant_memberships (organization_id, principal_id, role, active) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (organization_id, principal_id) DO UPDATE SET role = EXCLUDED.role, active = EXCLUDED.active, updated_at = NOW() \
             RETURNING {MEMBERSHIP_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &pid, &role_str, &active])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("membership upsert returned no row".into()))?;
        Self::map_membership(&row)
    }

    pub async fn find_membership(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        principal_id: PrincipalId,
    ) -> Result<Option<TenantMembership>, SmError> {
        let oid = org_id.as_uuid();
        let pid = principal_id.as_uuid();
        let sql = format!(
            "SELECT {MEMBERSHIP_COLS} FROM tenant_memberships WHERE organization_id = $1 AND principal_id = $2"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &pid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_membership).transpose()
    }

    pub async fn list_memberships(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<TenantMembership>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {MEMBERSHIP_COLS} FROM tenant_memberships WHERE organization_id = $1 ORDER BY created_at ASC"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_membership).collect()
    }

    pub async fn list_bindings_for_principal(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        principal_id: PrincipalId,
    ) -> Result<Vec<PolicyBinding>, SmError> {
        let oid = org_id.as_uuid();
        let pid = principal_id.as_uuid();
        let sql = format!(
            "SELECT {BINDING_COLS} FROM policy_bindings WHERE organization_id = $1 AND principal_id = $2"
        );
        let res = conn
            .query_params(&sql, &[&oid, &pid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_binding).collect()
    }

    pub async fn list_bindings(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<PolicyBinding>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {BINDING_COLS} FROM policy_bindings WHERE organization_id = $1 ORDER BY created_at DESC"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_binding).collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_binding(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        binding_id: BindingId,
        principal_id: PrincipalId,
        effect: PolicyEffect,
        actions: &[Permission],
        resource_scope: &ResourceScope,
        conditions: &PolicyConditions,
        expected_revision: Option<i64>,
    ) -> Result<PolicyBinding, SmError> {
        let oid = org_id.as_uuid();
        let bid = binding_id.as_uuid();
        let pid = principal_id.as_uuid();
        let effect_str = effect.as_str();
        let actions_json = serde_json::to_value(actions)
            .map_err(|e| SmError::Internal(format!("serialize actions: {e}")))?;
        let scope_json = serde_json::to_value(resource_scope)
            .map_err(|e| SmError::Internal(format!("serialize scope: {e}")))?;
        let cond_json = serde_json::to_value(conditions)
            .map_err(|e| SmError::Internal(format!("serialize conditions: {e}")))?;

        if let Some(rev) = expected_revision {
            let sql = format!(
                "UPDATE policy_bindings \
                 SET effect = $4, actions = $5, resource_scope = $6, conditions = $7, revision = revision + 1, updated_at = NOW() \
                 WHERE organization_id = $1 AND binding_id = $2 AND revision = $3 \
                 RETURNING {BINDING_COLS}"
            );
            let row = conn
                .query_one_params(
                    &sql,
                    &[
                        &oid,
                        &bid,
                        &rev,
                        &effect_str,
                        &actions_json,
                        &scope_json,
                        &cond_json,
                    ],
                )
                .await
                .map_err(mapper::pg_err)?
                .ok_or_else(|| SmError::PreconditionFailed("binding revision mismatch".into()))?;
            Self::map_binding(&row)
        } else {
            let sql = format!(
                "INSERT INTO policy_bindings (organization_id, binding_id, principal_id, effect, actions, resource_scope, conditions) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {BINDING_COLS}"
            );
            let row = conn
                .query_one_params(
                    &sql,
                    &[
                        &oid,
                        &bid,
                        &pid,
                        &effect_str,
                        &actions_json,
                        &scope_json,
                        &cond_json,
                    ],
                )
                .await
                .map_err(mapper::pg_err)?
                .ok_or_else(|| SmError::Internal("binding insert returned no row".into()))?;
            Self::map_binding(&row)
        }
    }
}
