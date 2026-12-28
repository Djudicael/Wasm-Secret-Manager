//! Organization, project, environment, and tenant KMS key reference repository.

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use wasi_pg_client::Row;

const ORG_COLS: &str = "organization_id, slug, display_name, status, security_epoch, policy_revision, max_payload_bytes, max_lease_ttl_seconds, allow_raw_payload_access, max_secrets, max_active_leases, created_at, updated_at";
const PROJ_COLS: &str =
    "organization_id, project_id, slug, display_name, description, created_at, updated_at";
const ENV_COLS: &str =
    "organization_id, environment_id, project_id, slug, display_name, created_at";
const KEY_REF_COLS: &str = "organization_id, key_ref_id, provider_id, key_reference, active_key_version, state, created_at, updated_at";

pub struct OrgRepo;

impl OrgRepo {
    fn map_org(row: &Row) -> Result<Organization, SmError> {
        let status_str = mapper::string(row, 3)?;
        let status = OrgStatus::from_db(&status_str)
            .ok_or_else(|| SmError::Internal(format!("unknown org status: {status_str}")))?;
        Ok(Organization {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            slug: mapper::string(row, 1)?,
            display_name: mapper::string(row, 2)?,
            status,
            security_epoch: mapper::i64_(row, 4)?,
            policy_revision: mapper::i64_(row, 5)?,
            max_payload_bytes: mapper::i32_(row, 6)?,
            max_lease_ttl_seconds: mapper::i32_(row, 7)?,
            allow_raw_payload_access: mapper::bool_(row, 8)?,
            max_secrets: mapper::i32_(row, 9)?,
            max_active_leases: mapper::i32_(row, 10)?,
            created_at: mapper::ts(row, 11)?,
            updated_at: mapper::ts(row, 12)?,
        })
    }

    fn map_project(row: &Row) -> Result<Project, SmError> {
        Ok(Project {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            project_id: ProjectId::from_uuid(mapper::uuid(row, 1)?),
            slug: mapper::string(row, 2)?,
            display_name: mapper::string(row, 3)?,
            description: mapper::string(row, 4)?,
            created_at: mapper::ts(row, 5)?,
            updated_at: mapper::ts(row, 6)?,
        })
    }

    fn map_env(row: &Row) -> Result<Environment, SmError> {
        Ok(Environment {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            environment_id: EnvironmentId::from_uuid(mapper::uuid(row, 1)?),
            project_id: ProjectId::from_uuid(mapper::uuid(row, 2)?),
            slug: mapper::string(row, 3)?,
            display_name: mapper::string(row, 4)?,
            created_at: mapper::ts(row, 5)?,
        })
    }

    fn map_key_ref(row: &Row) -> Result<TenantKeyRef, SmError> {
        Ok(TenantKeyRef {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            key_ref_id: KeyRefId::from_uuid(mapper::uuid(row, 1)?),
            provider_id: mapper::string(row, 2)?,
            key_reference: mapper::string(row, 3)?,
            active_key_version: mapper::string(row, 4)?,
            state: mapper::string(row, 5)?,
            created_at: mapper::ts(row, 6)?,
            updated_at: mapper::ts(row, 7)?,
        })
    }

    pub async fn create_organization(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        slug: &str,
        display_name: &str,
    ) -> Result<Organization, SmError> {
        let id = org_id.as_uuid();
        let sql = format!(
            "INSERT INTO organizations (organization_id, slug, display_name) VALUES ($1, $2, $3) RETURNING {ORG_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&id, &slug, &display_name])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("organization insert returned no row".into()))?;
        Self::map_org(&row)
    }

    pub async fn find_organization(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Option<Organization>, SmError> {
        let id = org_id.as_uuid();
        let sql = format!("SELECT {ORG_COLS} FROM organizations WHERE organization_id = $1");
        let row = conn
            .query_one_params(&sql, &[&id])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_org).transpose()
    }

    pub async fn list_organizations_for_principal(
        &self,
        conn: &mut Connection,
        principal_id: PrincipalId,
    ) -> Result<Vec<Organization>, SmError> {
        let pid = principal_id.as_uuid();
        let pid_str = principal_id.to_string();
        conn.begin().await.map_err(mapper::pg_err)?;
        let res = async {
            conn.query_params(
                "SELECT set_config('app.principal_id', $1, true)",
                &[&pid_str],
            )
            .await
            .map_err(mapper::pg_err)?;
            let sql = "SELECT o.organization_id, o.slug, o.display_name, o.status, o.security_epoch, o.policy_revision, o.max_payload_bytes, o.max_lease_ttl_seconds, o.allow_raw_payload_access, o.max_secrets, o.max_active_leases, o.created_at, o.updated_at \
                 FROM organizations o \
                 INNER JOIN tenant_memberships m ON m.organization_id = o.organization_id \
                 WHERE m.principal_id = $1 AND m.active = TRUE \
                 ORDER BY o.created_at DESC";
            let rows = conn
                .query_params(sql, &[&pid])
                .await
                .map_err(mapper::pg_err)?;
            rows.into_rows().iter().map(Self::map_org).collect()
        }
        .await;
        match res {
            Ok(orgs) => {
                conn.commit().await.map_err(mapper::pg_err)?;
                Ok(orgs)
            }
            Err(e) => {
                let _ = conn.rollback().await;
                Err(e)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_organization(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        display_name: Option<&str>,
        status: Option<OrgStatus>,
        allow_raw_payload_access: Option<bool>,
        max_payload_bytes: Option<i32>,
        max_lease_ttl_seconds: Option<i32>,
        max_secrets: Option<i32>,
        max_active_leases: Option<i32>,
    ) -> Result<Organization, SmError> {
        let oid = org_id.as_uuid();
        let status_str = status.map(|s| s.as_str().to_string());
        let sql = format!(
            "UPDATE organizations SET \
                display_name = COALESCE($2, display_name), \
                status = COALESCE($3, status), \
                allow_raw_payload_access = COALESCE($4, allow_raw_payload_access), \
                max_payload_bytes = COALESCE($5, max_payload_bytes), \
                max_lease_ttl_seconds = COALESCE($6, max_lease_ttl_seconds), \
                max_secrets = COALESCE($7, max_secrets), \
                max_active_leases = COALESCE($8, max_active_leases), \
                policy_revision = policy_revision + 1, \
                updated_at = NOW() \
             WHERE organization_id = $1 RETURNING {ORG_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &display_name,
                    &status_str,
                    &allow_raw_payload_access,
                    &max_payload_bytes,
                    &max_lease_ttl_seconds,
                    &max_secrets,
                    &max_active_leases,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("organization not found".into()))?;
        Self::map_org(&row)
    }

    pub async fn count_secrets(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<i64, SmError> {
        let oid = org_id.as_uuid();
        let row = conn
            .query_one_params(
                "SELECT COUNT(*) FROM secrets WHERE organization_id = $1",
                &[&oid],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("count_secrets failed".into()))?;
        mapper::i64_(&row, 0)
    }

    pub async fn count_active_leases(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<i64, SmError> {
        let oid = org_id.as_uuid();
        let row = conn
            .query_one_params(
                "SELECT COUNT(*) FROM leases WHERE organization_id = $1 AND state IN ('active', 'issuing') AND expires_at > NOW()",
                &[&oid],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("count_active_leases failed".into()))?;
        mapper::i64_(&row, 0)
    }

    pub async fn rotate_tenant_key_ref(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        new_version: &str,
    ) -> Result<TenantKeyRef, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "UPDATE tenant_key_refs SET active_key_version = $2, updated_at = NOW() \
             WHERE organization_id = $1 AND state = 'active' RETURNING {KEY_REF_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &new_version])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("active tenant key ref not found".into()))?;
        Self::map_key_ref(&row)
    }

    pub async fn bump_policy_revision(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<i64, SmError> {
        let id = org_id.as_uuid();
        let row = conn
            .query_one_params(
                "UPDATE organizations SET policy_revision = policy_revision + 1, updated_at = NOW() WHERE organization_id = $1 RETURNING policy_revision",
                &[&id],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("organization not found".into()))?;
        mapper::i64_(&row, 0)
    }

    pub async fn create_project(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        slug: &str,
        display_name: &str,
        description: &str,
    ) -> Result<Project, SmError> {
        let oid = org_id.as_uuid();
        let pid = ProjectId::new().as_uuid();
        let sql = format!(
            "INSERT INTO projects (organization_id, project_id, slug, display_name, description) VALUES ($1, $2, $3, $4, $5) RETURNING {PROJ_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &pid, &slug, &display_name, &description])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("project insert returned no row".into()))?;
        Self::map_project(&row)
    }

    pub async fn list_projects(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<Project>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {PROJ_COLS} FROM projects WHERE organization_id = $1 ORDER BY slug ASC"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_project).collect()
    }

    pub async fn create_environment(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        project_id: ProjectId,
        slug: &str,
        display_name: &str,
    ) -> Result<Environment, SmError> {
        let oid = org_id.as_uuid();
        let pid = project_id.as_uuid();
        let eid = EnvironmentId::new().as_uuid();
        let sql = format!(
            "INSERT INTO environments (organization_id, environment_id, project_id, slug, display_name) VALUES ($1, $2, $3, $4, $5) RETURNING {ENV_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &eid, &pid, &slug, &display_name])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("environment insert returned no row".into()))?;
        Self::map_env(&row)
    }

    pub async fn list_environments(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        project_id: ProjectId,
    ) -> Result<Vec<Environment>, SmError> {
        let oid = org_id.as_uuid();
        let pid = project_id.as_uuid();
        let sql = format!(
            "SELECT {ENV_COLS} FROM environments WHERE organization_id = $1 AND project_id = $2 ORDER BY slug ASC"
        );
        let res = conn
            .query_params(&sql, &[&oid, &pid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_env).collect()
    }

    pub async fn ensure_active_key_ref(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        provider_id: &str,
        key_reference: &str,
        key_version: &str,
    ) -> Result<TenantKeyRef, SmError> {
        let oid = org_id.as_uuid();
        let find_sql = format!(
            "SELECT {KEY_REF_COLS} FROM tenant_key_refs WHERE organization_id = $1 AND state = 'active' LIMIT 1"
        );
        if let Some(row) = conn
            .query_one_params(&find_sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?
        {
            return Self::map_key_ref(&row);
        }

        let kid = KeyRefId::new().as_uuid();
        let insert_sql = format!(
            "INSERT INTO tenant_key_refs (organization_id, key_ref_id, provider_id, key_reference, active_key_version, state) \
             VALUES ($1, $2, $3, $4, $5, 'active') RETURNING {KEY_REF_COLS}"
        );
        let row = conn
            .query_one_params(
                &insert_sql,
                &[&oid, &kid, &provider_id, &key_reference, &key_version],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("key ref insert returned no row".into()))?;
        Self::map_key_ref(&row)
    }
}
