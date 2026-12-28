//! Dynamic engine configs, engine roles, and durable lease lifecycle repository.

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use wasi_pg_client::Row;

const ENGINE_COLS: &str = "organization_id, engine_id, name, engine_type, credential_secret_id, config_metadata, allowed_destinations, enabled, created_at, updated_at";
const ROLE_COLS: &str = "organization_id, role_id, engine_id, name, allowed_operations, default_ttl_seconds, max_ttl_seconds, renewable, created_at, updated_at";
const LEASE_COLS: &str = "organization_id, lease_id, role_id, subject_id, actor_id, run_id, provider_resource_ref, issue_operation_id, state, renewable, generation, expires_at, max_expires_at, retry_count, created_at, updated_at";

pub struct LeaseRepo;

impl LeaseRepo {
    fn map_engine(row: &Row) -> Result<EngineConfig, SmError> {
        let et_str = mapper::string(row, 3)?;
        let engine_type = EngineType::from_db(&et_str)
            .ok_or_else(|| SmError::Internal(format!("unknown engine type: {et_str}")))?;
        let allowed_destinations: Vec<String> =
            serde_json::from_value(mapper::json(row, 6)?).unwrap_or_default();
        Ok(EngineConfig {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            engine_id: EngineId::from_uuid(mapper::uuid(row, 1)?),
            name: mapper::string(row, 2)?,
            engine_type,
            credential_secret_id: mapper::opt_uuid(row, 4)?.map(SecretId::from_uuid),
            config_metadata: mapper::json(row, 5)?,
            allowed_destinations,
            enabled: mapper::bool_(row, 7)?,
            created_at: mapper::ts(row, 8)?,
            updated_at: mapper::ts(row, 9)?,
        })
    }

    fn map_role(row: &Row) -> Result<EngineRole, SmError> {
        let allowed_operations: Vec<String> =
            serde_json::from_value(mapper::json(row, 4)?).unwrap_or_default();
        Ok(EngineRole {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            role_id: RoleId::from_uuid(mapper::uuid(row, 1)?),
            engine_id: EngineId::from_uuid(mapper::uuid(row, 2)?),
            name: mapper::string(row, 3)?,
            allowed_operations,
            default_ttl_seconds: mapper::i32_(row, 5)?,
            max_ttl_seconds: mapper::i32_(row, 6)?,
            renewable: mapper::bool_(row, 7)?,
            created_at: mapper::ts(row, 8)?,
            updated_at: mapper::ts(row, 9)?,
        })
    }

    fn map_lease(row: &Row) -> Result<Lease, SmError> {
        let state_str = mapper::string(row, 8)?;
        let state = LeaseState::from_db(&state_str)
            .ok_or_else(|| SmError::Internal(format!("unknown lease state: {state_str}")))?;
        Ok(Lease {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            lease_id: LeaseId::from_uuid(mapper::uuid(row, 1)?),
            role_id: RoleId::from_uuid(mapper::uuid(row, 2)?),
            subject_id: PrincipalId::from_uuid(mapper::uuid(row, 3)?),
            actor_id: mapper::opt_string(row, 4)?,
            run_id: mapper::opt_uuid(row, 5)?.map(RunId::from_uuid),
            provider_resource_ref: mapper::string(row, 6)?,
            issue_operation_id: mapper::uuid(row, 7)?,
            state,
            renewable: mapper::bool_(row, 9)?,
            generation: mapper::i64_(row, 10)?,
            expires_at: mapper::ts(row, 11)?,
            max_expires_at: mapper::ts(row, 12)?,
            retry_count: mapper::i32_(row, 13)?,
            created_at: mapper::ts(row, 14)?,
            updated_at: mapper::ts(row, 15)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_engine(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        name: &str,
        engine_type: EngineType,
        credential_secret_id: Option<SecretId>,
        config_metadata: &serde_json::Value,
        allowed_destinations: &[String],
    ) -> Result<EngineConfig, SmError> {
        let oid = org_id.as_uuid();
        let eid = EngineId::new().as_uuid();
        let et_str = engine_type.as_str();
        let cred_sid = credential_secret_id.map(|s| s.as_uuid());
        let dest_json =
            serde_json::to_value(allowed_destinations).unwrap_or_else(|_| serde_json::json!([]));
        let sql = format!(
            "INSERT INTO engine_configs (organization_id, engine_id, name, engine_type, credential_secret_id, config_metadata, allowed_destinations) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING {ENGINE_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &eid,
                    &name,
                    &et_str,
                    &cred_sid,
                    config_metadata,
                    &dest_json,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("engine insert returned no row".into()))?;
        Self::map_engine(&row)
    }

    pub async fn list_engines(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<EngineConfig>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {ENGINE_COLS} FROM engine_configs WHERE organization_id = $1 ORDER BY created_at DESC"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_engine).collect()
    }

    pub async fn list_roles(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<EngineRole>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {ROLE_COLS} FROM engine_roles WHERE organization_id = $1 ORDER BY created_at DESC"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_role).collect()
    }

    pub async fn list_expired_active_leases(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<Lease>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {LEASE_COLS} FROM leases WHERE organization_id = $1 AND state IN ('active', 'issuing') AND expires_at <= NOW() ORDER BY expires_at ASC LIMIT 50"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_lease).collect()
    }

    pub async fn find_engine(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        engine_id: EngineId,
    ) -> Result<Option<EngineConfig>, SmError> {
        let oid = org_id.as_uuid();
        let eid = engine_id.as_uuid();
        let sql = format!(
            "SELECT {ENGINE_COLS} FROM engine_configs WHERE organization_id = $1 AND engine_id = $2"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &eid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_engine).transpose()
    }

    pub async fn find_engine_by_name(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        name: &str,
    ) -> Result<Option<EngineConfig>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {ENGINE_COLS} FROM engine_configs WHERE organization_id = $1 AND name = $2 AND enabled = TRUE"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &name])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_engine).transpose()
    }

    pub async fn find_lease(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        lease_id: LeaseId,
    ) -> Result<Option<Lease>, SmError> {
        let oid = org_id.as_uuid();
        let lid = lease_id.as_uuid();
        let sql =
            format!("SELECT {LEASE_COLS} FROM leases WHERE organization_id = $1 AND lease_id = $2");
        let row = conn
            .query_one_params(&sql, &[&oid, &lid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_lease).transpose()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_role(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        engine_id: EngineId,
        name: &str,
        allowed_operations: &[String],
        default_ttl_seconds: i32,
        max_ttl_seconds: i32,
        renewable: bool,
    ) -> Result<EngineRole, SmError> {
        let oid = org_id.as_uuid();
        let rid = RoleId::new().as_uuid();
        let eid = engine_id.as_uuid();
        let ops_json =
            serde_json::to_value(allowed_operations).unwrap_or_else(|_| serde_json::json!([]));
        let sql = format!(
            "INSERT INTO engine_roles (organization_id, role_id, engine_id, name, allowed_operations, default_ttl_seconds, max_ttl_seconds, renewable) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {ROLE_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &rid,
                    &eid,
                    &name,
                    &ops_json,
                    &default_ttl_seconds,
                    &max_ttl_seconds,
                    &renewable,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("role insert returned no row".into()))?;
        Self::map_role(&row)
    }

    pub async fn find_role(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        role_id: RoleId,
    ) -> Result<Option<EngineRole>, SmError> {
        let oid = org_id.as_uuid();
        let rid = role_id.as_uuid();
        let sql = format!(
            "SELECT {ROLE_COLS} FROM engine_roles WHERE organization_id = $1 AND role_id = $2"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &rid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_role).transpose()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_lease(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        role_id: RoleId,
        subject_id: PrincipalId,
        actor_id: Option<&str>,
        run_id: Option<RunId>,
        provider_resource_ref: &str,
        renewable: bool,
        expires_at: jiff::Timestamp,
        max_expires_at: jiff::Timestamp,
    ) -> Result<Lease, SmError> {
        let oid = org_id.as_uuid();
        let lid = LeaseId::new().as_uuid();
        let rid = role_id.as_uuid();
        let sid = subject_id.as_uuid();
        let run = run_id.map(|r| r.as_uuid());
        let op_id = uuid::Uuid::now_v7();
        let sql = format!(
            "INSERT INTO leases \
             (organization_id, lease_id, role_id, subject_id, actor_id, run_id, provider_resource_ref, issue_operation_id, state, renewable, expires_at, max_expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'active', $9, $10, $11) RETURNING {LEASE_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &lid,
                    &rid,
                    &sid,
                    &actor_id,
                    &run,
                    &provider_resource_ref,
                    &op_id,
                    &renewable,
                    &expires_at,
                    &max_expires_at,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("lease insert returned no row".into()))?;
        Self::map_lease(&row)
    }

    pub async fn list_leases(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<Lease>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {LEASE_COLS} FROM leases WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 100"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_lease).collect()
    }

    pub async fn renew_lease(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        lease_id: LeaseId,
        new_expires_at: jiff::Timestamp,
    ) -> Result<Lease, SmError> {
        let oid = org_id.as_uuid();
        let lid = lease_id.as_uuid();
        let sql = format!(
            "UPDATE leases SET expires_at = LEAST($3, max_expires_at), generation = generation + 1, updated_at = NOW() \
             WHERE organization_id = $1 AND lease_id = $2 AND state = 'active' AND renewable = TRUE AND expires_at > NOW() \
             RETURNING {LEASE_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &lid, &new_expires_at])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| {
                SmError::Conflict(
                    "lease cannot be renewed (inactive, expired, or non-renewable)".into(),
                )
            })?;
        Self::map_lease(&row)
    }

    pub async fn revoke_lease(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        lease_id: LeaseId,
    ) -> Result<Lease, SmError> {
        let oid = org_id.as_uuid();
        let lid = lease_id.as_uuid();
        let sql = format!(
            "UPDATE leases SET state = 'revoked', generation = generation + 1, updated_at = NOW() \
             WHERE organization_id = $1 AND lease_id = $2 AND state <> 'revoked' \
             RETURNING {LEASE_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &lid])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("lease not found or already revoked".into()))?;
        Self::map_lease(&row)
    }
}
