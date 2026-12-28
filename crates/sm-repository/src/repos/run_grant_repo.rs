//! Harness run grant repository for bounded agentic credential delegation (`[REQ ID-04]`, `[REQ AG-03]`).

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use std::collections::BTreeMap;
use wasi_pg_client::Row;

const RUN_GRANT_COLS: &str = "organization_id, run_id, parent_run_id, subject_id, actor_id, approved_tools, allowed_bindings, max_uses, used_count, state, expires_at, created_at, revoked_at";

pub struct RunGrantRepo;

impl RunGrantRepo {
    fn map_row(row: &Row) -> Result<RunGrant, SmError> {
        let state_str = mapper::string(row, 9)?;
        let state = RunGrantState::from_db(&state_str)
            .ok_or_else(|| SmError::Internal(format!("unknown run grant state: {state_str}")))?;
        let approved_tools: Vec<String> =
            serde_json::from_value(mapper::json(row, 5)?).unwrap_or_default();
        let allowed_bindings: BTreeMap<String, SecretId> =
            serde_json::from_value(mapper::json(row, 6)?).unwrap_or_default();
        Ok(RunGrant {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            run_id: RunId::from_uuid(mapper::uuid(row, 1)?),
            parent_run_id: mapper::opt_uuid(row, 2)?.map(RunId::from_uuid),
            subject_id: PrincipalId::from_uuid(mapper::uuid(row, 3)?),
            actor_id: mapper::string(row, 4)?,
            approved_tools,
            allowed_bindings,
            max_uses: mapper::i32_(row, 7)?,
            used_count: mapper::i32_(row, 8)?,
            state,
            expires_at: mapper::ts(row, 10)?,
            created_at: mapper::ts(row, 11)?,
            revoked_at: mapper::opt_ts(row, 12)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_grant(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        run_id: RunId,
        parent_run_id: Option<RunId>,
        subject_id: PrincipalId,
        actor_id: &str,
        approved_tools: &[String],
        allowed_bindings: &BTreeMap<String, SecretId>,
        max_uses: i32,
        expires_at: jiff::Timestamp,
    ) -> Result<RunGrant, SmError> {
        let oid = org_id.as_uuid();
        let rid = run_id.as_uuid();
        let prid = parent_run_id.map(|r| r.as_uuid());
        let sid = subject_id.as_uuid();
        let tools_json =
            serde_json::to_value(approved_tools).unwrap_or_else(|_| serde_json::json!([]));
        let bindings_json =
            serde_json::to_value(allowed_bindings).unwrap_or_else(|_| serde_json::json!({}));
        let sql = format!(
            "INSERT INTO run_grants \
             (organization_id, run_id, parent_run_id, subject_id, actor_id, approved_tools, allowed_bindings, max_uses, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING {RUN_GRANT_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &rid,
                    &prid,
                    &sid,
                    &actor_id,
                    &tools_json,
                    &bindings_json,
                    &max_uses,
                    &expires_at,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("run grant insert returned no row".into()))?;
        Self::map_row(&row)
    }

    pub async fn find_grant(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        run_id: RunId,
    ) -> Result<Option<RunGrant>, SmError> {
        let oid = org_id.as_uuid();
        let rid = run_id.as_uuid();
        let sql = format!(
            "SELECT {RUN_GRANT_COLS} FROM run_grants WHERE organization_id = $1 AND run_id = $2"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &rid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_row).transpose()
    }

    pub async fn list_grants(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<RunGrant>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {RUN_GRANT_COLS} FROM run_grants WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 100"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_row).collect()
    }

    /// Atomically consume 1 use from an active, unexpired run grant.
    pub async fn consume_use(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        run_id: RunId,
    ) -> Result<RunGrant, SmError> {
        let oid = org_id.as_uuid();
        let rid = run_id.as_uuid();
        let sql = format!(
            "UPDATE run_grants SET used_count = used_count + 1 \
             WHERE organization_id = $1 AND run_id = $2 AND state = 'active' AND expires_at > NOW() AND used_count < max_uses \
             RETURNING {RUN_GRANT_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &rid])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| {
                SmError::Forbidden("run grant inactive, expired, or usage budget exhausted".into())
            })?;
        Self::map_row(&row)
    }

    /// Revoke a run grant and any active leases bound to that run (`[REQ AG-03]`).
    pub async fn revoke_grant(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        run_id: RunId,
    ) -> Result<RunGrant, SmError> {
        let oid = org_id.as_uuid();
        let rid = run_id.as_uuid();
        let sql = format!(
            "UPDATE run_grants SET state = 'revoked', revoked_at = NOW() \
             WHERE organization_id = $1 AND run_id = $2 RETURNING {RUN_GRANT_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &rid])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("run grant not found".into()))?;

        // Cascade revocation to any active leases bound to this run
        let _ = conn
            .execute_params(
                "UPDATE leases SET state = 'revoked', generation = generation + 1, updated_at = NOW() \
                 WHERE organization_id = $1 AND run_id = $2 AND state IN ('active', 'issuing')",
                &[&oid, &rid],
            )
            .await
            .map_err(mapper::pg_err)?;

        Self::map_row(&row)
    }
}
