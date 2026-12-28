//! Secrets, immutable encrypted secret versions, mutable aliases, and rotation jobs repository.

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use std::collections::BTreeMap;
use wasi_pg_client::Row;

const SECRET_COLS: &str = "organization_id, secret_id, project_id, environment_id, name, description, payload_type, labels, next_version, revision, created_at, updated_at";
const VERSION_META_COLS: &str = "organization_id, secret_id, version_id, version_number, state, kek_provider_id, kek_reference, kek_version, payload_size_bytes, destroy_scheduled_at, destroyed_at, created_by, created_at, updated_at";
const ALIAS_COLS: &str = "organization_id, secret_id, alias_name, version_id, revision, updated_at";
const ROTATION_COLS: &str = "organization_id, job_id, secret_id, operation_id, state, target_version_id, initiated_by, attempt_count, last_error_code, created_at, updated_at";

pub struct SecretRepo;

impl SecretRepo {
    fn map_secret(row: &Row) -> Result<Secret, SmError> {
        let labels: BTreeMap<String, String> =
            serde_json::from_value(mapper::json(row, 7)?).unwrap_or_default();
        Ok(Secret {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            secret_id: SecretId::from_uuid(mapper::uuid(row, 1)?),
            project_id: ProjectId::from_uuid(mapper::uuid(row, 2)?),
            environment_id: EnvironmentId::from_uuid(mapper::uuid(row, 3)?),
            name: mapper::string(row, 4)?,
            description: mapper::string(row, 5)?,
            payload_type: mapper::string(row, 6)?,
            labels,
            next_version: mapper::i64_(row, 8)?,
            revision: mapper::i64_(row, 9)?,
            created_at: mapper::ts(row, 10)?,
            updated_at: mapper::ts(row, 11)?,
        })
    }

    fn map_version_meta(row: &Row) -> Result<SecretVersionMetadata, SmError> {
        let state_str = mapper::string(row, 4)?;
        let state = VersionState::from_db(&state_str)
            .ok_or_else(|| SmError::Internal(format!("unknown version state: {state_str}")))?;
        Ok(SecretVersionMetadata {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            secret_id: SecretId::from_uuid(mapper::uuid(row, 1)?),
            version_id: VersionId::from_uuid(mapper::uuid(row, 2)?),
            version_number: mapper::i64_(row, 3)?,
            state,
            kek_provider_id: mapper::string(row, 5)?,
            kek_reference: mapper::string(row, 6)?,
            kek_version: mapper::string(row, 7)?,
            payload_size_bytes: mapper::i32_(row, 8)?,
            destroy_scheduled_at: mapper::opt_ts(row, 9)?,
            destroyed_at: mapper::opt_ts(row, 10)?,
            created_by: mapper::opt_uuid(row, 11)?.map(PrincipalId::from_uuid),
            created_at: mapper::ts(row, 12)?,
            updated_at: mapper::ts(row, 13)?,
        })
    }

    fn map_alias(row: &Row) -> Result<SecretAlias, SmError> {
        Ok(SecretAlias {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            secret_id: SecretId::from_uuid(mapper::uuid(row, 1)?),
            alias_name: mapper::string(row, 2)?,
            version_id: VersionId::from_uuid(mapper::uuid(row, 3)?),
            revision: mapper::i64_(row, 4)?,
            updated_at: mapper::ts(row, 5)?,
        })
    }

    fn map_rotation(row: &Row) -> Result<RotationJob, SmError> {
        Ok(RotationJob {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            job_id: RotationJobId::from_uuid(mapper::uuid(row, 1)?),
            secret_id: SecretId::from_uuid(mapper::uuid(row, 2)?),
            operation_id: mapper::uuid(row, 3)?,
            state: mapper::string(row, 4)?,
            target_version_id: mapper::opt_uuid(row, 5)?.map(VersionId::from_uuid),
            initiated_by: PrincipalId::from_uuid(mapper::uuid(row, 6)?),
            attempt_count: mapper::i32_(row, 7)?,
            last_error_code: mapper::opt_string(row, 8)?,
            created_at: mapper::ts(row, 9)?,
            updated_at: mapper::ts(row, 10)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_secret(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        project_id: ProjectId,
        environment_id: EnvironmentId,
        name: &str,
        description: &str,
        payload_type: &str,
        labels: &BTreeMap<String, String>,
    ) -> Result<Secret, SmError> {
        let oid = org_id.as_uuid();
        let sid = SecretId::new().as_uuid();
        let pid = project_id.as_uuid();
        let eid = environment_id.as_uuid();
        let labels_json = serde_json::to_value(labels).unwrap_or_else(|_| serde_json::json!({}));
        let sql = format!(
            "INSERT INTO secrets (organization_id, secret_id, project_id, environment_id, name, description, payload_type, labels) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {SECRET_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &sid,
                    &pid,
                    &eid,
                    &name,
                    &description,
                    &payload_type,
                    &labels_json,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("secret insert returned no row".into()))?;
        Self::map_secret(&row)
    }

    pub async fn find_secret(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
    ) -> Result<Option<Secret>, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let sql = format!(
            "SELECT {SECRET_COLS} FROM secrets WHERE organization_id = $1 AND secret_id = $2"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &sid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_secret).transpose()
    }

    pub async fn list_secrets(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        project_id: Option<ProjectId>,
        environment_id: Option<EnvironmentId>,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<Secret>, i64), SmError> {
        let oid = org_id.as_uuid();
        let pid = project_id.map(|p| p.as_uuid());
        let eid = environment_id.map(|e| e.as_uuid());

        let count_row = conn
            .query_one_params(
                "SELECT COUNT(*) FROM secrets WHERE organization_id = $1 \
                 AND ($2::uuid IS NULL OR project_id = $2) \
                 AND ($3::uuid IS NULL OR environment_id = $3)",
                &[&oid, &pid, &eid],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("count failed".into()))?;
        let total = mapper::i64_(&count_row, 0)?;

        let sql = format!(
            "SELECT {SECRET_COLS} FROM secrets WHERE organization_id = $1 \
             AND ($2::uuid IS NULL OR project_id = $2) \
             AND ($3::uuid IS NULL OR environment_id = $3) \
             ORDER BY created_at DESC LIMIT $4 OFFSET $5"
        );
        let res = conn
            .query_params(&sql, &[&oid, &pid, &eid, &limit, &offset])
            .await
            .map_err(mapper::pg_err)?;
        let items = res
            .into_rows()
            .iter()
            .map(Self::map_secret)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, total))
    }

    /// Atomically allocate the next monotonic version number for a secret (`SELECT ... FOR UPDATE`).
    pub async fn allocate_version_number(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
    ) -> Result<i64, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let row = conn
            .query_one_params(
                "UPDATE secrets SET next_version = next_version + 1, revision = revision + 1, updated_at = NOW() \
                 WHERE organization_id = $1 AND secret_id = $2 RETURNING next_version - 1",
                &[&oid, &sid],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("secret not found".into()))?;
        mapper::i64_(&row, 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_version(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
        version_id: VersionId,
        version_number: i64,
        envelope: &[u8],
        kek_provider_id: &str,
        kek_reference: &str,
        kek_version: &str,
        payload_size_bytes: i32,
        created_by: PrincipalId,
    ) -> Result<SecretVersionMetadata, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let vid = version_id.as_uuid();
        let by = created_by.as_uuid();
        let sql = format!(
            "INSERT INTO secret_versions \
             (organization_id, secret_id, version_id, version_number, state, envelope, kek_provider_id, kek_reference, kek_version, payload_size_bytes, created_by) \
             VALUES ($1, $2, $3, $4, 'enabled', $5, $6, $7, $8, $9, $10) \
             RETURNING {VERSION_META_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &sid,
                    &vid,
                    &version_number,
                    &envelope,
                    &kek_provider_id,
                    &kek_reference,
                    &kek_version,
                    &payload_size_bytes,
                    &by,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("version insert returned no row".into()))?;
        Self::map_version_meta(&row)
    }

    pub async fn list_versions(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
    ) -> Result<Vec<SecretVersionMetadata>, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let sql = format!(
            "SELECT {VERSION_META_COLS} FROM secret_versions WHERE organization_id = $1 AND secret_id = $2 ORDER BY version_number DESC"
        );
        let res = conn
            .query_params(&sql, &[&oid, &sid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_version_meta).collect()
    }

    pub async fn find_version_metadata(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
        version_id: VersionId,
    ) -> Result<Option<SecretVersionMetadata>, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let vid = version_id.as_uuid();
        let sql = format!(
            "SELECT {VERSION_META_COLS} FROM secret_versions WHERE organization_id = $1 AND secret_id = $2 AND version_id = $3"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &sid, &vid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_version_meta).transpose()
    }

    /// Fetch version metadata + encrypted envelope bytes for authorized decryption.
    pub async fn load_version_envelope(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
        version_id: VersionId,
    ) -> Result<Option<(SecretVersionMetadata, Option<Vec<u8>>)>, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let vid = version_id.as_uuid();
        let sql = format!(
            "SELECT {VERSION_META_COLS}, envelope FROM secret_versions WHERE organization_id = $1 AND secret_id = $2 AND version_id = $3"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &sid, &vid])
            .await
            .map_err(mapper::pg_err)?;
        match row {
            Some(r) => {
                let meta = Self::map_version_meta(&r)?;
                let env = mapper::opt_bytes(&r, 14)?;
                Ok(Some((meta, env)))
            }
            None => Ok(None),
        }
    }

    pub async fn update_version_state(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
        version_id: VersionId,
        new_state: VersionState,
    ) -> Result<SecretVersionMetadata, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let vid = version_id.as_uuid();
        let state_str = new_state.as_str();
        let sql = if new_state == VersionState::Destroyed {
            format!(
                "UPDATE secret_versions SET state = 'destroyed', envelope = NULL, destroyed_at = NOW(), updated_at = NOW() \
                 WHERE organization_id = $1 AND secret_id = $2 AND version_id = $3 RETURNING {VERSION_META_COLS}"
            )
        } else if new_state == VersionState::DestroyPending {
            format!(
                "UPDATE secret_versions SET state = 'destroy-pending', destroy_scheduled_at = NOW() + INTERVAL '24 hours', updated_at = NOW() \
                 WHERE organization_id = $1 AND secret_id = $2 AND version_id = $3 RETURNING {VERSION_META_COLS}"
            )
        } else {
            format!(
                "UPDATE secret_versions SET state = $4, destroy_scheduled_at = NULL, updated_at = NOW() \
                 WHERE organization_id = $1 AND secret_id = $2 AND version_id = $3 RETURNING {VERSION_META_COLS}"
            )
        };

        let row = if matches!(
            new_state,
            VersionState::Destroyed | VersionState::DestroyPending
        ) {
            conn.query_one_params(&sql, &[&oid, &sid, &vid]).await
        } else {
            conn.query_one_params(&sql, &[&oid, &sid, &vid, &state_str])
                .await
        }
        .map_err(mapper::pg_err)?
        .ok_or_else(|| SmError::NotFound("secret version not found".into()))?;

        Self::map_version_meta(&row)
    }

    pub async fn upsert_alias(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
        alias_name: &str,
        version_id: VersionId,
        expected_revision: Option<i64>,
    ) -> Result<SecretAlias, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let vid = version_id.as_uuid();

        if let Some(rev) = expected_revision {
            let sql = format!(
                "UPDATE secret_aliases SET version_id = $4, revision = revision + 1, updated_at = NOW() \
                 WHERE organization_id = $1 AND secret_id = $2 AND alias_name = $3 AND revision = $5 \
                 RETURNING {ALIAS_COLS}"
            );
            let row = conn
                .query_one_params(&sql, &[&oid, &sid, &alias_name, &vid, &rev])
                .await
                .map_err(mapper::pg_err)?
                .ok_or_else(|| SmError::PreconditionFailed("alias revision mismatch".into()))?;
            Self::map_alias(&row)
        } else {
            let sql = format!(
                "INSERT INTO secret_aliases (organization_id, secret_id, alias_name, version_id) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (organization_id, secret_id, alias_name) \
                 DO UPDATE SET version_id = EXCLUDED.version_id, revision = secret_aliases.revision + 1, updated_at = NOW() \
                 RETURNING {ALIAS_COLS}"
            );
            let row = conn
                .query_one_params(&sql, &[&oid, &sid, &alias_name, &vid])
                .await
                .map_err(mapper::pg_err)?
                .ok_or_else(|| SmError::Internal("alias upsert returned no row".into()))?;
            Self::map_alias(&row)
        }
    }

    pub async fn list_aliases(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
    ) -> Result<Vec<SecretAlias>, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let sql = format!(
            "SELECT {ALIAS_COLS} FROM secret_aliases WHERE organization_id = $1 AND secret_id = $2 ORDER BY alias_name ASC"
        );
        let res = conn
            .query_params(&sql, &[&oid, &sid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_alias).collect()
    }

    /// Resolve the active enabled version for a secret (via `current` alias if present, else latest enabled version).
    pub async fn resolve_active_version_id(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
    ) -> Result<Option<VersionId>, SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let alias_row = conn
            .query_one_params(
                "SELECT a.version_id FROM secret_aliases a \
                 INNER JOIN secret_versions v ON v.organization_id = a.organization_id AND v.secret_id = a.secret_id AND v.version_id = a.version_id \
                 WHERE a.organization_id = $1 AND a.secret_id = $2 AND a.alias_name = 'current' AND v.state = 'enabled'",
                &[&oid, &sid],
            )
            .await
            .map_err(mapper::pg_err)?;
        if let Some(r) = alias_row {
            return Ok(Some(VersionId::from_uuid(mapper::uuid(&r, 0)?)));
        }

        let latest_row = conn
            .query_one_params(
                "SELECT version_id FROM secret_versions WHERE organization_id = $1 AND secret_id = $2 AND state = 'enabled' ORDER BY version_number DESC LIMIT 1",
                &[&oid, &sid],
            )
            .await
            .map_err(mapper::pg_err)?;
        match latest_row {
            Some(r) => Ok(Some(VersionId::from_uuid(mapper::uuid(&r, 0)?))),
            None => Ok(None),
        }
    }

    pub async fn create_rotation_job(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
        initiated_by: PrincipalId,
    ) -> Result<RotationJob, SmError> {
        let oid = org_id.as_uuid();
        let jid = RotationJobId::new().as_uuid();
        let sid = secret_id.as_uuid();
        let op_id = uuid::Uuid::now_v7();
        let by = initiated_by.as_uuid();
        let sql = format!(
            "INSERT INTO rotation_jobs (organization_id, job_id, secret_id, operation_id, state, initiated_by) \
             VALUES ($1, $2, $3, $4, 'scheduled', $5) RETURNING {ROTATION_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &jid, &sid, &op_id, &by])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("rotation job insert returned no row".into()))?;
        Self::map_rotation(&row)
    }

    pub async fn list_rotation_jobs(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<RotationJob>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {ROTATION_COLS} FROM rotation_jobs WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 50"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_rotation).collect()
    }

    pub async fn find_rotation_job(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        job_id: RotationJobId,
    ) -> Result<Option<RotationJob>, SmError> {
        let oid = org_id.as_uuid();
        let jid = job_id.as_uuid();
        let sql = format!(
            "SELECT {ROTATION_COLS} FROM rotation_jobs WHERE organization_id = $1 AND job_id = $2"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &jid])
            .await
            .map_err(mapper::pg_err)?;
        row.as_ref().map(Self::map_rotation).transpose()
    }

    pub async fn update_rotation_job(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        job_id: RotationJobId,
        new_state: &str,
        target_version_id: Option<VersionId>,
    ) -> Result<RotationJob, SmError> {
        let oid = org_id.as_uuid();
        let jid = job_id.as_uuid();
        let vid = target_version_id.map(|v| v.as_uuid());
        let sql = format!(
            "UPDATE rotation_jobs SET state = $3, target_version_id = COALESCE($4, target_version_id), attempt_count = attempt_count + 1, updated_at = NOW() \
             WHERE organization_id = $1 AND job_id = $2 RETURNING {ROTATION_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &jid, &new_state, &vid])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("rotation job not found".into()))?;
        Self::map_rotation(&row)
    }

    /// List all non-destroyed encrypted envelopes in an organization for KEK re-wrap.
    pub async fn list_envelopes_for_rewrap(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<(SecretId, VersionId, String, Vec<u8>)>, SmError> {
        let oid = org_id.as_uuid();
        let res = conn
            .query_params(
                "SELECT v.secret_id, v.version_id, s.payload_type, v.envelope \
                 FROM secret_versions v \
                 INNER JOIN secrets s ON s.organization_id = v.organization_id AND s.secret_id = v.secret_id \
                 WHERE v.organization_id = $1 AND v.state <> 'destroyed' AND v.envelope IS NOT NULL",
                &[&oid],
            )
            .await
            .map_err(mapper::pg_err)?;
        let mut out = Vec::new();
        for row in res.into_rows() {
            out.push((
                SecretId::from_uuid(mapper::uuid(&row, 0)?),
                VersionId::from_uuid(mapper::uuid(&row, 1)?),
                mapper::string(&row, 2)?,
                mapper::bytes(&row, 3)?,
            ));
        }
        Ok(out)
    }

    pub async fn update_version_envelope(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        secret_id: SecretId,
        version_id: VersionId,
        envelope: &[u8],
        kek_version: &str,
    ) -> Result<(), SmError> {
        let oid = org_id.as_uuid();
        let sid = secret_id.as_uuid();
        let vid = version_id.as_uuid();
        conn.execute_params(
            "UPDATE secret_versions SET envelope = $4, kek_version = $5, updated_at = NOW() \
             WHERE organization_id = $1 AND secret_id = $2 AND version_id = $3 AND state <> 'destroyed'",
            &[&oid, &sid, &vid, &envelope, &kek_version],
        )
        .await
        .map_err(mapper::pg_err)?;
        Ok(())
    }
}
