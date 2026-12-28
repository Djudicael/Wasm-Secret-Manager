//! Scoped idempotency record repository (`[REQ DB-02]`).
//! Stores keyed MAC fingerprints and non-secret metadata responses only; never caches plaintext.

use crate::connection::Connection;
use crate::mapper;
use sm_core::{OrganizationId, PrincipalId, SmError};

#[derive(Debug, Clone)]
pub struct IdempotencyRecord {
    pub request_mac: String,
    pub response_status: i32,
    pub response_body: serde_json::Value,
}

pub struct IdempotencyRepo;

impl IdempotencyRepo {
    pub async fn find(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        key: &str,
        principal_id: PrincipalId,
        action: &str,
    ) -> Result<Option<IdempotencyRecord>, SmError> {
        let oid = org_id.as_uuid();
        let pid = principal_id.as_uuid();
        let row = conn
            .query_one_params(
                "SELECT request_mac, response_status, response_body FROM idempotency_records \
                 WHERE organization_id = $1 AND idempotency_key = $2 AND principal_id = $3 AND action = $4 AND expires_at > NOW()",
                &[&oid, &key, &pid, &action],
            )
            .await
            .map_err(mapper::pg_err)?;
        match row {
            Some(r) => Ok(Some(IdempotencyRecord {
                request_mac: mapper::string(&r, 0)?,
                response_status: mapper::i32_(&r, 1)?,
                response_body: mapper::json(&r, 2)?,
            })),
            None => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn save(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        key: &str,
        principal_id: PrincipalId,
        action: &str,
        resource_path: &str,
        request_mac: &str,
        response_status: i32,
        response_body: &serde_json::Value,
    ) -> Result<(), SmError> {
        let oid = org_id.as_uuid();
        let pid = principal_id.as_uuid();
        conn.execute_params(
            "INSERT INTO idempotency_records \
             (organization_id, idempotency_key, principal_id, action, resource_path, request_mac, response_status, response_body, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW() + INTERVAL '24 hours') \
             ON CONFLICT (organization_id, idempotency_key, principal_id, action) DO NOTHING",
            &[
                &oid,
                &key,
                &pid,
                &action,
                &resource_path,
                &request_mac,
                &response_status,
                response_body,
            ],
        )
        .await
        .map_err(mapper::pg_err)?;
        Ok(())
    }
}
