//! Two-person approval workflows, signed audit checkpoints, and SIEM outbox repository.

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use wasi_pg_client::Row;

const APPROVAL_COLS: &str = "organization_id, approval_id, requester_id, approver_id, action, resource_id, version_id, policy_revision, reason, state, expires_at, decided_at, created_at";
const CHECKPOINT_COLS: &str = "organization_id, checkpoint_id, event_count, latest_event_hash, checkpoint_signature, created_by, created_at";

pub struct GovernanceRepo;

impl GovernanceRepo {
    fn map_approval(row: &Row) -> Result<ApprovalRequest, SmError> {
        let state_str = mapper::string(row, 9)?;
        let state = ApprovalState::from_db(&state_str)
            .ok_or_else(|| SmError::Internal(format!("unknown approval state: {state_str}")))?;
        Ok(ApprovalRequest {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            approval_id: ApprovalId::from_uuid(mapper::uuid(row, 1)?),
            requester_id: PrincipalId::from_uuid(mapper::uuid(row, 2)?),
            approver_id: mapper::opt_uuid(row, 3)?.map(PrincipalId::from_uuid),
            action: mapper::string(row, 4)?,
            resource_id: mapper::string(row, 5)?,
            version_id: mapper::opt_uuid(row, 6)?.map(VersionId::from_uuid),
            policy_revision: mapper::i64_(row, 7)?,
            reason: mapper::string(row, 8)?,
            state,
            expires_at: mapper::ts(row, 10)?,
            decided_at: mapper::opt_ts(row, 11)?,
            created_at: mapper::ts(row, 12)?,
        })
    }

    fn map_checkpoint(row: &Row) -> Result<AuditCheckpoint, SmError> {
        Ok(AuditCheckpoint {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            checkpoint_id: CheckpointId::from_uuid(mapper::uuid(row, 1)?),
            event_count: mapper::i64_(row, 2)?,
            latest_event_hash: mapper::string(row, 3)?,
            checkpoint_signature: mapper::string(row, 4)?,
            created_by: PrincipalId::from_uuid(mapper::uuid(row, 5)?),
            created_at: mapper::ts(row, 6)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_approval(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        requester_id: PrincipalId,
        action: &str,
        resource_id: &str,
        version_id: Option<VersionId>,
        policy_revision: i64,
        reason: &str,
        expires_at: jiff::Timestamp,
    ) -> Result<ApprovalRequest, SmError> {
        let oid = org_id.as_uuid();
        let aid = ApprovalId::new().as_uuid();
        let req_id = requester_id.as_uuid();
        let vid = version_id.map(|v| v.as_uuid());
        let sql = format!(
            "INSERT INTO approval_requests \
             (organization_id, approval_id, requester_id, action, resource_id, version_id, policy_revision, reason, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING {APPROVAL_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &aid,
                    &req_id,
                    &action,
                    &resource_id,
                    &vid,
                    &policy_revision,
                    &reason,
                    &expires_at,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("approval insert returned no row".into()))?;
        Self::map_approval(&row)
    }

    pub async fn list_approvals(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<ApprovalRequest>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {APPROVAL_COLS} FROM approval_requests WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 100"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_approval).collect()
    }

    /// Approve or reject a pending request; strictly enforces `approver_id <> requester_id` (no self-approval).
    pub async fn decide_approval(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        approval_id: ApprovalId,
        approver_id: PrincipalId,
        approve: bool,
    ) -> Result<ApprovalRequest, SmError> {
        let oid = org_id.as_uuid();
        let aid = approval_id.as_uuid();
        let app_id = approver_id.as_uuid();
        let new_state = if approve { "approved" } else { "rejected" };

        // Check requester first to give a clear 403 on self-approval attempt
        let existing = conn
            .query_one_params(
                "SELECT requester_id, state FROM approval_requests WHERE organization_id = $1 AND approval_id = $2",
                &[&oid, &aid],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::NotFound("approval request not found".into()))?;
        let requester = mapper::uuid(&existing, 0)?;
        let current_state = mapper::string(&existing, 1)?;
        if requester == app_id {
            return Err(SmError::Forbidden(
                "self-approval is forbidden; a distinct approver is required".into(),
            ));
        }
        if current_state != "pending" {
            return Err(SmError::Conflict(format!(
                "approval request is already '{current_state}'"
            )));
        }

        let sql = format!(
            "UPDATE approval_requests SET approver_id = $3, state = $4, decided_at = NOW() \
             WHERE organization_id = $1 AND approval_id = $2 AND state = 'pending' AND expires_at > NOW() \
             RETURNING {APPROVAL_COLS}"
        );
        let row = conn
            .query_one_params(&sql, &[&oid, &aid, &app_id, &new_state])
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| {
                SmError::Conflict("approval request expired or already decided".into())
            })?;
        Self::map_approval(&row)
    }

    pub async fn create_checkpoint(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        event_count: i64,
        latest_event_hash: &str,
        checkpoint_signature: &str,
        created_by: PrincipalId,
    ) -> Result<AuditCheckpoint, SmError> {
        let oid = org_id.as_uuid();
        let cid = CheckpointId::new().as_uuid();
        let by = created_by.as_uuid();
        let sql = format!(
            "INSERT INTO audit_checkpoints \
             (organization_id, checkpoint_id, event_count, latest_event_hash, checkpoint_signature, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6) RETURNING {CHECKPOINT_COLS}"
        );
        let row = conn
            .query_one_params(
                &sql,
                &[
                    &oid,
                    &cid,
                    &event_count,
                    &latest_event_hash,
                    &checkpoint_signature,
                    &by,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("checkpoint insert returned no row".into()))?;
        Self::map_checkpoint(&row)
    }

    pub async fn list_checkpoints(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<AuditCheckpoint>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {CHECKPOINT_COLS} FROM audit_checkpoints WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 20"
        );
        let res = conn
            .query_params(&sql, &[&oid])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_checkpoint).collect()
    }
}
