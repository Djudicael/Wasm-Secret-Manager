//! Durable append-only audit admission repository (`[REQ AUD-01]`, `[REQ AUD-02]`).

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use wasi_pg_client::Row;

const AUDIT_COLS: &str = "event_id, schema_version, occurred_at, organization_id, subject_id, actor_id, run_id, request_id, action, resource_id, version_id, policy_revision, decision, phase, outcome, reason_code, prev_hash, event_hash";

pub struct AuditRepo;

impl AuditRepo {
    fn map_row(row: &Row) -> Result<AuditEvent, SmError> {
        let dec_str = mapper::string(row, 12)?;
        let decision = match dec_str.as_str() {
            "allow" => AuditDecision::Allow,
            _ => AuditDecision::Deny,
        };
        let phase_str = mapper::string(row, 13)?;
        let phase = match phase_str.as_str() {
            "admitted" => AuditPhase::Admitted,
            "completed" => AuditPhase::Completed,
            _ => AuditPhase::Failed,
        };
        Ok(AuditEvent {
            event_id: AuditEventId::from_uuid(mapper::uuid(row, 0)?),
            schema_version: mapper::i32_(row, 1)?,
            occurred_at: mapper::ts(row, 2)?,
            organization_id: mapper::opt_uuid(row, 3)?.map(OrganizationId::from_uuid),
            subject_id: mapper::string(row, 4)?,
            actor_id: mapper::string(row, 5)?,
            run_id: mapper::opt_uuid(row, 6)?.map(RunId::from_uuid),
            request_id: mapper::string(row, 7)?,
            action: mapper::string(row, 8)?,
            resource_id: mapper::opt_string(row, 9)?,
            version_id: mapper::opt_uuid(row, 10)?.map(VersionId::from_uuid),
            policy_revision: mapper::i64_(row, 11)?,
            decision,
            phase,
            outcome: mapper::string(row, 14)?,
            reason_code: mapper::string(row, 15)?,
            prev_hash: mapper::string(row, 16)?,
            event_hash: mapper::string(row, 17)?,
        })
    }

    pub async fn latest_hash(
        &self,
        conn: &mut Connection,
        org_id: Option<OrganizationId>,
    ) -> Result<String, SmError> {
        let oid = org_id.map(|o| o.as_uuid());
        let row = conn
            .query_one_params(
                "SELECT event_hash FROM audit_events WHERE ($1::uuid IS NULL AND organization_id IS NULL) OR organization_id = $1 ORDER BY occurred_at DESC LIMIT 1",
                &[&oid],
            )
            .await
            .map_err(mapper::pg_err)?;
        match row {
            Some(r) => mapper::string(&r, 0),
            None => Ok("genesis".to_string()),
        }
    }

    /// Persist a durable audit event. Failure here must fail-closed sensitive operations (`[REQ AUD-02]`).
    pub async fn record_event(
        &self,
        conn: &mut Connection,
        event: &AuditEvent,
    ) -> Result<(), SmError> {
        let eid = event.event_id.as_uuid();
        let oid = event.organization_id.map(|o| o.as_uuid());
        let rid = event.run_id.map(|r| r.as_uuid());
        let vid = event.version_id.map(|v| v.as_uuid());
        let dec = event.decision.as_str();
        let phase = event.phase.as_str();

        conn.execute_params(
            "INSERT INTO audit_events \
             (event_id, schema_version, occurred_at, organization_id, subject_id, actor_id, run_id, request_id, action, resource_id, version_id, policy_revision, decision, phase, outcome, reason_code, prev_hash, event_hash) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)",
            &[
                &eid,
                &event.schema_version,
                &event.occurred_at,
                &oid,
                &event.subject_id,
                &event.actor_id,
                &rid,
                &event.request_id,
                &event.action,
                &event.resource_id,
                &vid,
                &event.policy_revision,
                &dec,
                &phase,
                &event.outcome,
                &event.reason_code,
                &event.prev_hash,
                &event.event_hash,
            ],
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "durable audit admission failed");
            SmError::Unavailable("durable audit pipeline unavailable".into())
        })?;
        Ok(())
    }

    pub async fn list_events(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        action_filter: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<AuditEvent>, i64), SmError> {
        let oid = org_id.as_uuid();
        let count_row = conn
            .query_one_params(
                "SELECT COUNT(*) FROM audit_events WHERE organization_id = $1 AND ($2::text IS NULL OR action = $2)",
                &[&oid, &action_filter],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("audit count failed".into()))?;
        let total = mapper::i64_(&count_row, 0)?;

        let sql = format!(
            "SELECT {AUDIT_COLS} FROM audit_events WHERE organization_id = $1 AND ($2::text IS NULL OR action = $2) \
             ORDER BY occurred_at DESC LIMIT $3 OFFSET $4"
        );
        let res = conn
            .query_params(&sql, &[&oid, &action_filter, &limit, &offset])
            .await
            .map_err(mapper::pg_err)?;
        let items = res
            .into_rows()
            .iter()
            .map(Self::map_row)
            .collect::<Result<Vec<_>, _>>()?;
        Ok((items, total))
    }

    pub async fn list_events_chronological(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        limit: i64,
    ) -> Result<Vec<AuditEvent>, SmError> {
        let oid = org_id.as_uuid();
        let sql = format!(
            "SELECT {AUDIT_COLS} FROM audit_events WHERE organization_id = $1 ORDER BY occurred_at ASC, event_id ASC LIMIT $2"
        );
        let res = conn
            .query_params(&sql, &[&oid, &limit])
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_row).collect()
    }
}
