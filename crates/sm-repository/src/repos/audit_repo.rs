//! Durable append-only audit admission repository (`[REQ AUD-01]`, `[REQ AUD-02]`).

use crate::connection::Connection;
use crate::mapper;
use sm_core::*;
use wasi_pg_client::Row;

const AUDIT_COLS: &str = "event_id, schema_version, occurred_at, organization_id, subject_id, actor_id, run_id, request_id, action, resource_id, version_id, policy_revision, decision, phase, outcome, reason_code, prev_hash, event_hash, client_ip, mtls_thumbprint, trace_id";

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
            client_ip: mapper::opt_string(row, 18)?,
            mtls_thumbprint: mapper::opt_string(row, 19)?,
            trace_id: mapper::opt_string(row, 20)?,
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
             (event_id, schema_version, occurred_at, organization_id, subject_id, actor_id, run_id, request_id, action, resource_id, version_id, policy_revision, decision, phase, outcome, reason_code, prev_hash, event_hash, client_ip, mtls_thumbprint, trace_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)",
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
                &event.client_ip,
                &event.mtls_thumbprint,
                &event.trace_id,
            ],
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "durable audit admission failed");
            SmError::Unavailable("durable audit pipeline unavailable".into())
        })?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn list_events(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        action_filter: Option<&str>,
        decision_filter: Option<&str>,
        actor_filter: Option<&str>,
        trace_filter: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<AuditEvent>, i64), SmError> {
        let oid = org_id.as_uuid();
        let count_row = conn
            .query_one_params(
                "SELECT COUNT(*) FROM audit_events \
                 WHERE organization_id = $1 \
                   AND ($2::text IS NULL OR action = $2) \
                   AND ($3::text IS NULL OR decision = $3) \
                   AND ($4::text IS NULL OR actor_id = $4) \
                   AND ($5::text IS NULL OR trace_id = $5)",
                &[
                    &oid,
                    &action_filter,
                    &decision_filter,
                    &actor_filter,
                    &trace_filter,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("audit count failed".into()))?;
        let total = mapper::i64_(&count_row, 0)?;

        let sql = format!(
            "SELECT {AUDIT_COLS} FROM audit_events \
             WHERE organization_id = $1 \
               AND ($2::text IS NULL OR action = $2) \
               AND ($3::text IS NULL OR decision = $3) \
               AND ($4::text IS NULL OR actor_id = $4) \
               AND ($5::text IS NULL OR trace_id = $5) \
             ORDER BY occurred_at DESC LIMIT $6 OFFSET $7"
        );
        let res = conn
            .query_params(
                &sql,
                &[
                    &oid,
                    &action_filter,
                    &decision_filter,
                    &actor_filter,
                    &trace_filter,
                    &limit,
                    &offset,
                ],
            )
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

    /// Aggregate durable per-organization activity, audit decisions, inventory, and top actors.
    pub async fn summarize_org_metrics(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        window_hours: i32,
    ) -> Result<OrgMetricsSummary, SmError> {
        let oid = org_id.as_uuid();
        let now = jiff::Timestamp::now();
        let since = jiff::Timestamp::from_second(now.as_second() - i64::from(window_hours) * 3600)
            .unwrap_or(now);

        let totals_row = conn
            .query_one_params(
                "SELECT \
                   COUNT(*)::bigint, \
                   COUNT(*) FILTER (WHERE decision = 'allow')::bigint, \
                   COUNT(*) FILTER (WHERE decision = 'deny')::bigint, \
                   COUNT(*) FILTER (WHERE action = 'secret.payload.access' AND decision = 'allow')::bigint, \
                   COUNT(*) FILTER (WHERE action = 'credential.use' AND decision = 'allow')::bigint, \
                   COUNT(*) FILTER (WHERE action = 'lease.issue' AND decision = 'allow')::bigint \
                 FROM audit_events \
                 WHERE organization_id = $1 AND occurred_at >= $2",
                &[&oid, &since],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("audit metrics totals failed".into()))?;

        let inv_row = conn
            .query_one_params(
                "SELECT \
                   (SELECT COUNT(*)::bigint FROM secrets WHERE organization_id = $1), \
                   (SELECT COUNT(*)::bigint FROM leases WHERE organization_id = $1 AND state = 'active'), \
                   (SELECT COUNT(*)::bigint FROM run_grants WHERE organization_id = $1 AND state = 'active' AND expires_at > NOW()), \
                   (SELECT COUNT(*)::bigint FROM approval_requests WHERE organization_id = $1 AND state = 'pending' AND expires_at > NOW())",
                &[&oid],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("org inventory metrics failed".into()))?;

        let action_rows = conn
            .query_params(
                "SELECT \
                   action, \
                   COUNT(*) FILTER (WHERE decision = 'allow')::bigint, \
                   COUNT(*) FILTER (WHERE decision = 'deny')::bigint \
                 FROM audit_events \
                 WHERE organization_id = $1 AND occurred_at >= $2 \
                 GROUP BY action \
                 ORDER BY COUNT(*) DESC, action ASC \
                 LIMIT 25",
                &[&oid, &since],
            )
            .await
            .map_err(mapper::pg_err)?;

        let mut by_action = Vec::new();
        for row in action_rows.into_rows() {
            by_action.push(ActionMetric {
                action: mapper::string(&row, 0)?,
                allowed: mapper::i64_(&row, 1)?,
                denied: mapper::i64_(&row, 2)?,
            });
        }

        let actor_rows = conn
            .query_params(
                "SELECT \
                   actor_id, \
                   COUNT(*)::bigint, \
                   COUNT(*) FILTER (WHERE decision = 'deny')::bigint, \
                   MAX(occurred_at) \
                 FROM audit_events \
                 WHERE organization_id = $1 AND occurred_at >= $2 \
                 GROUP BY actor_id \
                 ORDER BY COUNT(*) DESC, MAX(occurred_at) DESC \
                 LIMIT 20",
                &[&oid, &since],
            )
            .await
            .map_err(mapper::pg_err)?;

        let mut top_actors = Vec::new();
        for row in actor_rows.into_rows() {
            top_actors.push(ActorMetric {
                actor_id: mapper::string(&row, 0)?,
                total_events: mapper::i64_(&row, 1)?,
                denied_events: mapper::i64_(&row, 2)?,
                last_seen_at: mapper::ts(&row, 3)?,
            });
        }

        Ok(OrgMetricsSummary {
            organization_id: org_id,
            window_hours,
            total_events: mapper::i64_(&totals_row, 0)?,
            allowed_events: mapper::i64_(&totals_row, 1)?,
            denied_events: mapper::i64_(&totals_row, 2)?,
            secret_reveals: mapper::i64_(&totals_row, 3)?,
            credential_uses: mapper::i64_(&totals_row, 4)?,
            leases_issued: mapper::i64_(&totals_row, 5)?,
            active_secrets: mapper::i64_(&inv_row, 0)?,
            active_leases: mapper::i64_(&inv_row, 1)?,
            active_run_grants: mapper::i64_(&inv_row, 2)?,
            pending_approvals: mapper::i64_(&inv_row, 3)?,
            by_action,
            top_actors,
        })
    }

    // --- Real-time Security Alert Webhook Subscriptions ---

    #[allow(clippy::too_many_arguments)]
    pub async fn create_webhook(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        name: &str,
        endpoint_url: &str,
        event_patterns: &[String],
        signing_secret: &str,
        created_by: PrincipalId,
    ) -> Result<WebhookSubscription, SmError> {
        let oid = org_id.as_uuid();
        let wid = WebhookId::new();
        let wid_uuid = wid.as_uuid();
        let cby = created_by.as_uuid();
        let patterns_json = serde_json::json!(event_patterns);
        let row = conn
            .query_one_params(
                "INSERT INTO webhook_subscriptions \
                 (organization_id, webhook_id, name, endpoint_url, event_patterns, signing_secret, created_by) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 RETURNING organization_id, webhook_id, name, endpoint_url, event_patterns, enabled, created_by, created_at",
                &[
                    &oid,
                    &wid_uuid,
                    &name,
                    &endpoint_url,
                    &patterns_json,
                    &signing_secret,
                    &cby,
                ],
            )
            .await
            .map_err(mapper::pg_err)?
            .ok_or_else(|| SmError::Internal("webhook insert failed".into()))?;
        Self::map_webhook_row(&row)
    }

    pub async fn list_webhooks(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<WebhookSubscription>, SmError> {
        let oid = org_id.as_uuid();
        let res = conn
            .query_params(
                "SELECT organization_id, webhook_id, name, endpoint_url, event_patterns, enabled, created_by, created_at \
                 FROM webhook_subscriptions WHERE organization_id = $1 ORDER BY created_at DESC",
                &[&oid],
            )
            .await
            .map_err(mapper::pg_err)?;
        res.into_rows().iter().map(Self::map_webhook_row).collect()
    }

    pub async fn find_webhook_with_secret(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        webhook_id: WebhookId,
    ) -> Result<Option<(WebhookSubscription, String)>, SmError> {
        let oid = org_id.as_uuid();
        let wid = webhook_id.as_uuid();
        let row = conn
            .query_one_params(
                "SELECT organization_id, webhook_id, name, endpoint_url, event_patterns, enabled, created_by, created_at, signing_secret \
                 FROM webhook_subscriptions WHERE organization_id = $1 AND webhook_id = $2",
                &[&oid, &wid],
            )
            .await
            .map_err(mapper::pg_err)?;
        match row {
            Some(r) => Ok(Some((Self::map_webhook_row(&r)?, mapper::string(&r, 8)?))),
            None => Ok(None),
        }
    }

    pub async fn list_enabled_webhooks_with_secret(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
    ) -> Result<Vec<(WebhookSubscription, String)>, SmError> {
        let oid = org_id.as_uuid();
        let res = conn
            .query_params(
                "SELECT organization_id, webhook_id, name, endpoint_url, event_patterns, enabled, created_by, created_at, signing_secret \
                 FROM webhook_subscriptions WHERE organization_id = $1 AND enabled = TRUE",
                &[&oid],
            )
            .await
            .map_err(mapper::pg_err)?;
        let mut out = Vec::new();
        for r in res.into_rows() {
            out.push((Self::map_webhook_row(&r)?, mapper::string(&r, 8)?));
        }
        Ok(out)
    }

    pub async fn delete_webhook(
        &self,
        conn: &mut Connection,
        org_id: OrganizationId,
        webhook_id: WebhookId,
    ) -> Result<bool, SmError> {
        let oid = org_id.as_uuid();
        let wid = webhook_id.as_uuid();
        let affected = conn
            .execute_params(
                "DELETE FROM webhook_subscriptions WHERE organization_id = $1 AND webhook_id = $2",
                &[&oid, &wid],
            )
            .await
            .map_err(mapper::pg_err)?;
        Ok(affected > 0)
    }

    fn map_webhook_row(row: &Row) -> Result<WebhookSubscription, SmError> {
        Ok(WebhookSubscription {
            organization_id: OrganizationId::from_uuid(mapper::uuid(row, 0)?),
            webhook_id: WebhookId::from_uuid(mapper::uuid(row, 1)?),
            name: mapper::string(row, 2)?,
            endpoint_url: mapper::string(row, 3)?,
            event_patterns: serde_json::from_value(mapper::json(row, 4)?).unwrap_or_default(),
            enabled: mapper::bool_(row, 5)?,
            created_by: PrincipalId::from_uuid(mapper::uuid(row, 6)?),
            created_at: mapper::ts(row, 7)?,
        })
    }
}
