-- V4: Durable audit admission log, idempotency records, outbox events, and cluster seal/lock state.

CREATE TABLE IF NOT EXISTS audit_events (
    event_id UUID PRIMARY KEY,
    schema_version INTEGER NOT NULL DEFAULT 1,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    organization_id UUID,
    subject_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    run_id UUID,
    request_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT,
    version_id UUID,
    policy_revision BIGINT NOT NULL DEFAULT 0,
    decision TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    phase TEXT NOT NULL CHECK (phase IN ('admitted', 'completed', 'failed')),
    outcome TEXT NOT NULL,
    reason_code TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL DEFAULT '',
    event_hash TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    organization_id UUID NOT NULL,
    idempotency_key TEXT NOT NULL,
    principal_id UUID NOT NULL,
    action TEXT NOT NULL,
    resource_path TEXT NOT NULL,
    request_mac TEXT NOT NULL,
    response_status INTEGER NOT NULL,
    response_body JSONB NOT NULL DEFAULT '{}'::jsonb,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, idempotency_key, principal_id, action),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS outbox_events (
    event_id UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    event_type TEXT NOT NULL,
    aggregate_id UUID NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    published_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS system_seal_state (
    singleton_id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (singleton_id = 1),
    state TEXT NOT NULL DEFAULT 'ready' CHECK (state IN ('uninitialized', 'locked', 'sealed', 'ready', 'degraded')),
    security_epoch BIGINT NOT NULL DEFAULT 1 CHECK (security_epoch > 0),
    reason TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO system_seal_state (singleton_id, state, security_epoch, reason, updated_by)
VALUES (1, 'ready', 1, 'initial bootstrap', 'system')
ON CONFLICT (singleton_id) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_audit_events_org_time ON audit_events (organization_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_action ON audit_events (organization_id, action, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_idempotency_exp ON idempotency_records (expires_at);
CREATE INDEX IF NOT EXISTS idx_outbox_unpublished ON outbox_events (created_at) WHERE published_at IS NULL;

-- Row Level Security on tenant-scoped tables
ALTER TABLE idempotency_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON idempotency_records;
CREATE POLICY tenant_scope ON idempotency_records
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE outbox_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE outbox_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON outbox_events;
CREATE POLICY tenant_scope ON outbox_events
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);
