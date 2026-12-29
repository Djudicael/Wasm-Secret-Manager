-- V7: Audit forensic context (client_ip, mtls_thumbprint, W3C trace_id) and HMAC-signed security webhooks.

ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS client_ip TEXT,
    ADD COLUMN IF NOT EXISTS mtls_thumbprint TEXT,
    ADD COLUMN IF NOT EXISTS trace_id TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_events_trace_id
    ON audit_events (organization_id, trace_id)
    WHERE trace_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS webhook_subscriptions (
    organization_id UUID NOT NULL,
    webhook_id UUID NOT NULL,
    name TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    event_patterns JSONB NOT NULL DEFAULT '["deny", "secret.payload.access", "key.seal.*"]'::jsonb,
    signing_secret TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, webhook_id),
    UNIQUE (organization_id, name),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_webhooks_org_enabled
    ON webhook_subscriptions (organization_id, enabled);

ALTER TABLE webhook_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_subscriptions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON webhook_subscriptions;
CREATE POLICY tenant_scope ON webhook_subscriptions
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);
