-- V6: Tenant quotas, two-person approval workflows, signed audit checkpoints, and S3/STS engine type.

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS max_secrets INTEGER NOT NULL DEFAULT 1000 CHECK (max_secrets > 0),
    ADD COLUMN IF NOT EXISTS max_active_leases INTEGER NOT NULL DEFAULT 200 CHECK (max_active_leases > 0);

-- Extend engine_configs check constraint to also support s3_sts
ALTER TABLE engine_configs DROP CONSTRAINT IF EXISTS engine_configs_engine_type_check;
ALTER TABLE engine_configs
    ADD CONSTRAINT engine_configs_engine_type_check
    CHECK (engine_type IN ('postgres_readonly', 'http_typed_connector', 'oauth_client', 's3_sts'));

CREATE TABLE IF NOT EXISTS approval_requests (
    organization_id UUID NOT NULL,
    approval_id UUID NOT NULL,
    requester_id UUID NOT NULL,
    approver_id UUID,
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    version_id UUID,
    policy_revision BIGINT NOT NULL DEFAULT 1,
    reason TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'rejected', 'expired', 'consumed')),
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, approval_id),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE,
    FOREIGN KEY (requester_id) REFERENCES principals (principal_id) ON DELETE RESTRICT,
    FOREIGN KEY (approver_id) REFERENCES principals (principal_id) ON DELETE RESTRICT,
    CHECK (approver_id IS NULL OR approver_id <> requester_id)
);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    organization_id UUID NOT NULL,
    checkpoint_id UUID NOT NULL,
    event_count BIGINT NOT NULL CHECK (event_count >= 0),
    latest_event_hash TEXT NOT NULL,
    checkpoint_signature TEXT NOT NULL,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, checkpoint_id),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_approvals_org_state ON approval_requests (organization_id, state, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_checkpoints_org ON audit_checkpoints (organization_id, created_at DESC);

ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON approval_requests;
CREATE POLICY tenant_scope ON approval_requests
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_checkpoints FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON audit_checkpoints;
CREATE POLICY tenant_scope ON audit_checkpoints
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);
