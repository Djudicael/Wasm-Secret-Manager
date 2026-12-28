-- V3: Dynamic credential engines, leases, durable rotation jobs, and harness run grants.

CREATE TABLE IF NOT EXISTS engine_configs (
    organization_id UUID NOT NULL,
    engine_id UUID NOT NULL,
    name TEXT NOT NULL,
    engine_type TEXT NOT NULL CHECK (engine_type IN ('postgres_readonly', 'http_typed_connector', 'oauth_client')),
    credential_secret_id UUID,
    config_metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    allowed_destinations JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, engine_id),
    UNIQUE (organization_id, name),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, credential_secret_id) REFERENCES secrets (organization_id, secret_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS engine_roles (
    organization_id UUID NOT NULL,
    role_id UUID NOT NULL,
    engine_id UUID NOT NULL,
    name TEXT NOT NULL,
    allowed_operations JSONB NOT NULL DEFAULT '[]'::jsonb,
    default_ttl_seconds INTEGER NOT NULL DEFAULT 300 CHECK (default_ttl_seconds > 0),
    max_ttl_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (max_ttl_seconds >= default_ttl_seconds),
    renewable BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, role_id),
    UNIQUE (organization_id, engine_id, name),
    FOREIGN KEY (organization_id, engine_id) REFERENCES engine_configs (organization_id, engine_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS run_grants (
    organization_id UUID NOT NULL,
    run_id UUID NOT NULL,
    parent_run_id UUID,
    subject_id UUID NOT NULL,
    actor_id TEXT NOT NULL,
    approved_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_bindings JSONB NOT NULL DEFAULT '{}'::jsonb,
    max_uses INTEGER NOT NULL DEFAULT 100 CHECK (max_uses > 0),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'revoked', 'expired')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (organization_id, run_id),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE,
    FOREIGN KEY (subject_id) REFERENCES principals (principal_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS leases (
    organization_id UUID NOT NULL,
    lease_id UUID NOT NULL,
    role_id UUID NOT NULL,
    subject_id UUID NOT NULL,
    actor_id TEXT,
    run_id UUID,
    provider_resource_ref TEXT NOT NULL DEFAULT '',
    issue_operation_id UUID NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('issuing', 'active', 'expired', 'revocation-pending', 'revoked', 'uncertain', 'reconciling', 'manual')),
    renewable BOOLEAN NOT NULL DEFAULT TRUE,
    generation BIGINT NOT NULL DEFAULT 1 CHECK (generation > 0),
    expires_at TIMESTAMPTZ NOT NULL,
    max_expires_at TIMESTAMPTZ NOT NULL,
    retry_count INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, lease_id),
    UNIQUE (organization_id, issue_operation_id),
    FOREIGN KEY (organization_id, role_id) REFERENCES engine_roles (organization_id, role_id) ON DELETE RESTRICT,
    FOREIGN KEY (subject_id) REFERENCES principals (principal_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS rotation_jobs (
    organization_id UUID NOT NULL,
    job_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    operation_id UUID NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'scheduled', 'authorized', 'staging', 'credential-created',
        'stored-pending', 'validated', 'promoted', 'consumers-confirmed',
        'old-revoke-pending', 'completed', 'retryable',
        'needs-reconciliation', 'failed', 'manual-intervention'
    )),
    target_version_id UUID,
    initiated_by UUID NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    last_error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, job_id),
    UNIQUE (organization_id, operation_id),
    FOREIGN KEY (organization_id, secret_id) REFERENCES secrets (organization_id, secret_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_leases_org_state_exp ON leases (organization_id, state, expires_at);
CREATE INDEX IF NOT EXISTS idx_leases_org_run ON leases (organization_id, run_id);
CREATE INDEX IF NOT EXISTS idx_run_grants_org_state ON run_grants (organization_id, state, expires_at);
CREATE INDEX IF NOT EXISTS idx_rotation_jobs_org_secret ON rotation_jobs (organization_id, secret_id, created_at DESC);

-- Row Level Security
ALTER TABLE engine_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE engine_configs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON engine_configs;
CREATE POLICY tenant_scope ON engine_configs
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE engine_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE engine_roles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON engine_roles;
CREATE POLICY tenant_scope ON engine_roles
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE run_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE run_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON run_grants;
CREATE POLICY tenant_scope ON run_grants
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE leases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON leases;
CREATE POLICY tenant_scope ON leases
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE rotation_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE rotation_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON rotation_jobs;
CREATE POLICY tenant_scope ON rotation_jobs
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);
