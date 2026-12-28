-- V1: Core multi-tenant hierarchy (organizations, projects, environments) and IAM (principals, memberships, policies, bindings)
-- Enforces composite tenant keys and PostgreSQL Row Level Security (RLS) as defense in depth.

CREATE TABLE IF NOT EXISTS organizations (
    organization_id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('provisioning', 'active', 'suspended', 'deletion-pending', 'deleted')),
    security_epoch BIGINT NOT NULL DEFAULT 1 CHECK (security_epoch > 0),
    policy_revision BIGINT NOT NULL DEFAULT 1 CHECK (policy_revision > 0),
    max_payload_bytes INTEGER NOT NULL DEFAULT 65536 CHECK (max_payload_bytes > 0 AND max_payload_bytes <= 1048576),
    max_lease_ttl_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (max_lease_ttl_seconds > 0),
    allow_raw_payload_access BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS projects (
    organization_id UUID NOT NULL,
    project_id UUID NOT NULL,
    slug TEXT NOT NULL,
    display_name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, project_id),
    UNIQUE (organization_id, slug),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS environments (
    organization_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    project_id UUID NOT NULL,
    slug TEXT NOT NULL,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, environment_id),
    UNIQUE (organization_id, project_id, slug),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, project_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS principals (
    principal_id UUID PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('human', 'service', 'workload', 'agent_run', 'connector', 'recovery_operator')),
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (issuer, subject)
);

CREATE TABLE IF NOT EXISTS tenant_memberships (
    organization_id UUID NOT NULL,
    principal_id UUID NOT NULL,
    role TEXT NOT NULL CHECK (role IN (
        'org_owner',
        'security_admin',
        'secret_manager',
        'credential_consumer',
        'metadata_reader',
        'auditor',
        'connector_admin',
        'recovery_operator'
    )),
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, principal_id),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE,
    FOREIGN KEY (principal_id) REFERENCES principals (principal_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS policy_bindings (
    organization_id UUID NOT NULL,
    binding_id UUID NOT NULL,
    principal_id UUID NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    actions JSONB NOT NULL DEFAULT '[]'::jsonb,
    resource_scope JSONB NOT NULL DEFAULT '{}'::jsonb,
    conditions JSONB NOT NULL DEFAULT '{}'::jsonb,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, binding_id),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE,
    FOREIGN KEY (principal_id) REFERENCES principals (principal_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_projects_org ON projects (organization_id);
CREATE INDEX IF NOT EXISTS idx_environments_org_proj ON environments (organization_id, project_id);
CREATE INDEX IF NOT EXISTS idx_memberships_org ON tenant_memberships (organization_id, active);
CREATE INDEX IF NOT EXISTS idx_memberships_principal ON tenant_memberships (principal_id, active);
CREATE INDEX IF NOT EXISTS idx_policy_bindings_org_principal ON policy_bindings (organization_id, principal_id);

-- Row Level Security (defense in depth for tenant-scoped tables)
ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON projects;
CREATE POLICY tenant_scope ON projects
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE environments ENABLE ROW LEVEL SECURITY;
ALTER TABLE environments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON environments;
CREATE POLICY tenant_scope ON environments
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON tenant_memberships;
CREATE POLICY tenant_scope ON tenant_memberships
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE policy_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_bindings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON policy_bindings;
CREATE POLICY tenant_scope ON policy_bindings
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);
