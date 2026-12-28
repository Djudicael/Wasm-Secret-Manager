-- V2: Tenant KMS key references, secrets, immutable encrypted secret versions, and mutable aliases.

CREATE TABLE IF NOT EXISTS tenant_key_refs (
    organization_id UUID NOT NULL,
    key_ref_id UUID NOT NULL,
    provider_id TEXT NOT NULL,
    key_reference TEXT NOT NULL,
    active_key_version TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'rotating', 'disabled')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, key_ref_id),
    FOREIGN KEY (organization_id) REFERENCES organizations (organization_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS secrets (
    organization_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    project_id UUID NOT NULL,
    environment_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    payload_type TEXT NOT NULL DEFAULT 'opaque',
    labels JSONB NOT NULL DEFAULT '{}'::jsonb,
    next_version BIGINT NOT NULL DEFAULT 1 CHECK (next_version > 0),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, secret_id),
    UNIQUE (organization_id, environment_id, name),
    FOREIGN KEY (organization_id, project_id) REFERENCES projects (organization_id, project_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, environment_id) REFERENCES environments (organization_id, environment_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS secret_versions (
    organization_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    version_id UUID NOT NULL,
    version_number BIGINT NOT NULL CHECK (version_number > 0),
    state TEXT NOT NULL CHECK (state IN ('enabled', 'disabled', 'destroy-pending', 'destroyed')),
    envelope BYTEA,
    kek_provider_id TEXT NOT NULL,
    kek_reference TEXT NOT NULL,
    kek_version TEXT NOT NULL,
    payload_size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (payload_size_bytes >= 0),
    destroy_scheduled_at TIMESTAMPTZ,
    destroyed_at TIMESTAMPTZ,
    created_by UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, secret_id, version_id),
    UNIQUE (organization_id, secret_id, version_number),
    FOREIGN KEY (organization_id, secret_id) REFERENCES secrets (organization_id, secret_id) ON DELETE CASCADE,
    CHECK (
        (state = 'destroyed' AND envelope IS NULL)
        OR (state <> 'destroyed' AND envelope IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS secret_aliases (
    organization_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    alias_name TEXT NOT NULL,
    version_id UUID NOT NULL,
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision > 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, secret_id, alias_name),
    FOREIGN KEY (organization_id, secret_id, version_id) REFERENCES secret_versions (organization_id, secret_id, version_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_secrets_org_env ON secrets (organization_id, environment_id);
CREATE INDEX IF NOT EXISTS idx_secrets_org_proj ON secrets (organization_id, project_id);
CREATE INDEX IF NOT EXISTS idx_secret_versions_org_secret ON secret_versions (organization_id, secret_id, version_number DESC);
CREATE INDEX IF NOT EXISTS idx_secret_aliases_org_secret ON secret_aliases (organization_id, secret_id);

-- Row Level Security
ALTER TABLE tenant_key_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_key_refs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON tenant_key_refs;
CREATE POLICY tenant_scope ON tenant_key_refs
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON secrets;
CREATE POLICY tenant_scope ON secrets
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE secret_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_versions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON secret_versions;
CREATE POLICY tenant_scope ON secret_versions
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);

ALTER TABLE secret_aliases ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_aliases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_scope ON secret_aliases;
CREATE POLICY tenant_scope ON secret_aliases
    USING (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid)
    WITH CHECK (organization_id = nullif(current_setting('app.organization_id', true), '')::uuid);
