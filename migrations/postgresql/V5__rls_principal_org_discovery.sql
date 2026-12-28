-- V5: Allow authenticated principals to discover their own active organization memberships
-- under FORCE ROW LEVEL SECURITY without relaxing cross-tenant isolation or write policies.

DROP POLICY IF EXISTS principal_self_discovery ON tenant_memberships;
CREATE POLICY principal_self_discovery ON tenant_memberships
    FOR SELECT
    USING (principal_id = nullif(current_setting('app.principal_id', true), '')::uuid);
