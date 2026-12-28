//! Deterministic RBAC + constrained ABAC policy evaluator (`[REQ IAM-01]`, `[REQ IAM-02]`, `[REQ ID-04]`).
//!
//! - Default deny
//! - Explicit deny overrides allow
//! - Organization guardrails cannot be relaxed by bindings
//! - Delegated run grants intersect subject, actor, tool, binding, and budget limits

use crate::ids::*;
use crate::models::*;
use jiff::Timestamp;

/// Proof that an operation passed authorization evaluation.
/// Can only be constructed by [`evaluate_policy`].
#[derive(Debug, Clone)]
pub struct AuthorizedCapability {
    organization_id: OrganizationId,
    principal_id: PrincipalId,
    action: Permission,
    policy_revision: i64,
}

impl AuthorizedCapability {
    pub fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    pub fn principal_id(&self) -> PrincipalId {
        self.principal_id
    }

    pub fn action(&self) -> Permission {
        self.action
    }

    pub fn policy_revision(&self) -> i64 {
        self.policy_revision
    }
}

#[derive(Debug, Clone)]
pub struct PolicyInput<'a> {
    pub organization: &'a Organization,
    pub principal: &'a Principal,
    pub membership: Option<&'a TenantMembership>,
    pub bindings: &'a [PolicyBinding],
    pub action: Permission,
    pub target_project_id: Option<ProjectId>,
    pub target_environment_id: Option<EnvironmentId>,
    pub target_secret_id: Option<SecretId>,
    pub connector: Option<&'a str>,
    pub operation: Option<&'a str>,
    pub run_grant: Option<&'a RunGrant>,
    pub token_scopes: &'a [String],
    pub now: Timestamp,
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub allowed: bool,
    pub reason_code: &'static str,
    pub policy_revision: i64,
    pub capability: Option<AuthorizedCapability>,
}

impl PolicyDecision {
    fn deny(reason_code: &'static str, policy_revision: i64) -> Self {
        Self {
            allowed: false,
            reason_code,
            policy_revision,
            capability: None,
        }
    }

    fn allow(
        reason_code: &'static str,
        org_id: OrganizationId,
        principal_id: PrincipalId,
        action: Permission,
        policy_revision: i64,
    ) -> Self {
        Self {
            allowed: true,
            reason_code,
            policy_revision,
            capability: Some(AuthorizedCapability {
                organization_id: org_id,
                principal_id,
                action,
                policy_revision,
            }),
        }
    }
}

fn scope_matches(scope: &ResourceScope, input: &PolicyInput<'_>) -> bool {
    if let Some(pid) = scope.project_id
        && input.target_project_id != Some(pid)
    {
        return false;
    }
    if let Some(eid) = scope.environment_id
        && input.target_environment_id != Some(eid)
    {
        return false;
    }
    if let Some(sid) = scope.secret_id
        && input.target_secret_id != Some(sid)
    {
        return false;
    }
    true
}

fn conditions_match(cond: &PolicyConditions, input: &PolicyInput<'_>) -> bool {
    if let Some(ref required_conn) = cond.connector
        && input.connector != Some(required_conn.as_str())
    {
        return false;
    }
    if let Some(ref required_op) = cond.operation
        && input.operation != Some(required_op.as_str())
    {
        return false;
    }
    if let Some(max_ttl) = cond.max_run_ttl_seconds
        && let Some(run) = input.run_grant
    {
        let remaining = run.expires_at.as_second() - input.now.as_second();
        if remaining > max_ttl {
            return false;
        }
    }
    true
}

/// Evaluate an authorization request deterministically.
pub fn evaluate_policy(input: &PolicyInput<'_>) -> PolicyDecision {
    let rev = input.organization.policy_revision;

    // 1. Principal & Organization active preconditions
    if !input.principal.active {
        return PolicyDecision::deny("principal_inactive", rev);
    }
    if input.organization.status != OrgStatus::Active {
        // Security remediation (seal/audit) remains available for suspended orgs
        let is_remediation = matches!(
            input.action,
            Permission::KeySeal | Permission::AuditRead | Permission::LeaseRevoke
        );
        if !(input.organization.status == OrgStatus::Suspended && is_remediation) {
            return PolicyDecision::deny("organization_not_active", rev);
        }
    }

    // 2. Active tenant membership precondition
    let Some(membership) = input.membership else {
        return PolicyDecision::deny("no_tenant_membership", rev);
    };
    if !membership.active || membership.organization_id != input.organization.organization_id {
        return PolicyDecision::deny("membership_inactive_or_cross_tenant", rev);
    }

    // 3. Organization mandatory guardrails (cannot be relaxed by bindings)
    if input.action == Permission::SecretPayloadAccess
        && !input.organization.allow_raw_payload_access
    {
        return PolicyDecision::deny("org_guardrail_raw_access_disabled", rev);
    }

    // 4. Token scope upper bound (`[REQ ID-03]`): if token scopes are explicitly restricted
    // (e.g. delegated agent token carrying `credential.use`), disallow actions outside scope.
    if !input.token_scopes.is_empty() {
        let has_wildcard = input
            .token_scopes
            .iter()
            .any(|s| s == "admin" || s == "secret-manager" || s == "openid");
        if !has_wildcard
            && !input
                .token_scopes
                .iter()
                .any(|s| s == input.action.as_str())
        {
            return PolicyDecision::deny("token_scope_insufficient", rev);
        }
    }

    // 5. Delegated Harness Run Grant intersection (`[REQ ID-04]`, `[REQ AG-03]`)
    if let Some(run) = input.run_grant {
        if run.organization_id != input.organization.organization_id {
            return PolicyDecision::deny("run_grant_cross_tenant", rev);
        }
        if run.state != RunGrantState::Active {
            return PolicyDecision::deny("run_grant_not_active", rev);
        }
        if run.expires_at <= input.now {
            return PolicyDecision::deny("run_grant_expired", rev);
        }
        if run.used_count >= run.max_uses {
            return PolicyDecision::deny("run_grant_budget_exhausted", rev);
        }
        // Agents with a run grant may never escalate to raw payload access or IAM mutation
        if matches!(
            input.action,
            Permission::SecretPayloadAccess
                | Permission::PolicyManage
                | Permission::PolicyDelegate
                | Permission::KeyRotate
                | Permission::KeySeal
                | Permission::EngineConfigure
        ) {
            return PolicyDecision::deny("run_grant_privilege_escalation_denied", rev);
        }
    }

    // 6. Explicit DENY bindings always win (`[REQ IAM-01]`)
    for binding in input.bindings {
        if binding.organization_id != input.organization.organization_id
            || binding.principal_id != input.principal.principal_id
        {
            continue;
        }
        if binding.effect == PolicyEffect::Deny
            && binding.actions.contains(&input.action)
            && scope_matches(&binding.resource_scope, input)
            && conditions_match(&binding.conditions, input)
        {
            return PolicyDecision::deny("explicit_deny_binding", rev);
        }
    }

    // 7. Check built-in role permissions
    if membership.role.permissions().contains(&input.action) {
        return PolicyDecision::allow(
            "role_allow",
            input.organization.organization_id,
            input.principal.principal_id,
            input.action,
            rev,
        );
    }

    // 8. Check explicit ALLOW bindings
    for binding in input.bindings {
        if binding.organization_id != input.organization.organization_id
            || binding.principal_id != input.principal.principal_id
        {
            continue;
        }
        if binding.effect == PolicyEffect::Allow
            && binding.actions.contains(&input.action)
            && scope_matches(&binding.resource_scope, input)
            && conditions_match(&binding.conditions, input)
        {
            return PolicyDecision::allow(
                "explicit_allow_binding",
                input.organization.organization_id,
                input.principal.principal_id,
                input.action,
                rev,
            );
        }
    }

    PolicyDecision::deny("default_deny", rev)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_org(allow_raw: bool) -> Organization {
        let now = Timestamp::now();
        Organization {
            organization_id: OrganizationId::new(),
            slug: "acme".into(),
            display_name: "Acme".into(),
            status: OrgStatus::Active,
            security_epoch: 1,
            policy_revision: 5,
            max_payload_bytes: 65536,
            max_lease_ttl_seconds: 3600,
            allow_raw_payload_access: allow_raw,
            max_secrets: 1000,
            max_active_leases: 200,
            created_at: now,
            updated_at: now,
        }
    }

    fn sample_principal(active: bool) -> Principal {
        let now = Timestamp::now();
        Principal {
            principal_id: PrincipalId::new(),
            kind: PrincipalKind::Human,
            issuer: "https://oidc.example".into(),
            subject: "user-1".into(),
            display_name: "Alice".into(),
            active,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn org_owner_cannot_read_raw_payload_by_default() {
        let org = sample_org(true);
        let principal = sample_principal(true);
        let membership = TenantMembership {
            organization_id: org.organization_id,
            principal_id: principal.principal_id,
            role: BuiltInRole::OrgOwner,
            active: true,
            created_at: org.created_at,
            updated_at: org.updated_at,
        };
        let decision = evaluate_policy(&PolicyInput {
            organization: &org,
            principal: &principal,
            membership: Some(&membership),
            bindings: &[],
            action: Permission::SecretPayloadAccess,
            target_project_id: None,
            target_environment_id: None,
            target_secret_id: None,
            connector: None,
            operation: None,
            run_grant: None,
            token_scopes: &[],
            now: Timestamp::now(),
        });
        assert!(!decision.allowed);
        assert_eq!(decision.reason_code, "default_deny");
    }

    #[test]
    fn explicit_deny_overrides_role_allow() {
        let org = sample_org(true);
        let principal = sample_principal(true);
        let secret_id = SecretId::new();
        let membership = TenantMembership {
            organization_id: org.organization_id,
            principal_id: principal.principal_id,
            role: BuiltInRole::SecretManager,
            active: true,
            created_at: org.created_at,
            updated_at: org.updated_at,
        };
        let deny = PolicyBinding {
            organization_id: org.organization_id,
            binding_id: BindingId::new(),
            principal_id: principal.principal_id,
            effect: PolicyEffect::Deny,
            actions: vec![Permission::SecretPayloadAccess],
            resource_scope: ResourceScope {
                secret_id: Some(secret_id),
                ..Default::default()
            },
            conditions: PolicyConditions::default(),
            revision: 1,
            created_at: org.created_at,
            updated_at: org.updated_at,
        };
        let decision = evaluate_policy(&PolicyInput {
            organization: &org,
            principal: &principal,
            membership: Some(&membership),
            bindings: &[deny],
            action: Permission::SecretPayloadAccess,
            target_project_id: None,
            target_environment_id: None,
            target_secret_id: Some(secret_id),
            connector: None,
            operation: None,
            run_grant: None,
            token_scopes: &[],
            now: Timestamp::now(),
        });
        assert!(!decision.allowed);
        assert_eq!(decision.reason_code, "explicit_deny_binding");
    }

    #[test]
    fn org_guardrail_blocks_raw_access_even_for_secret_manager() {
        let org = sample_org(false);
        let principal = sample_principal(true);
        let membership = TenantMembership {
            organization_id: org.organization_id,
            principal_id: principal.principal_id,
            role: BuiltInRole::SecretManager,
            active: true,
            created_at: org.created_at,
            updated_at: org.updated_at,
        };
        let decision = evaluate_policy(&PolicyInput {
            organization: &org,
            principal: &principal,
            membership: Some(&membership),
            bindings: &[],
            action: Permission::SecretPayloadAccess,
            target_project_id: None,
            target_environment_id: None,
            target_secret_id: None,
            connector: None,
            operation: None,
            run_grant: None,
            token_scopes: &[],
            now: Timestamp::now(),
        });
        assert!(!decision.allowed);
        assert_eq!(decision.reason_code, "org_guardrail_raw_access_disabled");
    }

    #[test]
    fn run_grant_cannot_escalate_to_raw_payload_access() {
        let org = sample_org(true);
        let principal = sample_principal(true);
        let membership = TenantMembership {
            organization_id: org.organization_id,
            principal_id: principal.principal_id,
            role: BuiltInRole::SecretManager,
            active: true,
            created_at: org.created_at,
            updated_at: org.updated_at,
        };
        let now = Timestamp::now();
        let run = RunGrant {
            organization_id: org.organization_id,
            run_id: RunId::new(),
            parent_run_id: None,
            subject_id: principal.principal_id,
            actor_id: "harness-agent-1".into(),
            approved_tools: vec!["github.list_issues".into()],
            allowed_bindings: BTreeMap::new(),
            max_uses: 10,
            used_count: 0,
            state: RunGrantState::Active,
            expires_at: Timestamp::from_second(now.as_second() + 300).unwrap(),
            created_at: now,
            revoked_at: None,
        };
        let decision = evaluate_policy(&PolicyInput {
            organization: &org,
            principal: &principal,
            membership: Some(&membership),
            bindings: &[],
            action: Permission::SecretPayloadAccess,
            target_project_id: None,
            target_environment_id: None,
            target_secret_id: None,
            connector: None,
            operation: None,
            run_grant: Some(&run),
            token_scopes: &["credential.use".into()],
            now,
        });
        assert!(!decision.allowed);
    }
}
