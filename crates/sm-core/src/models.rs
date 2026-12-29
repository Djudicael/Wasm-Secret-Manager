//! Domain models for multi-tenancy, IAM, secrets, leases, rotations, runs, and audit.

use crate::ids::*;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OrgStatus {
    Provisioning,
    Active,
    Suspended,
    DeletionPending,
    Deleted,
}

impl OrgStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::DeletionPending => "deletion-pending",
            Self::Deleted => "deleted",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "provisioning" => Some(Self::Provisioning),
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "deletion-pending" => Some(Self::DeletionPending),
            "deleted" => Some(Self::Deleted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub organization_id: OrganizationId,
    pub slug: String,
    pub display_name: String,
    pub status: OrgStatus,
    pub security_epoch: i64,
    pub policy_revision: i64,
    pub max_payload_bytes: i32,
    pub max_lease_ttl_seconds: i32,
    pub allow_raw_payload_access: bool,
    pub max_secrets: i32,
    pub max_active_leases: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub organization_id: OrganizationId,
    pub project_id: ProjectId,
    pub slug: String,
    pub display_name: String,
    pub description: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    pub organization_id: OrganizationId,
    pub environment_id: EnvironmentId,
    pub project_id: ProjectId,
    pub slug: String,
    pub display_name: String,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    Service,
    Workload,
    AgentRun,
    Connector,
    RecoveryOperator,
}

impl PrincipalKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Service => "service",
            Self::Workload => "workload",
            Self::AgentRun => "agent_run",
            Self::Connector => "connector",
            Self::RecoveryOperator => "recovery_operator",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "human" => Some(Self::Human),
            "service" => Some(Self::Service),
            "workload" => Some(Self::Workload),
            "agent_run" => Some(Self::AgentRun),
            "connector" => Some(Self::Connector),
            "recovery_operator" => Some(Self::RecoveryOperator),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    pub principal_id: PrincipalId,
    pub kind: PrincipalKind,
    pub issuer: String,
    pub subject: String,
    pub display_name: String,
    pub active: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltInRole {
    OrgOwner,
    SecurityAdmin,
    SecretManager,
    CredentialConsumer,
    MetadataReader,
    Auditor,
    ConnectorAdmin,
    RecoveryOperator,
}

impl BuiltInRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::OrgOwner => "org_owner",
            Self::SecurityAdmin => "security_admin",
            Self::SecretManager => "secret_manager",
            Self::CredentialConsumer => "credential_consumer",
            Self::MetadataReader => "metadata_reader",
            Self::Auditor => "auditor",
            Self::ConnectorAdmin => "connector_admin",
            Self::RecoveryOperator => "recovery_operator",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "org_owner" => Some(Self::OrgOwner),
            "security_admin" => Some(Self::SecurityAdmin),
            "secret_manager" => Some(Self::SecretManager),
            "credential_consumer" => Some(Self::CredentialConsumer),
            "metadata_reader" => Some(Self::MetadataReader),
            "auditor" => Some(Self::Auditor),
            "connector_admin" => Some(Self::ConnectorAdmin),
            "recovery_operator" => Some(Self::RecoveryOperator),
            _ => None,
        }
    }

    /// Built-in permission set (`[REQ TEN-03]`: org_owner administers membership/policy,
    /// payload access is explicitly separated and only held by secret_manager / explicit bindings).
    pub fn permissions(&self) -> &'static [Permission] {
        use Permission::*;
        match self {
            Self::OrgOwner => &[
                SecretCreate,
                SecretList,
                SecretMetadataRead,
                PolicyRead,
                PolicyManage,
                PolicyDelegate,
                AuditRead,
                KeyConfigure,
            ],
            Self::SecurityAdmin => &[
                SecretList,
                SecretMetadataRead,
                PolicyRead,
                PolicyManage,
                AuditRead,
                AuditExport,
                KeyConfigure,
                KeyRotate,
                KeySeal,
                LeaseRevoke,
            ],
            Self::SecretManager => &[
                SecretCreate,
                SecretList,
                SecretMetadataRead,
                SecretVersionAdd,
                SecretVersionDisable,
                SecretVersionEnable,
                SecretVersionDestroy,
                SecretPayloadAccess,
                SecretAliasUpdate,
                SecretRotate,
                CredentialUse,
                LeaseIssue,
                LeaseRenew,
                LeaseRevoke,
            ],
            Self::CredentialConsumer => &[
                SecretList,
                SecretMetadataRead,
                CredentialUse,
                LeaseIssue,
                LeaseRenew,
                LeaseRevoke,
            ],
            Self::MetadataReader => &[SecretList, SecretMetadataRead],
            Self::Auditor => &[
                SecretList,
                SecretMetadataRead,
                PolicyRead,
                AuditRead,
                AuditExport,
            ],
            Self::ConnectorAdmin => &[SecretList, SecretMetadataRead, EngineConfigure, RoleManage],
            Self::RecoveryOperator => &[KeySeal, AuditRead],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Permission {
    #[serde(rename = "secret.create")]
    SecretCreate,
    #[serde(rename = "secret.list")]
    SecretList,
    #[serde(rename = "secret.metadata.read")]
    SecretMetadataRead,
    #[serde(rename = "secret.version.add")]
    SecretVersionAdd,
    #[serde(rename = "secret.version.disable")]
    SecretVersionDisable,
    #[serde(rename = "secret.version.enable")]
    SecretVersionEnable,
    #[serde(rename = "secret.version.destroy")]
    SecretVersionDestroy,
    #[serde(rename = "secret.payload.access")]
    SecretPayloadAccess,
    #[serde(rename = "credential.use")]
    CredentialUse,
    #[serde(rename = "secret.alias.update")]
    SecretAliasUpdate,
    #[serde(rename = "secret.rotate")]
    SecretRotate,
    #[serde(rename = "engine.configure")]
    EngineConfigure,
    #[serde(rename = "role.manage")]
    RoleManage,
    #[serde(rename = "lease.issue")]
    LeaseIssue,
    #[serde(rename = "lease.renew")]
    LeaseRenew,
    #[serde(rename = "lease.revoke")]
    LeaseRevoke,
    #[serde(rename = "policy.read")]
    PolicyRead,
    #[serde(rename = "policy.manage")]
    PolicyManage,
    #[serde(rename = "policy.delegate")]
    PolicyDelegate,
    #[serde(rename = "audit.read")]
    AuditRead,
    #[serde(rename = "audit.export")]
    AuditExport,
    #[serde(rename = "key.configure")]
    KeyConfigure,
    #[serde(rename = "key.rotate")]
    KeyRotate,
    #[serde(rename = "key.seal")]
    KeySeal,
}

impl Permission {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SecretCreate => "secret.create",
            Self::SecretList => "secret.list",
            Self::SecretMetadataRead => "secret.metadata.read",
            Self::SecretVersionAdd => "secret.version.add",
            Self::SecretVersionDisable => "secret.version.disable",
            Self::SecretVersionEnable => "secret.version.enable",
            Self::SecretVersionDestroy => "secret.version.destroy",
            Self::SecretPayloadAccess => "secret.payload.access",
            Self::CredentialUse => "credential.use",
            Self::SecretAliasUpdate => "secret.alias.update",
            Self::SecretRotate => "secret.rotate",
            Self::EngineConfigure => "engine.configure",
            Self::RoleManage => "role.manage",
            Self::LeaseIssue => "lease.issue",
            Self::LeaseRenew => "lease.renew",
            Self::LeaseRevoke => "lease.revoke",
            Self::PolicyRead => "policy.read",
            Self::PolicyManage => "policy.manage",
            Self::PolicyDelegate => "policy.delegate",
            Self::AuditRead => "audit.read",
            Self::AuditExport => "audit.export",
            Self::KeyConfigure => "key.configure",
            Self::KeyRotate => "key.rotate",
            Self::KeySeal => "key.seal",
        }
    }

    pub fn requires_durable_audit(&self) -> bool {
        matches!(
            self,
            Self::SecretCreate
                | Self::SecretPayloadAccess
                | Self::CredentialUse
                | Self::SecretVersionAdd
                | Self::SecretVersionDisable
                | Self::SecretVersionEnable
                | Self::SecretVersionDestroy
                | Self::SecretAliasUpdate
                | Self::SecretRotate
                | Self::EngineConfigure
                | Self::RoleManage
                | Self::LeaseIssue
                | Self::LeaseRenew
                | Self::LeaseRevoke
                | Self::PolicyManage
                | Self::PolicyDelegate
                | Self::AuditExport
                | Self::KeyConfigure
                | Self::KeyRotate
                | Self::KeySeal
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantMembership {
    pub organization_id: OrganizationId,
    pub principal_id: PrincipalId,
    pub role: BuiltInRole,
    pub active: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
}

impl PolicyEffect {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceScope {
    #[serde(default)]
    pub project_id: Option<ProjectId>,
    #[serde(default)]
    pub environment_id: Option<EnvironmentId>,
    #[serde(default)]
    pub secret_id: Option<SecretId>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyConditions {
    #[serde(default)]
    pub connector: Option<String>,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub max_run_ttl_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyBinding {
    pub organization_id: OrganizationId,
    pub binding_id: BindingId,
    pub principal_id: PrincipalId,
    pub effect: PolicyEffect,
    pub actions: Vec<Permission>,
    pub resource_scope: ResourceScope,
    pub conditions: PolicyConditions,
    pub revision: i64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantKeyRef {
    pub organization_id: OrganizationId,
    pub key_ref_id: KeyRefId,
    pub provider_id: String,
    pub key_reference: String,
    pub active_key_version: String,
    pub state: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub organization_id: OrganizationId,
    pub secret_id: SecretId,
    pub project_id: ProjectId,
    pub environment_id: EnvironmentId,
    pub name: String,
    pub description: String,
    pub payload_type: String,
    pub labels: BTreeMap<String, String>,
    pub next_version: i64,
    pub revision: i64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VersionState {
    Enabled,
    Disabled,
    DestroyPending,
    Destroyed,
}

impl VersionState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::DestroyPending => "destroy-pending",
            Self::Destroyed => "destroyed",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "enabled" => Some(Self::Enabled),
            "disabled" => Some(Self::Disabled),
            "destroy-pending" => Some(Self::DestroyPending),
            "destroyed" => Some(Self::Destroyed),
            _ => None,
        }
    }

    /// Valid lifecycle state transitions (`enabled <-> disabled -> destroy-pending -> destroyed`).
    pub fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (Self::Enabled, Self::Disabled)
                | (Self::Disabled, Self::Enabled)
                | (Self::Disabled, Self::DestroyPending)
                | (Self::Enabled, Self::DestroyPending)
                | (Self::DestroyPending, Self::Disabled)
                | (Self::DestroyPending, Self::Destroyed)
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretVersionMetadata {
    pub organization_id: OrganizationId,
    pub secret_id: SecretId,
    pub version_id: VersionId,
    pub version_number: i64,
    pub state: VersionState,
    pub kek_provider_id: String,
    pub kek_reference: String,
    pub kek_version: String,
    pub payload_size_bytes: i32,
    pub destroy_scheduled_at: Option<Timestamp>,
    pub destroyed_at: Option<Timestamp>,
    pub created_by: Option<PrincipalId>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAlias {
    pub organization_id: OrganizationId,
    pub secret_id: SecretId,
    pub alias_name: String,
    pub version_id: VersionId,
    pub revision: i64,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineType {
    PostgresReadonly,
    HttpTypedConnector,
    OauthClient,
    S3Sts,
}

impl EngineType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PostgresReadonly => "postgres_readonly",
            Self::HttpTypedConnector => "http_typed_connector",
            Self::OauthClient => "oauth_client",
            Self::S3Sts => "s3_sts",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "postgres_readonly" => Some(Self::PostgresReadonly),
            "http_typed_connector" => Some(Self::HttpTypedConnector),
            "oauth_client" => Some(Self::OauthClient),
            "s3_sts" => Some(Self::S3Sts),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub organization_id: OrganizationId,
    pub engine_id: EngineId,
    pub name: String,
    pub engine_type: EngineType,
    pub credential_secret_id: Option<SecretId>,
    pub config_metadata: serde_json::Value,
    pub allowed_destinations: Vec<String>,
    pub enabled: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineRole {
    pub organization_id: OrganizationId,
    pub role_id: RoleId,
    pub engine_id: EngineId,
    pub name: String,
    pub allowed_operations: Vec<String>,
    pub default_ttl_seconds: i32,
    pub max_ttl_seconds: i32,
    pub renewable: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeaseState {
    Issuing,
    Active,
    Expired,
    RevocationPending,
    Revoked,
    Uncertain,
    Reconciling,
    Manual,
}

impl LeaseState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Issuing => "issuing",
            Self::Active => "active",
            Self::Expired => "expired",
            Self::RevocationPending => "revocation-pending",
            Self::Revoked => "revoked",
            Self::Uncertain => "uncertain",
            Self::Reconciling => "reconciling",
            Self::Manual => "manual",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "issuing" => Some(Self::Issuing),
            "active" => Some(Self::Active),
            "expired" => Some(Self::Expired),
            "revocation-pending" => Some(Self::RevocationPending),
            "revoked" => Some(Self::Revoked),
            "uncertain" => Some(Self::Uncertain),
            "reconciling" => Some(Self::Reconciling),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    pub organization_id: OrganizationId,
    pub lease_id: LeaseId,
    pub role_id: RoleId,
    pub subject_id: PrincipalId,
    pub actor_id: Option<String>,
    pub run_id: Option<RunId>,
    pub provider_resource_ref: String,
    pub issue_operation_id: uuid::Uuid,
    pub state: LeaseState,
    pub renewable: bool,
    pub generation: i64,
    pub expires_at: Timestamp,
    pub max_expires_at: Timestamp,
    pub retry_count: i32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunGrantState {
    Active,
    Revoked,
    Expired,
}

impl RunGrantState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "active" => Some(Self::Active),
            "revoked" => Some(Self::Revoked),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// Immutable per-run delegation grant for Harness / agentic execution (`[REQ ID-04]`, `[REQ AG-03]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunGrant {
    pub organization_id: OrganizationId,
    pub run_id: RunId,
    pub parent_run_id: Option<RunId>,
    pub subject_id: PrincipalId,
    pub actor_id: String,
    pub approved_tools: Vec<String>,
    /// Maps logical binding names (e.g. `"github-read"`) to immutable `SecretId`s.
    pub allowed_bindings: BTreeMap<String, SecretId>,
    pub max_uses: i32,
    pub used_count: i32,
    pub state: RunGrantState,
    pub expires_at: Timestamp,
    pub created_at: Timestamp,
    pub revoked_at: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationJob {
    pub organization_id: OrganizationId,
    pub job_id: RotationJobId,
    pub secret_id: SecretId,
    pub operation_id: uuid::Uuid,
    pub state: String,
    pub target_version_id: Option<VersionId>,
    pub initiated_by: PrincipalId,
    pub attempt_count: i32,
    pub last_error_code: Option<String>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allow,
    Deny,
}

impl AuditDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPhase {
    Admitted,
    Completed,
    Failed,
}

impl AuditPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: AuditEventId,
    pub schema_version: i32,
    pub occurred_at: Timestamp,
    pub organization_id: Option<OrganizationId>,
    pub subject_id: String,
    pub actor_id: String,
    pub run_id: Option<RunId>,
    pub request_id: String,
    pub action: String,
    pub resource_id: Option<String>,
    pub version_id: Option<VersionId>,
    pub policy_revision: i64,
    pub decision: AuditDecision,
    pub phase: AuditPhase,
    pub outcome: String,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_thumbprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    pub prev_hash: String,
    pub event_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealState {
    Uninitialized,
    Locked,
    Sealed,
    Ready,
    Degraded,
}

impl SealState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Locked => "locked",
            Self::Sealed => "sealed",
            Self::Ready => "ready",
            Self::Degraded => "degraded",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "uninitialized" => Some(Self::Uninitialized),
            "locked" => Some(Self::Locked),
            "sealed" => Some(Self::Sealed),
            "ready" => Some(Self::Ready),
            "degraded" => Some(Self::Degraded),
            _ => None,
        }
    }

    pub fn allows_data_plane(&self) -> bool {
        matches!(self, Self::Ready)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSealStatus {
    pub state: SealState,
    pub security_epoch: i64,
    pub reason: String,
    pub updated_by: String,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Rejected,
    Expired,
    Consumed,
}

impl ApprovalState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "expired" => Some(Self::Expired),
            "consumed" => Some(Self::Consumed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub organization_id: OrganizationId,
    pub approval_id: ApprovalId,
    pub requester_id: PrincipalId,
    pub approver_id: Option<PrincipalId>,
    pub action: String,
    pub resource_id: String,
    pub version_id: Option<VersionId>,
    pub policy_revision: i64,
    pub reason: String,
    pub state: ApprovalState,
    pub expires_at: Timestamp,
    pub decided_at: Option<Timestamp>,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub organization_id: OrganizationId,
    pub checkpoint_id: CheckpointId,
    pub event_count: i64,
    pub latest_event_hash: String,
    pub checkpoint_signature: String,
    pub created_by: PrincipalId,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionMetric {
    pub action: String,
    pub allowed: i64,
    pub denied: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorMetric {
    pub actor_id: String,
    pub total_events: i64,
    pub denied_events: i64,
    pub last_seen_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgMetricsSummary {
    pub organization_id: OrganizationId,
    pub window_hours: i32,
    pub total_events: i64,
    pub allowed_events: i64,
    pub denied_events: i64,
    pub secret_reveals: i64,
    pub credential_uses: i64,
    pub leases_issued: i64,
    pub active_secrets: i64,
    pub active_leases: i64,
    pub active_run_grants: i64,
    pub pending_approvals: i64,
    pub by_action: Vec<ActionMetric>,
    pub top_actors: Vec<ActorMetric>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub organization_id: OrganizationId,
    pub webhook_id: WebhookId,
    pub name: String,
    pub endpoint_url: String,
    pub event_patterns: Vec<String>,
    pub enabled: bool,
    pub created_by: PrincipalId,
    pub created_at: Timestamp,
}
