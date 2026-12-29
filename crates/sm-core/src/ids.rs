//! Strongly typed immutable resource identifiers and verified tenant context.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

macro_rules! define_id {
    ($name:ident) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }

            pub fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl From<Uuid> for $name {
            fn from(value: Uuid) -> Self {
                Self(value)
            }
        }
    };
}

define_id!(OrganizationId);
define_id!(ProjectId);
define_id!(EnvironmentId);
define_id!(SecretId);
define_id!(VersionId);
define_id!(PrincipalId);
define_id!(BindingId);
define_id!(KeyRefId);
define_id!(EngineId);
define_id!(RoleId);
define_id!(LeaseId);
define_id!(RunId);
define_id!(WebhookId);
define_id!(RotationJobId);
define_id!(AuditEventId);
define_id!(ApprovalId);
define_id!(CheckpointId);

/// Verified single-tenant execution context (`[REQ TEN-01]`).
/// Repositories require this type rather than raw untrusted organization strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantContext {
    organization_id: OrganizationId,
    policy_revision: i64,
    security_epoch: i64,
}

impl TenantContext {
    pub fn new(organization_id: OrganizationId, policy_revision: i64, security_epoch: i64) -> Self {
        Self {
            organization_id,
            policy_revision,
            security_epoch,
        }
    }

    pub fn organization_id(&self) -> OrganizationId {
        self.organization_id
    }

    pub fn policy_revision(&self) -> i64 {
        self.policy_revision
    }

    pub fn security_epoch(&self) -> i64 {
        self.security_epoch
    }
}
