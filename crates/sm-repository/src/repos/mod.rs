//! Repositories for organizations, IAM, secrets/versions/aliases, leases, run grants, audit, and seal state.

pub mod audit_repo;
pub mod iam_repo;
pub mod lease_repo;
pub mod org_repo;
pub mod run_grant_repo;
pub mod secret_repo;
pub mod system_repo;

pub use audit_repo::AuditRepo;
pub use iam_repo::IamRepo;
pub use lease_repo::LeaseRepo;
pub use org_repo::OrgRepo;
pub use run_grant_repo::RunGrantRepo;
pub use secret_repo::SecretRepo;
pub use system_repo::SystemRepo;
