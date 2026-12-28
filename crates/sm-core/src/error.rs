//! Explicit security-first error taxonomy.
//! Public HTTP responses map these variants to generic, non-enumerable problem codes.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SmError {
    #[error("authentication required: {0}")]
    Unauthenticated(String),

    #[error("access denied: {0}")]
    Forbidden(String),

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("precondition failed: {0}")]
    PreconditionFailed(String),

    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("service sealed or locked: {0}")]
    Sealed(String),

    #[error("dependency unavailable: {0}")]
    Unavailable(String),

    #[error("cryptographic integrity error: {0}")]
    CryptoIntegrity(String),

    #[error("provider outcome uncertain: {0}")]
    ProviderUncertain(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl SmError {
    /// Stable machine-readable problem code safe to expose to API clients.
    pub fn problem_code(&self) -> &'static str {
        match self {
            Self::Unauthenticated(_) => "unauthenticated",
            Self::Forbidden(_) => "forbidden",
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::PreconditionFailed(_) => "precondition_failed",
            Self::QuotaExceeded(_) => "quota_exceeded",
            Self::InvalidInput(_) => "invalid_input",
            Self::Sealed(_) => "service_sealed",
            Self::Unavailable(_) => "service_unavailable",
            Self::CryptoIntegrity(_) => "cryptographic_integrity_error",
            Self::ProviderUncertain(_) => "provider_uncertain",
            Self::Internal(_) => "internal_error",
        }
    }

    /// Safe public message that never leaks secrets, SQL details, or internal traces.
    pub fn public_message(&self) -> String {
        match self {
            Self::Unauthenticated(_) => "Authentication required or token invalid".into(),
            Self::Forbidden(_) => "Operation not permitted".into(),
            Self::NotFound(_) => "Resource not found".into(),
            Self::Conflict(_) => "Resource conflict".into(),
            Self::PreconditionFailed(_) => "Revision mismatch or precondition failed".into(),
            Self::QuotaExceeded(_) => "Tenant quota exceeded".into(),
            Self::InvalidInput(msg) => msg.clone(),
            Self::Sealed(_) => "Secret Manager is currently locked or sealed".into(),
            Self::Unavailable(_) => "Required security dependency is unavailable".into(),
            Self::CryptoIntegrity(_) => "Cryptographic verification failed".into(),
            Self::ProviderUncertain(_) => {
                "External provider outcome is uncertain; reconciliation required".into()
            }
            Self::Internal(_) => "Internal server error".into(),
        }
    }
}
