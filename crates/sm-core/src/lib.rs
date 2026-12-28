//! Pure domain models, strongly typed IDs, validation, error taxonomy,
//! and deterministic RBAC/ABAC policy evaluation.
//!
//! This crate has **zero I/O** and no HTTP/database framework dependencies.

pub mod error;
pub mod ids;
pub mod models;
pub mod policy;
pub mod validation;

pub use error::SmError;
pub use ids::*;
pub use models::*;
pub use policy::{AuthorizedCapability, PolicyDecision, PolicyInput, evaluate_policy};
