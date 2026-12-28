//! Portable dual-target (`wasm32-wasip3` + native) Rust SDK for Enterprise WASM Secret Manager.
//!
//! Designed for direct use by `wasmcloud_platform_harness` (coordinator, dispatcher, and WASI
//! workers) as well as native services:
//! - Strongly typed handles (`SecretRef`, `CredentialHandle`, `SecretPayload`, `DynamicPgCredentials`).
//! - Redacted `Debug`/`Display` and `ZeroizeOnDrop` on all secret-bearing types; no `Serialize`
//!   on `SecretPayload` to prevent accidental logging or inclusion in LLM prompts/checkpoints.
//! - [`HarnessBrokerSession`] encapsulates the run-scoped delegation lifecycle (`create_run_grant`
//!   → opaque `use_binding` → `revoke`) with zero plaintext disclosure to models.

pub mod client;
pub mod harness;
pub mod types;

pub use client::SecretManagerClient;
pub use harness::HarnessBrokerSession;
pub use types::*;
