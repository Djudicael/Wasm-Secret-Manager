//! PostgreSQL persistence layer built exclusively on `wasi-pg-client` 0.4.0.
//!
//! Compiles identically for `wasm32-wasip3` (P3 async sockets) and native (`tokio-transport`).
//! All tenant-scoped operations execute within a transaction after setting
//! `SELECT set_config('app.organization_id', $1, true)` to enforce PostgreSQL FORCE RLS (`[REQ DB-01]`).

pub mod connection;
pub mod mapper;
pub mod repos;

pub use connection::Connection;
pub use repos::*;
