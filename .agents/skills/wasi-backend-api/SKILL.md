---
name: wasi-backend-api
description: Build or change the Enterprise WASM Secret Manager HTTP API component (crates/sm-api-wasi) using Axum 0.8 on the WASI 0.3 (P3 async) wasip3 HTTP handler with a native tokio twin. Use when adding routes, handlers, OIDC authentication, policy enforcement, envelope crypto, KMS adapters, Harness credential brokering, dynamic leases, or outbound HTTP calls.
---

# Secret Manager HTTP API component (`sm-api-wasi`)

Read `wasi-app-architecture` first for crate boundaries.

## 1. Dual entry point

`src/lib.rs` exports `app_router()` / `build_router(state)` for both targets and exports the WASI 0.3 handler on `wasm32`:
- `wasm32-wasip3`: `wasip3::http::service::export!(HttpServer)` bridged through `sm_wasi_http::handle`. Never add `wstd` / `wstd-axum`.
- Native: `src/main.rs` (`#[tokio::main]` → `axum::serve`).

Treat `build_router()` as cheap; no background threads or long-lived DB pools inside the component.

## 2. Configuration (`state::AppConfig`)

- Loaded from `SM_*` env vars (see `.env.template`).
- `SM_KMS_PROVIDER=dev-local` is **forbidden** when `SM_ENVIRONMENT=production`. Production must use `SM_KMS_PROVIDER=http` (`SM_KMS_ENDPOINT`, `SM_KMS_AUTH_TOKEN`).
- Never read or mutate env vars inside tests; build `AppConfig` directly.

## 3. Shared Authorization & Durable Audit Contract

Every tenant-scoped handler must:
1. Open a DB transaction with `with_tenant_tx!(conn, org_id, { ... })` so PostgreSQL `FORCE ROW LEVEL SECURITY` is scoped via `set_config('app.organization_id', $1, true)`.
2. Call `auth::authorize_in_org(...)` which checks system seal state, resolves `(issuer, subject)`, evaluates deterministic RBAC/ABAC (`sm_core::evaluate_policy`), and writes a hash-chained `audit_events` admission record **before** any sensitive effect (`[REQ AUD-02]`).
3. Keep external network calls (KMS, typed HTTP connectors, downstream PostgreSQL role provisioning) **outside** open DB transactions.

## 4. Security Boundaries

- Raw reveal (`POST /v1/organizations/{org}/secrets/{secret}/versions/{version}/access`) requires `secret.payload.access`, respects `organization.allow_raw_payload_access`, and always returns `Cache-Control: no-store`.
- Harness opaque brokering (`POST /v1/organizations/{org}/credential-uses`) requires `credential.use`, validates `RunGrant` tools/bindings/budget, enforces `engine.allowed_destinations` exact origin allowlist with no redirects, filters response fields, and drops/zeroizes `SecretBytes` immediately.
- Public errors use `ApiError` (`{"code": ..., "error": ..., "request_id": ...}`) with generic 5xx messages.

## Done when

- `cargo clippy --workspace --all-targets -- -D warnings` passes.
- `cargo build -p sm-api-wasi --target wasm32-wasip3 --profile wasi-release` passes.
- Integration tests in `tests/integration` cover the new route and authorization boundary.
