# AGENTS.md

These instructions apply to every coding agent working in this repository.

## Project Context

This is the **Enterprise WASM Secret Manager** — a multi-tenant, WASI 0.3 (`wasm32-wasip3`) secret manager built in Rust with PostgreSQL persistence (`wasi-pg-client`), envelope encryption (AES-256-GCM + external KMS abstraction), OpenID Connect WASI Hub authentication, Harness agentic credential brokering (`credential.use` without plaintext disclosure), and a native Web Components + `lit-html` management UI packaged as its own WASI 0.3 component.

Designed for deployment on **Wasm-Cloud-Platform** (`https://github.com/Djudicael/Wasm-Cloud-Platform`) and integration with **OpenID-Connect-WASI-Hub** and **wasmcloud_platform_harness**.

## Shared Agent Skills

| Skill | Use for |
|---|---|
| `.agents/skills/wasi-app-architecture/SKILL.md` | **Start here.** Crate layout, dependency direction, fixed library choices, WASI P3 constraints, security boundaries |

## Build & Test Commands (run in WSL)

- **Native tests**: `cargo test --workspace`
- **Build frontend**: `(cd front/admin && npm ci && npm run build)`
- **Build API WASI component**: `cargo build -p sm-api-wasi --target wasm32-wasip3 --profile wasi-release`
- **Build Admin UI WASI component**: `cargo build -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release`
- **Run migrations (native)**: `SM_DATABASE_URL=... cargo run -p sm-migrate`
- **Serve WASI API**: `wasmtime serve -W component-model-async=y -S p3=y -S cli=y -S inherit-network=y -S inherit-env=y -S tcp=y -S allow-ip-name-lookup=y target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm`

## Non-Negotiable Constraints

1. **Primary target is `wasm32-wasip3` (WASI 0.3 / P3 async).** Never add `wstd` / `wstd-axum`.
2. **PostgreSQL via `wasi-pg-client` only.** All queries parameterized (`$1`, `$2`). All tenant-scoped queries run inside a transaction with `SELECT set_config('app.organization_id', $1, true)`.
3. **Never log or return secret payloads on non-reveal routes.** `SecretBytes` is redacted in `Debug`/`Display` and zeroized on drop.
4. **Separate `credential.use` (opaque broker) from `secret.payload.access` (raw plaintext).** LLMs and untrusted agents never receive raw secret bytes.
5. **Frontend**: native Custom Elements (`HTMLElement`) + `lit-html` + `esbuild` only. No React/Vue/Angular/LitElement. UI text in English.
6. **Centralize Rust dependency versions** in root `[workspace.dependencies]`.
