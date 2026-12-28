# AGENTS.md

These instructions apply to every coding agent working in this repository.

## Project Context

This is the **Enterprise WASM Secret Manager** — a multi-tenant, WASI 0.3 (`wasm32-wasip3`) secret manager built in Rust with PostgreSQL persistence (`wasi-pg-client`), envelope encryption (AES-256-GCM + external KMS abstraction), OpenID Connect WASI Hub authentication, Harness agentic credential brokering (`credential.use` without plaintext disclosure), portable `sm-sdk` + `wit/credentials.wit`, and a native Web Components + `lit-html` management UI packaged as its own WASI 0.3 component.

Designed for deployment on **Wasm-Cloud-Platform** (`https://github.com/Djudicael/Wasm-Cloud-Platform`) and integration with **OpenID-Connect-WASI-Hub** and **wasmcloud_platform_harness**.

## Shared Agent Skills

Canonical skills live in `.agents/skills/` and thin Claude Code discovery adapters live in `.claude/skills/`. Read the matching canonical skill completely before working in its area.

| Skill | Use for |
|---|---|
| `.agents/skills/wasi-app-architecture/SKILL.md` | **Start here.** Crate layout, dependency direction, fixed library choices, WASI P3 constraints, security boundaries |
| `.agents/skills/wasi-backend-api/SKILL.md` | `sm-api-wasi`: Axum routers, OIDC extractor, `authorize_in_org`, KMS, Harness broker, dynamic leases |
| `.agents/skills/wasi-postgres/SKILL.md` | `sm-repository` & `sm-migrate`: `wasi-pg-client`, `with_tenant_tx!`, `FORCE RLS`, SQL migrations |
| `.agents/skills/wasi-frontend/SKILL.md` | `front/admin`: native Web Components + `lit-html`, esbuild, OIDC PKCE, Playwright |
| `.agents/skills/wasi-frontend-packaging/SKILL.md` | `sm-admin-wasi`: compile-time asset embedding, strict CSP, SPA fallback |
| `.agents/skills/wasi-testing/SKILL.md` | Unit tests, Podman RLS integration tests, `sm-dev smoke` on `wasmtime serve`, Playwright, CI |
| `.agents/skills/wasi-dev-stack/SKILL.md` | `sm-dev` CLI for local PostgreSQL + `wasmtime serve` P3 validation |
| `.agents/skills/update-dependencies/SKILL.md` | Cargo workspace, Rust toolchain, `wasi-pg-client`, and npm dependency updates |
| `.agents/skills/update-project-docs/SKILL.md` | Maintaining `docs/` user/operator guides and Playwright screenshots under `docs/assets/` |

## Build & Test Commands (run in WSL)

- **Build frontend**: `(cd front/admin && npm ci && npm run build)`
- **Format & lint**: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`
- **All tests (unit + Podman PostgreSQL RLS/KMS/Connector/SDK e2e)**: `cargo test --workspace`
- **Build WASI 0.3 components**: `cargo build -p sm-api-wasi -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release`
- **Check WASI 0.3 SDK**: `cargo check -p sm-sdk --target wasm32-wasip3`
- **WASI 0.3 runtime smoke test (`wasmtime serve`)**: `cargo run -p sm-dev -- smoke`
- **Package release artifacts**: `./scripts/package-release.sh`

## Non-Negotiable Constraints

1. **Primary target is `wasm32-wasip3` (WASI 0.3 / P3 async).** Never add `wstd` / `wstd-axum`.
2. **PostgreSQL via `wasi-pg-client` only.** All queries parameterized (`$1`, `$2`). All tenant-scoped queries run inside `with_tenant_tx!` (`SELECT set_config('app.organization_id', $1, true)`).
3. **Never log or return secret payloads on non-reveal routes.** `SecretBytes`, `SecretPayload`, and `DynamicPgCredentials` are redacted in `Debug`/`Display` and zeroized on drop.
4. **Separate `credential.use` (opaque broker) from `secret.payload.access` (raw plaintext).** LLMs and untrusted agents never receive raw secret bytes.
5. **Frontend**: native Custom Elements (`HTMLElement`) + `lit-html` + `esbuild` only. No React/Vue/Angular/LitElement. UI text in English.
6. **Centralize Rust dependency versions** in root `[workspace.dependencies]`.
