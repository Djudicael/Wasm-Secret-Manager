---
name: wasi-testing
description: Test and verify the Enterprise WASM Secret Manager (WASI 0.3 components, PostgreSQL RLS, external KMS, Harness SDK, and lit-html admin UI). Use when writing unit tests, Podman integration tests in tests/integration, running sm-dev smoke checks on wasmtime serve, running Playwright e2e/screenshot specs, or editing CI workflows.
---

# Testing & Verification

Run all Rust and npm commands in **WSL**, not Windows PowerShell.

## Verification Checklist

```bash
source ~/.nvm/nvm.sh
(cd front/admin && npm ci && npm run build)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p sm-api-wasi -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release
cargo check -p sm-sdk --target wasm32-wasip3
cargo run -p sm-dev -- smoke
```

## Test Levels

- **Unit tests**: `sm-core` (validation, RBAC/ABAC policy), `sm-crypto` (AES-256-GCM envelope, `SecretBytes` redaction), `sm-authn-oidc` (EdDSA/ML-DSA-65 + delegation), `sm-sdk` (redaction), `sm-admin-wasi` (SPA routing).
- **Integration tests (`tests/integration`)**: Podman PostgreSQL 17 with hardened `sm_runtime` (`NOBYPASSRLS`) role proving RLS isolation, envelope encryption, `HttpKmsProvider`, real typed HTTP connector + SSRF block, real `postgres_readonly` dynamic roles, and `sm-sdk` / `HarnessBrokerSession`.
- **WASI 0.3 runtime smoke (`sm-dev smoke`)**: Launches `sm_api_wasi.wasm` and `sm_admin_wasi.wasm` on `wasmtime serve` (P3 async) against ephemeral Podman PostgreSQL and verifies `/health/ready` and UI routes.
- **Playwright e2e & docs screenshots (`front/admin/e2e/`)**: Runs against the live `wasmtime serve` proxy stack.

Always ensure disposable Podman containers (`--rm`, `--label sm.integration.test=true` / `sm.dev.smoke=true`) and child processes are torn down on both success and failure.
