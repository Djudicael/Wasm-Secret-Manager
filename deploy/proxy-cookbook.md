# Deployment & Reverse Proxy Cookbook

The Enterprise WASM Secret Manager ships as **two WASI 0.3 (`wasm32-wasip3`) HTTP components**, matching the `Wasm-Cloud-Platform` and `OpenID-Connect-WASI-Hub` deployment model:

1. `sm_api_wasi.wasm` — Secret Manager REST API, OIDC token verifier, envelope crypto, KMS client, and Harness credential broker.
2. `sm_admin_wasi.wasm` — Immutable admin SPA server serving the embedded `front/admin/dist` bundle.

## Routing behind Nginx / Traefik / Wasm-Cloud-Platform Gateway

Route all API and health prefixes to `sm_api_wasi`, OIDC endpoints to `openid_connect_wasi`, and everything else to `sm_admin_wasi`:

| Path prefix | Upstream component | Notes |
|---|---|---|
| `/v1/` | `sm_api_wasi` | Disable request/response body logging and proxy caching (`Cache-Control: no-store`) |
| `/health` | `sm_api_wasi` | Liveness and readiness probes |
| `/oidc/`, `/realms/` | `openid_connect_wasi` | Shared OpenID Connect WASI Hub |
| `/`, `/js/`, `/style/`, SPA routes | `sm_admin_wasi` | Immutable hashed JS/CSS, strict CSP |

## Running with Wasmtime (P3 async)

```bash
# Run migrations (once per release, native binary)
SM_DATABASE_URL="postgresql://sm_owner:***@pg:5432/secret_manager" cargo run -p sm-migrate

# Serve API component
wasmtime serve \
  --addr 0.0.0.0:8090 \
  -W component-model-async=y -S p3=y -S cli=y \
  -S inherit-network=y -S inherit-env=y -S tcp=y -S allow-ip-name-lookup=y \
  target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm

# Serve Admin UI component
wasmtime serve \
  --addr 0.0.0.0:3009 \
  -W component-model-async=y -S p3=y -S cli=y \
  -S inherit-network=y -S inherit-env=y -S tcp=y -S allow-ip-name-lookup=y \
  target/wasm32-wasip3/wasi-release/sm_admin_wasi.wasm
```

## PostgreSQL Runtime Role Hardening

Run migrations with the schema owner role (`sm_owner`). Run `sm_api_wasi` with a non-owner, non-superuser, `NOBYPASSRLS` role (`sm_runtime`) granted only DML privileges (`SELECT, INSERT, UPDATE, DELETE`) on application tables so `FORCE ROW LEVEL SECURITY` is always enforced.
