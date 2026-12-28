# Getting Started

This guide walks through running the **Enterprise WASM Secret Manager** locally as real **WASI 0.3 (`wasm32-wasip3`)** components via `wasmtime serve` and signing into the management console.

## Prerequisites

- Rust `1.100.1` with target `wasm32-wasip3` (see `rust-toolchain.toml`)
- `wasmtime` `48.0.1` (with P3 async support)
- Node.js 22+ and npm (for building `front/admin`)
- Podman (for local PostgreSQL 17)
- An **OpenID Connect WASI Hub** instance (or a local Ed25519 JWKS issuer for development)

## 1. Build the Admin UI and WASI 0.3 components

```bash
# Build the lit-html + esbuild admin bundle (embedded into sm_admin_wasi.wasm)
(cd front/admin && npm ci && npm run build)

# Compile both WASI 0.3 components
cargo build -p sm-api-wasi -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release
```

## 2. Start PostgreSQL 17 with hardened RLS role

```bash
# Starts Podman PostgreSQL 17 on 127.0.0.1:5439, applies migrations, and creates sm_runtime (NOBYPASSRLS)
cargo run -p sm-dev -- start
```

## 3. Serve both WASI 0.3 components with `wasmtime serve`

```bash
export SM_DATABASE_URL="postgresql://sm_runtime:sm_runtime@127.0.0.1:5439/secret_manager?sslmode=disable"
export SM_OIDC_ISSUER="http://127.0.0.1:8080/oidc"
export SM_OIDC_JWKS_URI="http://127.0.0.1:8080/oidc/jwks"
export SM_OIDC_AUDIENCE="secret-manager"
export SM_KMS_PROVIDER="dev-local"
export SM_ENVIRONMENT="development"

# API component
wasmtime serve --addr 127.0.0.1:8090 \
  -W component-model-async=y -S p3=y -S cli=y \
  -S inherit-network=y -S inherit-env=y -S tcp=y -S allow-ip-name-lookup=y \
  target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm

# Admin UI component
wasmtime serve --addr 127.0.0.1:3009 \
  -W component-model-async=y -S p3=y -S cli=y \
  target/wasm32-wasip3/wasi-release/sm_admin_wasi.wasm
```

Place a reverse proxy in front of both components (see [proxy-cookbook.md](../deploy/proxy-cookbook.md)) so `/v1/*` and `/health*` route to `:8090`, `/oidc/*` routes to OpenID Connect WASI Hub, and `/` routes to `:3009`.

## 4. Sign in to the console

Unauthenticated visitors are redirected to `/login`, which starts an **OIDC Authorization Code + PKCE S256** flow against OpenID Connect WASI Hub (or accepts a short-lived EdDSA/ML-DSA-65 Bearer access token in development).

![WASM Secret Manager sign-in screen](assets/getting-started/login.png)

## 5. Create your first organization

After signing in, open **Overview** (`/`). Enter a lowercase ASCII slug (for example `acme-cloud`) and a display name, then click **Create Organization**. The server provisions a dedicated tenant KEK reference, grants your principal initial management permissions, and scopes all subsequent queries via PostgreSQL `FORCE ROW LEVEL SECURITY`.

![Security Overview console showing managed secrets, Harness run grants, and Ready seal state](assets/getting-started/overview.png)
