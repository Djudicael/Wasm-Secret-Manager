# Enterprise WASM Secret Manager

A multi-tenant, enterprise-grade Secret Manager written in Rust, compiled to **WASI 0.3 (`wasm32-wasip3`)** components for **Wasm-Cloud-Platform**, backed by PostgreSQL via **`wasi-pg-client`**, authenticated by **OpenID Connect WASI Hub**, and built for **zero-secret-disclosure agentic execution** with `wasmcloud_platform_harness`.

## Architecture

- **`sm-core`**: Pure domain models, strongly typed UUIDv7 IDs, strict ASCII identifier validation, error taxonomy, and deterministic RBAC/ABAC policy engine (default deny, explicit deny precedence, org guardrails, delegated run-grant intersection). Zero I/O.
- **`sm-crypto`**: AES-256-GCM envelope encryption with fresh 256-bit DEKs and 96-bit OS CSPRNG nonces per secret version, canonical length-framed AAD, `ZeroizeOnDrop` / redacted `SecretBytes`, SHA-256 hash-chained audit digests, HMAC-SHA256 keyed MACs, GF(256) Shamir `t-of-n` (`QuorumSealedKms`), `PlatformKekKms`, and cloud KMS adapters (`HttpKmsProvider`, `AwsKmsProvider` SigV4, `GcpKmsProvider`).
- **`sm-wasi-http`**: WASI 0.3 (`wasip3`) async HTTP server and bounded outbound client bridge for Axum.
- **`sm-authn-oidc`**: OIDC access-token verifier for OpenID Connect WASI Hub supporting Ed25519 (`EdDSA`), post-quantum FIPS 204 `ML-DSA-65`, **RFC 8705 Mutual-TLS certificate-bound access tokens (`cnf.x5t#S256`)**, SSRF-safe JWKS discovery/caching, ID-token rejection, and RFC 8693 `act` + `run_id` delegation claims.
- **`sm-repository`**: PostgreSQL persistence over `wasi-pg-client` 0.4.0 with composite tenant keys and `FORCE ROW LEVEL SECURITY` (`SELECT set_config('app.organization_id', $1, true)` inside every request transaction).
- **`sm-sdk`** & **`wit/credentials.wit`**: Dual-target (`wasm32-wasip3` + native) Rust SDK (`SecretManagerClient`, `HarnessBrokerSession`, redacted/zeroized `SecretPayload` and `DynamicPgCredentials`) and capability-oriented WIT contract (`platform:credentials@0.1.0`) for `wasmcloud_platform_harness`.
- **`sm-api-wasi`**: Main HTTP API WASI 0.3 component + native binary covering organizations, projects, environments, versioned secrets, aliases, rotation jobs, two-person approvals, quotas, IAM bindings, dynamic `postgres_readonly` and `oauth_client` leases, 100% mutation/deny durable forensic audit (`client_ip`, `mtls_thumbprint`, W3C `trace_id`) with full SHA-256 recomputation, Prometheus `/metrics` (latency histograms + `MatchedPath`), durable per-org `/metrics`, HMAC-SHA256 signed security webhooks, autonomous Shamir quorum unseal, and the **Harness Opaque Credential Broker** (`POST /v1/organizations/{org}/credential-uses`).
- **`sm-admin-wasi` & `front/admin`**: Management console built with native Web Components (`HTMLElement`) + `lit-html` + `esbuild`, embedded into a dedicated immutable WASI 0.3 SPA component with strict CSP.
- **`sm-cli`**: Developer & CI/CD runner CLI (`sm-cli run --map ENV=<secret_uuid> -- <cmd>`, `export-env`, `secrets`, `quorum`) with zero-disk secret injection and memory zeroization.
- **`sm-migrate`**: Native PostgreSQL migration runner with advisory locking (`V1`–`V7`).

## Build & Run (WSL / Linux)

```bash
# 1. Build the Admin UI bundle (required before compiling sm-admin-wasi)
(cd front/admin && npm install && npm run build)

# 2. Run native unit tests across the workspace
cargo test --workspace

# 3. Compile both WASI 0.3 components for Wasm-Cloud-Platform
cargo build -p sm-api-wasi --target wasm32-wasip3 --profile wasi-release
cargo build -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release
```

See [docs/README.md](docs/README.md) for full operator/user guides with live screenshots, [docs/compliance-matrix.md](docs/compliance-matrix.md) for the OWASP / NIST / RFC 8705 / CNSA 2.0 / SOC 2 verification matrix, and [deploy/proxy-cookbook.md](deploy/proxy-cookbook.md) for PostgreSQL RLS role setup, reverse-proxy routing, and `wasmtime serve` flags.
