# Operations and Wasm-Cloud-Platform Deployment

## KMS Providers (Autonomous WASI Production & Optional Cloud Adapters)

`SM_KMS_PROVIDER=dev-local` is **rejected at startup** when `SM_ENVIRONMENT=production`. Choose the mode that fits your deployment:

1. **Autonomous Shamir Quorum Unseal (`SM_KMS_PROVIDER=quorum-unseal`)** — zero external KMS dependency:
   - Starts sealed in memory (`SM_QUORUM_THRESHOLD=3`, optional `SM_QUORUM_KEY_FINGERPRINT`).
   - Initialize `t-of-n` shares via `POST /v1/organizations/{org}/system/quorum/init`, unseal via `POST /v1/organizations/{org}/system/quorum/unseal`, and immediately zeroize the root KEK via `POST /v1/organizations/{org}/system/quorum/seal` (or via `sm-cli quorum init|unseal|seal`).
2. **Autonomous Platform-Injected KEK (`SM_KMS_PROVIDER=platform-kek`)** — zero external KMS dependency:
   - Uses a high-entropy 32-byte hex root KEK (`SM_PLATFORM_KEK_HEX`) injected by `Wasm-Cloud-Platform`'s sealed runtime secrets.
3. **OpenBao / Vault Transit HTTP KMS (`SM_KMS_PROVIDER=http`)**:
   ```bash
   SM_ENVIRONMENT=production
   SM_KMS_PROVIDER=http
   SM_KMS_ENDPOINT=https://kms.security.internal:8200
   SM_KMS_AUTH_TOKEN=<short-lived-service-token>
   ```
4. **AWS KMS (`SM_KMS_PROVIDER=aws-kms`)** — pure-Rust AWS SigV4 (`SM_AWS_KMS_REGION`, `SM_AWS_KMS_ACCESS_KEY_ID`, `SM_AWS_KMS_SECRET_ACCESS_KEY`, optional `SM_AWS_KMS_SESSION_TOKEN` / `SM_AWS_KMS_ENDPOINT` / `SM_AWS_KMS_DEFAULT_KEY_ID`).
5. **Google Cloud KMS (`SM_KMS_PROVIDER=gcp-kms`)** — Cloud KMS v1 REST (`SM_GCP_KMS_KEY_RESOURCE`, `SM_GCP_KMS_ACCESS_TOKEN`, optional `SM_GCP_KMS_ENDPOINT`).

All 5 production providers bind each DEK wrap/unwrap call with canonical AAD context and compile natively to **`wasm32-wasip3`**.

## Developer & CI/CD Runner (`sm-cli`)

`crates/sm-cli` fetches secrets over HTTPS/OIDC and injects them directly into child process environments without ever writing plaintext secrets to disk:

```bash
export SM_API_URL=https://sm.example.internal
export SM_ACCESS_TOKEN=<oidc-bearer-token>
export SM_ORG_ID=<org-uuid>

sm-cli run --map DATABASE_URL=<secret-uuid> --map API_KEY=<secret-uuid> -- ./my-service
sm-cli export-env --map API_KEY=<secret-uuid>
sm-cli quorum status
```

## Mutual-TLS Certificate-Bound Access Tokens (RFC 8705)

`sm_api_wasi.wasm` supports **RFC 8705 §3** certificate-bound access tokens (`cnf["x5t#S256"]`) issued by **OpenID Connect WASI Hub (`0.4.0+`)** behind a TLS-terminating edge proxy (Wasm-Cloud-Platform gateway, Envoy, Caddy, Traefik, Nginx, HAProxy).

```bash
# Required opt-in (defaults to false / fail-closed).
# Enable ONLY when the first-hop proxy strips and overwrites incoming cert headers.
SM_MTLS_TRUST_PROXY_CERT_HEADER=true
# Header carrying the client cert: RFC 9440 `:BASE64:`, URL-encoded PEM, raw PEM, or raw Base64 DER
SM_MTLS_CERT_HEADER=client-cert
# Optional: require proxy PKI verification header (SUCCESS, VERIFIED, or 0)
SM_MTLS_VERIFY_HEADER=x-ssl-client-verify
# Optional: reject any access token that does not carry cnf.x5t#S256
SM_MTLS_REQUIRE_BOUND_TOKENS=false
```

- When an access token contains `cnf.x5t#S256`, `sm-api-wasi` computes `base64url_nopad(SHA-256(DER))` of the forwarded client certificate in pure Rust and compares it in constant time.
- If `SM_MTLS_TRUST_PROXY_CERT_HEADER=false`, any certificate-bound token is **rejected fail-closed (`401`)** so sender-constrained tokens can never silently downgrade.

## Observability, Metrics, Distributed Tracing, and Security Webhooks

- **Prometheus scrape endpoint (`GET /metrics`)**: exposes route-normalized counters (`MatchedPath`, bounded cardinality), real latency histogram buckets (`sm_http_request_duration_ms_bucket{le="5|25|100|500|2000|+Inf"}` for p50/p95/p99), `sm_service_info`, `sm_kms_quorum_sealed`, `sm_auth_{success,mtls_bound,failures}_total`, `sm_policy_decisions_total`, `sm_audit_events_written_total`, `sm_secret_reveals_total`, `sm_credential_uses_total`, `sm_leases_{issued,revoked}_total`, and `sm_webhooks_{delivered,failed}_total`. Set `SM_METRICS_TOKEN` in production to require `Authorization: Bearer <token>` on `/metrics`.
- **W3C Trace Context (`traceparent`) & `X-Request-Id`**: every HTTP response echoes both `X-Request-Id` and W3C `traceparent` (`00-<trace_id>-<span_id>-01`). Every persisted `audit_events` row captures `client_ip`, `mtls_thumbprint` (`cnf.x5t#S256`), and `trace_id` inside the SHA-256 hash chain for end-to-end forensic correlation across Gateway → OIDC Hub → Secret Manager → Harness.
- **Durable per-organization metrics (`GET /v1/organizations/{org}/metrics?window_hours=24`)**: queries PostgreSQL under `FORCE RLS` (`AuditRead` permission) to return activity totals, allow/deny action breakdowns, active secrets/leases/grants/approvals, and top actors ("who did what") even across WASI scale-to-zero restarts — also viewable live in the Admin UI under **Security Overview → Telemetry & Actors**.
- **Real-time HMAC-SHA256 Security Alert Webhooks (`GET/POST/DELETE /v1/organizations/{org}/webhooks`, `POST .../test`)**: dispatches signed JSON alerts (`X-SM-Signature-256: sha256=...`, `X-SM-Event-Id`, `X-SM-Trace-Id`, SSRF-safe, fail-open) when matching events (`deny`, `secret.payload.access`, `key.seal.*`, `*`) fire.

## Wasm-Cloud-Platform Manifests (`deploy/wcp/`)

Two WASI 0.3 components are deployed per environment:

- [deploy/wcp/secret-manager-api.example.toml](../deploy/wcp/secret-manager-api.example.toml) — `sm_api_wasi.wasm`, network profile `egress-allowlist` restricted to PostgreSQL, external KMS, and OpenID Connect WASI Hub; `[gateway]` restricted to `secret-manager-admin` and Harness callers.
- [deploy/wcp/secret-manager-admin.example.toml](../deploy/wcp/secret-manager-admin.example.toml) — `sm_admin_wasi.wasm`, network profile `deny-all` (zero outbound network access).

## PostgreSQL Role Hardening

1. Apply migrations with the schema-owner role:
   ```bash
   SM_DATABASE_URL="postgresql://sm_owner:***@pg:5432/secret_manager" cargo run -p sm-migrate
   ```
2. Run `sm_api_wasi.wasm` with a dedicated `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` role (`sm_runtime`) granted only `SELECT, INSERT, UPDATE, DELETE` on application tables so `FORCE ROW LEVEL SECURITY` is strictly enforced on every query.

## Packaging a Release

```bash
./scripts/package-release.sh
```

This builds `front/admin`, compiles both `wasm32-wasip3` components (`--profile wasi-release`), assembles `dist/{components,migrations,deploy,wit}`, and writes `dist/SHA256SUMS.txt`.

## Live Cross-Component OIDC Hub Verification & Screenshots

To verify `sm_api_wasi.wasm` directly against a live **`openid_connect_wasi.wasm`** instance under `wasmtime serve` (WASI 0.3 P3):

```bash
(cd front/admin && node e2e/test-real-oidc-hub.mjs)
```

To re-validate the full UI under `wasmtime serve` and refresh all screenshots under `docs/assets/`:

```bash
(cd front/admin && npm run e2e:docs)
```
