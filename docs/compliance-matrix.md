# Security & Compliance Verification Matrix

This matrix maps industry security frameworks (**OWASP Secrets Management / ASVS**, **NIST SP 800-57 / 800-130**, **IETF RFC 8705 / 8693 / 9440**, **CNSA 2.0 / FIPS 204**, and **SOC 2 / ISO 27001**) to the exact implementation modules and automated tests in **Enterprise WASM Secret Manager**.

> Every control marked **Verified** is backed by executable tests (`cargo test --workspace` and `node front/admin/e2e/test-real-oidc-hub.mjs`) and compiled for both native and **`wasm32-wasip3` (WASI 0.3)**.

---

## 1. OWASP Secrets Management & OWASP ASVS

| Control | Standard Reference | Implementation | Automated Verification | Status |
|---|---|---|---|---|
| Zero plaintext in logs, `Debug`, `Display`, or errors | OWASP SM / ASVS V6.2 / V7.1 | `SecretBytes`, `SecretPayload`, `DynamicPgCredentials`, `ShamirShare` (`zeroize` + redacted `Debug`/`Display`); `ApiError` redacts 5xx internals | `sm_crypto::secret_bytes::tests::debug_and_display_never_leak_plaintext` | Verified |
| No browser/proxy caching of revealed secrets | ASVS V8.2.1 | Global `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` in `crates/sm-api-wasi/src/lib.rs` | `security_e2e::full_security_and_enterprise_governance_e2e` | Verified |
| Strict CSP & zero unsafe inline scripts in Admin UI | ASVS V14.4 | `crates/sm-admin-wasi` serves strict `Content-Security-Policy` with zero `unsafe-inline` / `unsafe-eval`, static bundle embedded at compile time | `sm-dev smoke` + `front/admin/e2e/run-wasi-docs.mjs` | Verified |
| Least privilege & separation of duties (`credential.use` vs `secret.payload.access`) | OWASP SM / ASVS V4.1 / V4.2 | Deterministic RBAC + ABAC engine in `crates/sm-core/src/policy.rs`; `OrgOwner` cannot read raw payloads by default; `RunGrant` cannot escalate to raw access | `sm_core::policy::tests::*` (4 unit tests) + `sdk_e2e` | Verified |
| Four-eyes / two-person approval for sensitive actions | OWASP SM / SOC 2 CC6.1 | `approval_requests` workflow in `crates/sm-api-wasi/src/routes/governance.rs`; self-approval strictly forbidden (`403`) | `security_e2e::full_security_and_enterprise_governance_e2e` | Verified |
| Outbound SSRF protection & origin allowlisting | ASVS V12.6.1 | Exact origin allowlist (`engine.allowed_destinations`), private/loopback/metadata IP blocking, zero HTTP redirects in `routes/broker.rs` & `routes/leases.rs` | `security_e2e::full_security_and_enterprise_governance_e2e` | Verified |
| Bounded short-lived dynamic credentials & revocation | OWASP SM | `postgres_readonly` (`VALID UNTIL`, `pg_terminate_backend`, `DROP ROLE`) and `oauth_client` (`client_credentials`) bounded by `min(requested, role.max, org.max, run_grant.remaining)` | `security_e2e::full_security_and_enterprise_governance_e2e` | Verified |
| Zero-disk secret injection for dev/CI | OWASP SM | `crates/sm-cli` (`sm-cli run --map ENV=<secret_uuid> -- <cmd>`) injects directly into child process env and zeroizes parent memory | `sm_cli::tests::*` | Verified |
| Idempotent writes & conflict detection | ASVS V13.1 | `Idempotency-Key` header + keyed HMAC request fingerprint (`409 Conflict` on mismatch) | `security_e2e::full_security_and_enterprise_governance_e2e` | Verified |
| Resource quotas & abuse prevention | ASVS V11.1 | Per-org quotas (`max_secrets`, `max_active_leases`, `max_run_grants`) returning `429 Too Many Requests` + 1 MiB body limit | `security_e2e::full_security_and_enterprise_governance_e2e` | Verified |

---

## 2. NIST SP 800-57 & NIST SP 800-130 (Key Management)

| Control | Standard Reference | Implementation | Automated Verification | Status |
|---|---|---|---|---|
| Envelope encryption with per-version random DEK | NIST SP 800-57 Part 1 | AES-256-GCM with fresh 256-bit CSPRNG DEK and 96-bit nonce per secret version (`crates/sm-crypto/src/envelope.rs`) | `sm_crypto::envelope::tests::roundtrip_encrypt_and_decrypt_succeeds` | Verified |
| Context-bound AAD preventing ciphertext swapping | NIST SP 800-38D | Length-framed canonical `EnvelopeAad` binding `(org_id, secret_id, version_id, payload_type)` | `sm_crypto::envelope::tests::tampered_ciphertext_and_cross_tenant_aad_fail_closed` | Verified |
| KEK rotation & batch DEK re-wrapping without plaintext exposure | NIST SP 800-57 §5.3.6 | `kek_versions` table + `rewrap_envelope` batch rotation in `crates/sm-api-wasi/src/routes/governance.rs` | `security_e2e::full_security_and_enterprise_governance_e2e` | Verified |
| Autonomous quorum unseal & emergency memory zeroization | NIST SP 800-57 / 800-130 | Pure-Rust GF(256) Shamir `t-of-n` (`QuorumSealedKms`), `PlatformKekKms`, `/v1/organizations/{org}/system/quorum/{init,unseal,seal}` | `sm_crypto::shamir::tests::*` (3 unit tests) | Verified |
| External KMS / Cloud KMS isolation | NIST SP 800-57 | `HttpKmsProvider` (OpenBao/Vault Transit), `AwsKmsProvider` (SigV4), `GcpKmsProvider` (REST v1); `dev-local` rejected in `SM_ENVIRONMENT=production` | `security_e2e::http_kms_provider_roundtrips_with_transit_server` + `sm_crypto::cloud_kms::tests::*` | Verified |

---

## 3. IETF OAuth 2.0 / OIDC & mTLS Standards

| Control | Standard Reference | Implementation | Automated Verification | Status |
|---|---|---|---|---|
| Access token validation (reject ID tokens, enforce `iss`, `aud`, `exp`, `nbf`, `kid`) | RFC 9068 / OIDC Core | `crates/sm-authn-oidc/src/lib.rs` (rejects `nonce`, `at_hash`, `typ=id+jwt`, `alg=none`, symmetric `HS*`) | `sm_authn_oidc::tests::*` + `front/admin/e2e/test-real-oidc-hub.mjs` | Verified |
| Mutual-TLS Certificate-Bound Access Tokens (`cnf.x5t#S256`) | RFC 8705 §3 & RFC 9440 | `crates/sm-authn-oidc/src/mtls.rs` + `AuthenticatedCaller` (`SM_MTLS_*`, fail-closed by default, constant-time thumbprint compare, 4 proxy header formats) | `sm_authn_oidc::mtls::tests::*` + `security_e2e::rfc8705_mtls_certificate_bound_access_token_enforcement` | Verified |
| Actor & delegated agent run claims (`act.sub`, `run_id`) | RFC 8693 | `VerifiedIdentity.actor_subject` & `run_id` enforced in `authorize_in_org` and persisted on every audit event | `sm_authn_oidc::tests::verifies_valid_eddsa_delegated_access_token` + `sdk_e2e` | Verified |
| Live cross-component OIDC Hub interoperability | OIDC Discovery / JWKS | Real `openid_connect_wasi.wasm` + `sm_api_wasi.wasm` running concurrently under `wasmtime serve` (WASI 0.3) | `node front/admin/e2e/test-real-oidc-hub.mjs` | Verified |

---

## 4. CNSA 2.0 & Post-Quantum Cryptography (PQC)

| Control | Standard Reference | Implementation | Automated Verification | Status |
|---|---|---|---|---|
| Post-quantum JWT signature verification (`ML-DSA-65`) | FIPS 204 / CNSA 2.0 | `JwkPublicKey::MlDsa65` (`kty: "AKP"`, `alg: "ML-DSA-65"`, 1952-byte pubkey) in `crates/sm-authn-oidc/src/lib.rs` | `sm_authn_oidc::parse_jwks` + `verify_signature` (native & `wasm32-wasip3`) | Verified |
| Quantum-resistant symmetric encryption at rest | CNSA 2.0 | 256-bit AES-GCM (`aes-gcm`) + 256-bit HMAC/SHA-256 (~128-bit post-quantum security margin against Grover) | `sm_crypto::envelope::tests::*` | Verified |
| Transport-layer PQC (`X25519MLKEM768`) | TLS 1.3 PQC | Delegated to edge gateway / `Wasm-Cloud-Platform` ingress (WASI components do not terminate TLS) | Infrastructure / gateway responsibility | Platform |

---

## 5. SOC 2 Type II / ISO 27001 (Multi-Tenancy & Auditability)

| Control | Standard Reference | Implementation | Automated Verification | Status |
|---|---|---|---|---|
| Database-enforced multi-tenant isolation | SOC 2 CC6.1 / ISO A.9 | PostgreSQL `FORCE ROW LEVEL SECURITY` on all tenant tables + dedicated `sm_runtime` (`NOSUPERUSER NOBYPASSRLS`) + `with_tenant_tx!` (`set_config('app.organization_id', $1, true)`) | `security_e2e::full_security_and_enterprise_governance_e2e` (real Podman PG 17) | Verified |
| Tamper-evident durable audit trail with forensic context | SOC 2 CC7.2 / ISO A.12.4 | 100% of state-changing mutations, reveals, and denials durably persisted as SHA-256 hash-chained `audit_events` (including `client_ip`, `mtls_thumbprint`, `trace_id`) + `/audit-events/verify` | `security_e2e::end_to_end_rls_crypto_broker_seal_and_audit` | Verified |
| Signed SIEM audit export & real-time security webhooks | SOC 2 CC7.2 | NDJSON export with HMAC-SHA256 checkpoints (`GET .../audit-events/export`) + real-time HMAC-SHA256 signed security webhooks (`X-SM-Signature-256`, SSRF-safe, fail-open) | `security_e2e::end_to_end_rls_crypto_broker_seal_and_audit` | Verified |
| Real-time & durable security telemetry + W3C Trace Context | SOC 2 CC7.1 / OWASP ASVS V7 | Prometheus `GET /metrics` with route-normalized labels & latency histogram buckets (optional `SM_METRICS_TOKEN`), W3C `traceparent` + `X-Request-Id`, durable per-org `GET /v1/organizations/{org}/metrics` ("who did what") | `security_e2e::prometheus_metrics_and_request_id_observability` + `end_to_end_rls_crypto_broker_seal_and_audit` | Verified |
| Supply-chain dependency & license policy | SLSA / OWASP SC | `deny.toml` + CI `cargo deny --locked check advisories bans licenses sources` | `.github/workflows/ci.yml` (`security` job) | Verified |
| Reproducible checksummed release artifacts | Supply Chain / SLSA | `./scripts/package-release.sh` produces `dist/SHA256SUMS.txt` covering WASI components, SQL migrations, WIT contracts, and WCP manifests | `./scripts/package-release.sh` | Verified |

---

## How to Re-Verify Everything Locally

```bash
# 1. Lint & formatting
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. Full unit + Podman PostgreSQL 17 RLS/KMS/Broker/Governance/mTLS e2e suite
cargo test --workspace

# 3. WASI 0.3 component builds
cargo build -p sm-api-wasi -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release
cargo check -p sm-sdk --target wasm32-wasip3

# 4. Live cross-component OIDC Hub + Secret Manager WASI 0.3 verification
(cd front/admin && node e2e/test-real-oidc-hub.mjs)
```
