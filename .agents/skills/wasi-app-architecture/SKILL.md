---
name: wasi-app-architecture
description: Architecture of the Enterprise WASM Secret Manager — Rust crates compiled to WASI 0.3 (P3 async) components on wasm32-wasip3, PostgreSQL through wasi-pg-client with RLS, envelope encryption with external KMS abstraction, OIDC Hub authentication, Harness credential brokering, and a lit-html admin UI served from its own WASI component.
---

# Enterprise WASM Secret Manager Architecture

## Crate Dependency Direction

Dependencies point strictly inward:

```text
sm-api-wasi ──► sm-authn-oidc ──► sm-wasi-http (wasm32)
     │        ├─► sm-crypto ────► sm-core (ZERO I/O)
     └────────┴─► sm-repository ─► sm-core (ZERO I/O)

sm-admin-wasi ──► sm-wasi-http (wasm32) + embedded front/admin/dist
sm-migrate ─────► wasi-pg-client (native only)
```

## Security Invariants

1. **Tenant isolation (`TEN-01`, `TEN-02`, `DB-01`)**: Every tenant table carries `organization_id` in composite primary/foreign keys and enforces PostgreSQL `FORCE ROW LEVEL SECURITY` scoped by `set_config('app.organization_id', $1, true)` inside every request transaction.
2. **Envelope encryption (`CR-01`, `CR-02`, `CR-03`)**: Fresh 256-bit DEK + 96-bit CSPRNG nonce per secret version, AES-256-GCM with canonical length-framed AAD binding `(domain, version, org_id, secret_id, version_id, payload_type)`. DEK is wrapped by tenant KEK via the `KmsProvider` trait.
3. **OIDC & Delegation (`ID-01`..`ID-04`)**: Validates access tokens from OpenID-Connect-WASI-Hub (Ed25519 `EdDSA` and post-quantum `ML-DSA-65`) with issuer allowlist, audience check, and RFC 8693 `act` / `run_id` delegation claims.
4. **IAM (`IAM-01`, `IAM-02`)**: Default deny, explicit deny overrides allow, organization guardrails cannot be relaxed by bindings.
5. **Audit admission (`AUD-01`, `AUD-02`)**: Sensitive operations write a durable `audit_events` admission record before releasing plaintext or executing brokered operations.
6. **Harness LLM safety (`AG-01`..`AG-03`)**: Agents call `/v1/organizations/{org}/credential-uses` with a run-scoped grant and logical binding; the trusted broker resolves and executes the typed operation without exposing secret bytes to the model.
