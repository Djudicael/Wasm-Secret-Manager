# Enterprise WASM Secret Manager Documentation

Use this index to choose a task. Every guide reflects verified behavior tested on **WASI 0.3 (`wasm32-wasip3`)** under `wasmtime serve` with PostgreSQL 17 `FORCE ROW LEVEL SECURITY`.

## Start here

1. [Getting started](getting-started.md) — start PostgreSQL with the hardened `sm_runtime` role, launch `sm_api_wasi.wasm` and `sm_admin_wasi.wasm` with `wasmtime serve`, sign in, and create your first organization.

## Workspace

2. [Secrets, versions, aliases, and rotation](secrets-and-lifecycle.md) — create projects and environments, store AES-256-GCM encrypted secret versions, manage aliases, schedule rotations, and destroy versions.
3. [Harness integration and opaque credential brokering](harness-and-broker.md) — issue bounded `RunGrant`s, execute multi-method/multi-auth typed HTTP connectors without disclosing plaintext to LLMs, and integrate `sm-sdk` + `wit/credentials.wit` into `wasmcloud_platform_harness`.
4. [Dynamic leases and engines](dynamic-leases.md) — configure `http_typed_connector` and `postgres_readonly` engines, create TTL roles, issue/renew/revoke leases, and reconcile expired roles.

## Governance

5. [Governance: IAM, Audit Trail, and Seal Controls](governance.md) — built-in roles & separation of duties, RBAC/ABAC policy bindings, SHA-256 hash-chained durable audit verification, and emergency lock/unseal.

## Operations & Reference

6. [Operations and Wasm-Cloud-Platform deployment](operations.md) — configure KMS providers (`quorum-unseal`, `platform-kek`, `http`, `aws-kms`, `gcp-kms`), RFC 8705 mTLS, `sm-cli`, live `OpenID-Connect-WASI-Hub` tests, `deploy/wcp/*.toml` manifests, and checksummed releases.
7. [REST API Reference](api-reference.md) — complete table of all `/v1/` and `/health` endpoints, required permissions, and security guarantees.
8. [Security & Compliance Verification Matrix](compliance-matrix.md) — audit-ready mapping from OWASP Secrets Management / ASVS, NIST SP 800-57, RFC 8705, CNSA 2.0 / FIPS 204, and SOC 2 / ISO 27001 controls to exact code and automated tests.
