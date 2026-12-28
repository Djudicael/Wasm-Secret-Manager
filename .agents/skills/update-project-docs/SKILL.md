---
name: update-project-docs
description: Keep Enterprise WASM Secret Manager documentation and screenshots synchronized with implemented behavior. Use after feature, API, configuration, deployment, UI, or security changes, and when creating or refreshing human-facing guides and screenshots under docs/.
---

# Update Project Documentation

Document only verified behavior from the current working tree.

## Structure (`docs/`)

- `docs/README.md` — task-oriented index linking to all guides.
- `docs/getting-started.md` — quickstart with `wasmtime serve` (P3), PostgreSQL RLS, OIDC Hub, and Admin UI.
- `docs/secrets-and-lifecycle.md` — organizations, projects, environments, versioned secrets, envelope encryption, aliases, controlled reveal, rotation.
- `docs/harness-and-broker.md` — Harness `RunGrant` delegation, opaque `credential-uses` broker, typed HTTP connectors, `sm-sdk`, and `wit/credentials.wit`.
- `docs/dynamic-leases.md` — dynamic `postgres_readonly` leases, `http_typed_connector` engines, TTL roles, and expired lease reconciliation.
- `docs/governance.md` — IAM built-in roles & RBAC/ABAC policy bindings, SHA-256 hash-chained durable audit verification, and emergency lock/unseal.
- `docs/operations.md` — external `HttpKmsProvider`, live `OpenID-Connect-WASI-Hub` verification, Wasm-Cloud-Platform deployment (`deploy/wcp/`), and release packaging.
- `docs/api-reference.md` — complete REST API reference table.

## Screenshots (`docs/assets/<guide>/`)

- Capture screenshots only from a live **WASI 0.3 (`wasmtime serve`)** deployment of `sm_api_wasi.wasm` and `sm_admin_wasi.wasm` using Playwright (`front/admin/e2e/capture-docs.spec.js`).
- Use deterministic viewport (`1280x800`), non-sensitive sample data, and store PNGs under `docs/assets/<guide>/<name>.png`.
- Never capture real credentials, production tokens, connection strings, or workstation-specific paths.
- Refresh screenshots whenever visible UI flows or labels change.
