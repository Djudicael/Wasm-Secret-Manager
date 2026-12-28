# REST API Reference

All API endpoints live under `/v1/` (plus `/health*`), require a verified Bearer access token from **OpenID Connect WASI Hub** (`EdDSA` or `ML-DSA-65`), return `Cache-Control: no-store`, and enforce PostgreSQL `FORCE ROW LEVEL SECURITY` via `set_config('app.organization_id', $1, true)`.

Error responses use a stable JSON problem format: `{"code": "...", "error": "...", "request_id": "..."}` (`401`, `403`, `404`, `409`, `412`, `429`, `502`, `503`, `500`).

## Health & System

| Method & Path | Permission | Purpose |
|---|---|---|
| `GET /health` | Public | Service liveness + version (no I/O) |
| `GET /health/live` | Public | Liveness probe |
| `GET /health/ready` | Public | Readiness probe (DB `SELECT 1` + KMS health + seal state) |
| `GET /v1/system/seal` | Authenticated | Inspect cluster seal state and monotonic `security_epoch` |
| `POST /v1/organizations/{org}/system/lock` | `key.seal` | Emergency data-plane lock (`503 service_sealed`) |
| `POST /v1/organizations/{org}/system/unseal` | `key.seal` | Verify KMS health and resume `ready` state |

## Organizations, Projects & Environments

| Method & Path | Permission | Purpose |
|---|---|---|
| `GET /v1/organizations` | Authenticated | List organizations where caller has an active membership |
| `POST /v1/organizations` | Authenticated | Create organization + provision tenant KEK reference |
| `PATCH /v1/organizations/{org}` | `policy.manage` | Update org guardrails (`allow_raw_payload_access`), quotas (`max_secrets`, `max_active_leases`), or status |
| `POST /v1/organizations/{org}/keys/rotate` | `key.rotate` | Rotate tenant KEK and re-wrap all non-destroyed DEKs via KMS |
| `GET /v1/organizations/{org}/projects` | `secret.list` | List projects in organization |
| `POST /v1/organizations/{org}/projects` | `secret.create` | Create project (auto-creates `production` & `staging` envs) |
| `GET /v1/organizations/{org}/projects/{project}/environments` | `secret.list` | List environments in project |
| `POST /v1/organizations/{org}/projects/{project}/environments` | `secret.create` | Create custom environment |

## Static Secrets, Versions, Aliases & Rotation

| Method & Path | Permission | Purpose |
|---|---|---|
| `GET /v1/organizations/{org}/secrets` | `secret.list` | List secret metadata (paginated, scoped filters) |
| `POST /v1/organizations/{org}/projects/{project}/environments/{env}/secrets` | `secret.create` | Create secret metadata |
| `GET /v1/organizations/{org}/secrets/{secret}` | `secret.metadata.read` | Read secret metadata, versions metadata, and aliases |
| `POST /v1/organizations/{org}/secrets/{secret}/versions` | `secret.version.add` | Encrypt base64 payload (AES-256-GCM + fresh 256-bit DEK) and store immutable version |
| `GET /v1/organizations/{org}/secrets/{secret}/versions/{version}` | `secret.metadata.read` | Read single version metadata |
| `POST /v1/organizations/{org}/secrets/{secret}/versions/{version}/access` | `secret.payload.access` | Explicit raw plaintext reveal (durable audit admission before decrypt) |
| `POST /v1/organizations/{org}/secrets/{secret}/versions/{version}/disable` | `secret.version.disable` | Disable version acquisition |
| `POST /v1/organizations/{org}/secrets/{secret}/versions/{version}/enable` | `secret.version.enable` | Re-enable disabled or destroy-pending version |
| `POST /v1/organizations/{org}/secrets/{secret}/versions/{version}/destroy` | `secret.version.destroy` | Schedule `destroy-pending` or finalize `destroyed` (`envelope = NULL`) |
| `PUT /v1/organizations/{org}/secrets/{secret}/aliases/{alias}` | `secret.alias.update` | Promote mutable alias with optional CAS `expected_revision` |
| `POST /v1/organizations/{org}/secrets/{secret}/rotate` | `secret.rotate` | Schedule durable rotation job |
| `GET /v1/organizations/{org}/rotation-jobs` | `secret.list` | List durable rotation jobs |
| `POST /v1/organizations/{org}/rotation-jobs/{job}/advance` | `secret.rotate` | Execute rotation job (encrypt & promote new version, complete job) |

## Harness Run Grants & Opaque Credential Broker

| Method & Path | Permission | Purpose |
|---|---|---|
| `GET /v1/organizations/{org}/run-grants` | `policy.read` | List bounded agent run grants |
| `POST /v1/organizations/{org}/run-grants` | `policy.delegate` | Issue run-scoped grant (enforces parent-run narrowing) |
| `POST /v1/organizations/{org}/run-grants/{run}/revoke` | `policy.delegate` | Revoke run grant and cascade-revoke bound leases |
| `POST /v1/organizations/{org}/credential-uses` | `credential.use` | Execute typed operation via allowlisted connector with **zero secret disclosure** |

## Dynamic Engines & Leases

| Method & Path | Permission | Purpose |
|---|---|---|
| `GET /v1/organizations/{org}/engines` | `secret.list` | List configured engines / typed connectors |
| `POST /v1/organizations/{org}/engines` | `engine.configure` | Configure `http_typed_connector` or `postgres_readonly` engine |
| `GET /v1/organizations/{org}/engine-roles` | `secret.list` | List lease roles |
| `POST /v1/organizations/{org}/engines/{engine}/roles` | `role.manage` | Create TTL-bounded engine role |
| `GET /v1/organizations/{org}/leases` | `secret.list` | List leases (metadata only, never credentials) |
| `POST /v1/organizations/{org}/engine-roles/{role}/leases` | `lease.issue` | Issue lease (provisions real temporary PG role for `postgres_readonly`) |
| `POST /v1/organizations/{org}/leases/{lease}/renew` | `lease.renew` | Renew active renewable lease up to `max_expires_at` |
| `POST /v1/organizations/{org}/leases/{lease}/revoke` | `lease.revoke` | Revoke lease (terminates PG sessions & drops role) |
| `POST /v1/organizations/{org}/leases/reconcile` | `lease.revoke` | Reconcile & drop expired orphaned dynamic leases |

## IAM & Durable Audit

| Method & Path | Permission | Purpose |
|---|---|---|
| `GET /v1/organizations/{org}/memberships` | `policy.read` | List tenant memberships |
| `PUT /v1/organizations/{org}/memberships` | `policy.manage` | Assign built-in role to an OIDC `(issuer, subject)` principal |
| `GET /v1/organizations/{org}/policy-bindings` | `policy.read` | List explicit allow/deny policy bindings |
| `PUT /v1/organizations/{org}/policy-bindings/{binding}` | `policy.manage` | Create/update policy binding with optional CAS `expected_revision` |
| `GET /v1/organizations/{org}/audit-events` | `audit.read` | Query tenant-scoped durable audit trail |
| `GET /v1/organizations/{org}/audit-events/verify` | `audit.read` | Verify SHA-256 integrity chain (`genesis` → `latest_hash`) |
| `POST /v1/organizations/{org}/audit-events/checkpoint` | `audit.export` | Create signed HMAC-SHA256 audit checkpoint |
| `GET /v1/organizations/{org}/audit-events/checkpoints` | `audit.read` | List signed audit checkpoints |
| `GET /v1/organizations/{org}/audit-events/export` | `audit.export` | Export SIEM JSON bundle with latest signed checkpoint |
| `GET /v1/organizations/{org}/approvals` | `policy.read` | List two-person approval requests |
| `POST /v1/organizations/{org}/approvals` | `secret.metadata.read` | Create scoped approval request |
| `POST /v1/organizations/{org}/approvals/{approval}/approve` | `policy.manage` | Approve request (strictly forbids self-approval) |
| `POST /v1/organizations/{org}/approvals/{approval}/reject` | `policy.manage` | Reject request (strictly forbids self-approval) |
