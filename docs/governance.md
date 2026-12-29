# Governance: IAM, Audit Trail, and Seal Controls

The **Governance** section of the console enforces least privilege, tamper-evident accountability, and emergency containment across every organization.

## 1. IAM & Policy Evaluation (`/policies`)

Authorization is evaluated deterministically on every request (`sm-core::policy::evaluate_policy`) with **default deny**:

1. **Tenant & status preconditions**: the caller's principal, organization, and tenant membership must all be active and match the target `organization_id`.
2. **Organization guardrails**: tenant-wide limits (`allow_raw_payload_access`, `max_payload_bytes`, `max_lease_ttl_seconds`) cannot be relaxed by any role or policy binding.
3. **Delegation intersection**: when a request carries a Harness `RunGrant` (`run_id` claim), permissions are intersected with the run's approved tools, logical bindings, TTL, and usage budget; raw payload access and IAM mutations are unconditionally denied.
4. **Explicit `deny` precedence**: any matching `deny` binding overrides both built-in roles and `allow` bindings.

### Built-in Roles & Separation of Duties

| Role | Primary responsibility | Raw payload access? |
|---|---|---|
| `org_owner` | Organization administration, membership, policy delegation, key configuration | **No** (separated by design) |
| `security_admin` | Security policy management, audit export, key rotation, emergency seal/lock, lease revocation | **No** |
| `secret_manager` | Full secret/version/alias/rotation lifecycle, payload access, credential use, leases | **Yes** (unless disabled by org guardrail) |
| `credential_consumer` | Metadata listing, opaque `credential.use` brokering, dynamic leases | **No** |
| `metadata_reader` | Read-only discovery of secret metadata | **No** |
| `auditor` | Read-only policy inspection, audit trail reading and export | **No** |
| `connector_admin` | Configure `http_typed_connector` / `postgres_readonly` engines and TTL roles | **No** |
| `recovery_operator` | Emergency seal/unseal operations and audit inspection | **No** |

### Managing Memberships and Bindings in the Console

1. Open **Governance → IAM & Policies** (`/policies`).
2. Under **Assign OIDC Principal Role**, enter the principal's immutable OIDC **Issuer** and **Subject (`sub`)**, pick a built-in role, and click **Assign Role** (`PUT /v1/organizations/{org}/memberships`).
3. Under **Add Explicit Allow / Deny Binding**, select a principal, choose `deny` or `allow`, pick a permission (for example `secret.payload.access`), and click **Add Binding** (`PUT /v1/organizations/{org}/policy-bindings/{binding}`).

![IAM and Policy Bindings console showing tenant memberships and explicit bindings](assets/governance/policies.png)

---

## 2. Durable Hash-Chained Audit Trail, Forensics & Telemetry (`/audit`, `/`)

**100% of state-changing mutations, secret reveals, broker calls, and authorization denials (`403`)** are durably persisted to PostgreSQL `audit_events` before any sensitive side effect executes (and denials are committed in their own tenant-scoped transaction so they are never lost to rollback).

- **Fail closed**: if the audit write fails, the sensitive operation is aborted.
- **Forensic context**: every event captures `subject_id`, `actor_id` (`act.sub`), Harness `run_id`, `request_id`, `client_ip`, RFC 8705 `mtls_thumbprint` (`cnf.x5t#S256`), and W3C `trace_id` (`traceparent`), all sealed inside the SHA-256 hash chain.
- **No secret leakage**: plaintext payloads, bearer tokens, private keys, and raw upstream error dumps are never written to `audit_events`.
- **Tamper-evident hash chain**: each event stores `prev_hash` (starting from `"genesis"`) and `event_hash = SHA-256("sm-audit-v1:" || prev_hash || ":" || canonical_fields)`.

### Filtering, Verifying Chain Integrity & Checkpoints

Open **Governance → Audit Trail** (`/audit`):
- Filter directly in PostgreSQL by **`Action`**, **`Decision`** (`allow` / `deny`), **`Actor`**, or **W3C `Trace ID`**.
- The console automatically calls `GET /v1/organizations/{org}/audit-events/verify`, which **cryptographically recomputes** every event's SHA-256 hash to detect any silent database tampering, and displays **`SHA-256 verified · N events`**.
- Switch to the **Integrity Chain & Checkpoints** tab to inspect all signed HMAC-SHA256 checkpoints, create a new checkpoint (**Sign Checkpoint**), or download a full SIEM bundle (**Export SIEM**).
- Under **Security Overview → Telemetry & Actors** and **Alert Webhooks**, inspect durable `"who did what"` actor rankings (`1h` / `24h` / `7d` / `30d`) and configure real-time **HMAC-SHA256 signed alert webhooks** (`X-SM-Signature-256`).

![Durable Security Telemetry and Top Actors view showing activity breakdown and denials](assets/governance/telemetry-actors.png)

![Durable Audit Trail console showing hash-chained allow/deny events and SHA-256 verified status](assets/governance/audit-trail.png)

---

## 3. Emergency Lock, Seal & KMS Controls (`/system`)

The cluster maintains a persistent `system_seal_state` with a monotonic **`security_epoch`**:

| State | Data-plane behavior | Allowed governance actions |
|---|---|---|
| `ready` | Normal authenticated and authorized operations | All |
| `locked` / `sealed` | All secret reads, writes, broker calls, and lease issuances fail closed with `503 service_sealed` | `key.seal` (unseal), `audit.read` |
| `degraded` | Explicit failure on unavailable dependency (no plaintext fallback) | Remediation & audit |

### Operating Emergency Lock and Unseal

1. Open **Governance → Seal & KMS Status** (`/system`).
2. Enter an **Audit Reason** (for example an incident ticket ID).
3. Click **Emergency Lock** (`POST /v1/organizations/{org}/system/lock`) to increment `security_epoch`, block all data-plane operations immediately, and record a durable `key.seal.lock` audit event.
4. Once remediated, click **Unseal / Resume** (`POST /v1/organizations/{org}/system/unseal`). The server verifies KMS health before transitioning back to `ready` and recording `key.seal.unseal`.

### Autonomous Shamir Quorum Unseal (`t-of-n`)

When deployed with `SM_KMS_PROVIDER=quorum-unseal` (zero external KMS dependency), the **Autonomous Shamir Quorum Unseal** card on `/system` lets operators initialize a `t-of-n` GF(256) share set, submit shares one by one (`POST .../system/quorum/unseal`) until the threshold is reached, or immediately zeroize the in-memory root KEK (**Seal & Zeroize**).

![Seal and KMS Controls console showing cluster security state and monotonic security epoch](assets/governance/seal-status.png)
