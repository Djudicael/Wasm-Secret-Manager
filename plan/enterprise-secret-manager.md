# Enterprise Secret Manager
## Technical architecture and implementation specification for a Rust, WASI and agentic platform

**Status:** Proposed architecture / implementation baseline  
**Date:** 2026-12-26  
**Target:** Multi-tenant, self-hosted or managed infrastructure; vendor-neutral interfaces; Rust implementation; PostgreSQL persistence; existing OIDC identity system; WASI Preview 2 component integration, with future runtime evolution.

> This document describes a security target, not an assurance claim. No existing platform, identity provider, cryptographic implementation or deployment has been audited. Production release requires independent security review, operational validation and documented residual-risk acceptance.

## 1. Scope and requirement language

The service manages static secrets, versioned credentials, short-lived dynamic credentials, controlled use of credentials without disclosure, and associated policy, audit and lifecycle operations. It serves humans, CI/CD, native/containerized services, WASI components and autonomous agents.

- **[REQ]** Mandatory security or correctness property for the relevant feature. MUST/MUST NOT express release requirements, not claims about existing code.
- **[DESIGN]** Proposed implementation choice; alternatives are permitted if they satisfy the requirements.
- **[TARGET]** Initial measurable operational objective, subject to load testing and customer requirements.
- **[LATER]** Deferred capability; do not advertise it until implemented and tested.

### 1.1 Product boundaries

| Capability | Initial release | Advanced release |
|---|---|---|
| Organizations, projects, environments, IAM | Yes | Federation, custom roles, approval workflows |
| Versioned static secrets | Yes | Advanced retention and regional policies |
| Encryption and external root of trust | Yes | Customer-managed/external keys; independent tenant seal |
| Audit and incident controls | Yes | Signed checkpoints, customer SIEM exports |
| HTTP and WASI integrations | Yes | Broader SDK and provider adapters |
| Opaque credential use | Limited typed connectors | Broader operation-specific capabilities |
| Dynamic secrets and leases | After static core | Multiple provider connectors |
| Automated rotation | Manual version promotion first | Durable orchestration and reconciliation |
| PKI, SSH CA, transit cryptography | No | Separate products or engines |

The Secret Manager is not automatically a general KMS, PKI, password manager, identity provider, or workflow execution platform. It consumes identity and cryptographic services through narrow interfaces. Separate service boundaries do not require separate microservices at the outset.

### 1.2 Reference systems

| Reference | Adopted principle | Important distinction |
|---|---|---|
| Google Secret Manager [G1–G3] | Versioning, explicit rollout, IAM, customer-controlled encryption keys | Scheduled rotation notifications are not a universal credential-rotation engine |
| Vault [V1–V4] | Cryptographic storage barrier, deny-by-default access, leases, durable audit | Vault's architecture and implementation are not assumed to be interchangeable with this service |
| OpenBao [B1–B3] | namespaces, sealing, lease lifecycle | Tenant-local sealing depends on version and configuration; namespace authorization is not inherently cryptographic isolation |
| OWASP [O1] | least privilege, lifecycle control, logging and rotation | Guidance informs tests but is not a certification |

## 2. Threat model

### 2.1 Assets and adversaries

Assets include plaintext and encrypted payloads, DEKs/KEKs, bearer tokens, workload bootstrap credentials, tenant membership and policies, metadata, leases, downstream credentials, recovery material, audit integrity, backups and availability.

| Threat / adversary | Required controls | Residual risk |
|---|---|---|
| Malicious authenticated customer | Tenant-scoped policy, composite DB identifiers, RLS, quotas, non-enumerable errors | Shared resource side channels |
| Compromised WASI guest or agent | Minimal host imports, per-run identity, typed credential operations, network controls | Authorized tool effects may still be abused |
| Prompt injection / malicious tool output | No model-visible credentials, trusted tool dispatcher, independent authorization, output bounds | Business data may leak through legitimate operations |
| Stolen JWT or workload credential | Audience and issuer validation, short TTL, sender binding where supported, revocation | Unbound bearer token usable until expiry |
| Database / snapshot compromise | External KMS, envelope encryption, authenticated context, encrypted backups | Metadata leakage; deletion, rollback or corruption |
| Malicious DB administrator | Separate KMS access, independent audit, integrity monitoring | PostgreSQL superuser can bypass RLS; can alter policy data |
| Privileged platform operator | Separation of duties, just-in-time privileged workflows, independent audit | A compromised live decrypt-capable component may exfiltrate secrets |
| Compromised connector | Least privilege provider credential, isolated execution, egress allowlists, tenant binding | Connector can misuse legitimately granted privileges |
| Supply-chain compromise | Locked dependencies, SBOM, reproducible builds where possible, signed deployments | Vulnerabilities in trusted libraries/runtime |
| Network attacker | Authenticated TLS, endpoint validation, controlled egress | Compromised endpoints are outside TLS protection |
| KMS outage or key loss | Recovery rehearsals, HA, bounded key usage, no plaintext fallback | Unrecoverable key loss may make data permanently unreadable |
| Audit tampering or outage | Durable audit admission, independent append-only sinks, checkpoints | Tampering before event creation by compromised trusted code |
| Denial of service | Rate/size/lease limits, admission control, isolation, overload handling | External provider outages |

### 2.2 Trust boundaries

```mermaid
flowchart TD
  U[Human / CI / external client] --> API[Secret Manager API]
  ID[Existing OIDC and workload identity] --> API
  G[Untrusted WASI guest / LLM] --> H[Trusted host / tool broker]
  H --> API
  API --> P[Policy decision and enforcement]
  P --> S[Secret lifecycle core]
  S --> K[External KMS / HSM]
  S --> D[(PostgreSQL ciphertext and metadata)]
  S --> A[Durable independent audit pipeline]
  S --> C[Isolated credential connector]
  C --> E[Approved external service]
```

**[REQ T-01]** Treat request bodies, resource names, labels, guest-provided identities, headers, tool arguments, provider responses, database contents and model output as untrusted. No tenant identity may be derived solely from user input.

**[REQ T-02]** Storage encryption protects against offline storage compromise; it does not protect against a live process that can legitimately decrypt, against malicious policy modifications, or against rollback of valid ciphertext. Explicitly document these limits.

**[REQ T-03]** No customer storage or workload runtime may hold the global root of trust. The trusted computing base includes the identity issuer, policy enforcement, crypto service, authorized broker, KMS and their deployment chain. Keep it small.

**[REQ T-04]** All cross-boundary calls are authenticated, authorized, bounded, and audited where sensitive. Administrative and runtime paths have distinct privileges.

**[DESIGN]** Offer three isolation tiers: shared deployment with logical isolation and per-tenant KEKs; dedicated data plane and KMS identities; fully separate customer deployment/trust domain. Do not equate any tier with protection against a malicious authorized host operator. If that is a requirement, evaluate client-side encryption or an independently attested enclave architecture separately.

## 3. Multi-tenancy and organization model

### 3.1 Resource hierarchy

```text
platform
  organization (immutable UUID; billing and security boundary)
    project
      environment (production / staging / custom)
        secret
          version
          alias
        engine configuration / role
          lease
    principals, groups, roles, bindings, audit policy, key settings
```

**[REQ TEN-01]** Organization membership is verified from authoritative state, including active status. A principal can belong to multiple organizations, but a request has exactly one tenant context, resolved server-side and checked against its target. Cross-tenant administration requires a distinct control-plane operation and explicit authorization.

**[REQ TEN-02]** All tenant-owned rows, cache entries, object keys, jobs, events, policy evaluations, provider configurations and metrics access are tenant-scoped. Identifiers are immutable; names are display/routing metadata. Use canonical UTF-8 normalization or a restrictive ASCII identifier grammar and reject ambiguous paths, double encoding, traversal and wildcard confusion.

**[REQ TEN-03]** No platform support role implicitly reads customer payloads. Organization owners administer membership and policy; payload access is separate. A role able to grant payload access can indirectly obtain it unless restricted by governance; label this capability accurately.

**[DESIGN]** Model tenant lifecycle as provisioning → active → suspended → deletion-pending → deleted. Provision KMS references and default policies before activation. Suspension denies new reads/issuance and schedules revocation; authorized security remediation remains available. Offboarding revokes access, handles, leases and external credentials; deletes data according to retention and backup policy; preserves required audit records.

Use tenant-specific quotas for throughput, stored bytes, secrets, versions, policy size, active leases, connector concurrency, audit retention and egress. Organization policy sets mandatory conditions (e.g. permitted providers, regions, maximum TTL, raw-access prohibition); descendants can narrow but never relax them. Dedicated deployment should be available when cryptographic or operator isolation requirements exceed shared service guarantees.

## 4. Identity and OIDC integration

### 4.1 Principals

| Kind | Source | Credential |
|---|---|---|
| Human | Existing OIDC provider, federated IdP | OAuth access token, step-up for sensitive actions |
| Service | Registered confidential client | Short-lived access token, preferably asymmetric client authentication |
| Workload | Attested scheduler/runtime identity | mTLS or workload token with explicit audience |
| Agent run | Harness trusted control plane | Narrow delegated token bound to run/workload |
| Connector | Secret Manager engine identity | Short-lived isolated service identity |
| Recovery operator | Independent emergency trust path | Quorum-controlled recovery authorization |

Use immutable external identity keys (issuer, subject), not email, as identity mappings. For workload identity, never give guests the host's broad service credential. Attested workload identity may use SPIFFE X.509 SVIDs [S5], or a comparable existing mechanism. CI identity federation should avoid long-lived bootstrap passwords.

### 4.2 Token verification and federation

**[REQ ID-01]** The API accepts only access tokens produced for this resource server, not OIDC ID tokens. Enforce issuer allowlists, signature algorithms, keys, intended audience, expiry, not-before where present, token type and required claims under a documented profile. Reject unsupported algorithms and unexpected key sources; never trust attacker-provided JWKS URLs. Follow RFC 9700, 8725 and, for JWT access tokens using that profile, RFC 9068 [S1–S3].

**[REQ ID-02]** Issuer configuration is trusted administrative state. Fetch discovery and JWKS only from approved HTTPS endpoints with bounded timeouts and caching; avoid SSRF and uncontrolled refresh on unknown key IDs. Key rotation must support overlap. Unknown or invalid keys fail closed. Opaque tokens require authenticated introspection, not JWT parsing.

**[REQ ID-03]** Token scopes are upper bounds, not resource grants. Verify current membership, workload status, organization policy and run authorization independently. Do not blindly trust tenant/group claims from external IdPs; map them through approved federation configuration. Deprovisioning must invalidate authorization within a documented bound.

**[DESIGN]** Use authorization code + PKCE for browser login, confidential client auth for service identity, and sender-constrained credentials (mTLS or DPoP where supported) for sensitive service access. A trusted gateway must authenticate forwarded identity context and strip caller-supplied identity headers. Never place tokens in URLs.

Initial targets: 5-minute access token lifetime for sensitive workload operations, policy invalidation within 5 seconds for ordinary reads and synchronous authoritative validation for raw payload access, lease issuance and IAM changes. These are starting settings, not standards. Do not rely on token expiration alone for account suspension.

### 4.3 Delegation for the harness

The harness exchanges a user's or service's authorized identity for a run-scoped credential through the existing authorization server (RFC 8693 [S4] if supported). The authorization server—not the LLM—establishes the delegation.

```json
{
  "iss": "https://identity.example.invalid",
  "sub": "principal-user-123",
  "aud": "secret-manager",
  "client_id": "trusted-harness",
  "act": {"sub": "workload-agent-run-456"},
  "scope": "credential.use",
  "org_id": "org-a",
  "run_id": "run-456"
}
```

Illustrative claims only: timestamps, token IDs, sender-binding and profile-specific claims omitted. Custom claims require a versioned contract and validated issuer.

**[REQ ID-04]** Delegated authority is the intersection of subject entitlements, actor entitlements, tool permissions, run scope, token limits and organization policy. The issuer validates both participants; the resource server checks current authorization. Delegation cannot amplify privileges or cross tenants. Child runs cannot widen scope or outlive parents. End-of-run revocation is independent of the model's cooperation.

**[DESIGN]** Create an immutable run record including tenant, subject, actor, approved tool set, resource scope, expiry and parent run. Log both actor and subject. Autonomous service tasks use a service identity rather than inventing a human delegator.

## 5. IAM and policy evaluation

### 5.1 Permissions and roles

| Permission | Meaning |
|---|---|
| secret.create / list / metadata.read | Resource discovery and metadata |
| secret.version.add / disable / enable / destroy | Payload lifecycle without implied read |
| secret.payload.access | Explicit raw plaintext retrieval |
| credential.use | Operation-bound use without plaintext disclosure |
| secret.alias.update / rotate | Promotion and rotation control |
| engine.configure / role.manage | Configure providers and dynamic access |
| lease.issue / renew / revoke | Temporary credential lifecycle |
| policy.read / manage / delegate | Policy administration, restricted grant authority |
| audit.read / export | Audit access |
| key.configure / rotate / seal | Separate key governance |

Suggested built-in roles: organization owner, security administrator, secret manager, credential consumer, metadata reader, auditor, connector administrator, recovery operator. Publish exact privilege sets and their indirect escalation possibilities. A connector administrator able to change a credential destination may effectively disclose it; require distinct approval and destination validation.

**[REQ IAM-01]** Default deny; explicit deny overrides allow. Resource ownership and tenant isolation are mandatory preconditions, not optional policy statements. Every route and background job uses one shared authorization enforcement contract. Separate payload access from metadata, use from disclosure, and policy administration from consuming secrets.

**[REQ IAM-02]** Roles are permission bundles; scoped bindings attach subjects/groups to resources. Inherited allows cannot override organization constraints. Policy mutation must be authorized against both current authority and requested effects (including self-grants, role edits and group changes).

**[DESIGN]** Evaluate RBAC + constrained ABAC using a typed policy language or Cedar-like engine. No arbitrary scripts, remote policy functions or caller-controlled evaluation attributes. Policies include principal, operation, resource IDs, conditions and revision. Use deterministic evaluation, bounded complexity and a reason code. Version policy semantics; write an authorization conformance suite before adopting a library.

```json
{
  "effect": "allow",
  "principal": {"type": "workload", "id": "reporting"},
  "actions": ["credential.use"],
  "resource": {"org": "org-a", "project": "reports", "env": "prod", "secret": "github"},
  "conditions": {"connector": "github-read", "operation": "list-issues", "max_run_ttl_seconds": 300}
}
```

Conditions derive from verified context (server time, workload attestation, policy-approved connector configuration), not raw model-supplied fields. Policy syntax is illustrative.

### 5.2 Decision consistency

```text
authenticate → resolve tenant and resource → load current authorization state
→ enforce organization guardrails → evaluate deny/allow → durable audit admission
→ perform operation → audit outcome
```

Use policy revision/authorization epoch in cache keys, with reliable invalidation and short maximum lifetimes. Sensitive operations use authoritative state; a policy change in flight has an explicitly defined linearization point. Revalidate when executing a delayed job, renewing a lease, resolving a handle or promoting a version. If policy evaluation fails, deny. For external side effects that cannot be atomic with policy updates, record the authorization revision, minimize the execution window and reconcile or revoke after cancellation. Do not promise retroactive cancellation of an already-disclosed credential.

**[LATER]** Approval requests bind the exact operation, resource/version, principal, destination, policy revision, expiry and nonce; distinct approvers, no self-approval, single-use fulfillment and reauthorization at execution.

## 6. Cryptographic architecture and external KMS

### 6.1 Envelope encryption

**[REQ CR-01]** Payloads must be authenticated-encrypted before persistence. Use well-reviewed cryptographic implementations and OS-provided entropy. Never implement an AEAD, key wrapping or secret-sharing primitive from scratch. Encryption keys and plaintext must not be stored together in recoverable plaintext.

**[DESIGN]** Use a fresh 256-bit DEK per immutable secret version and AES-256-GCM with a 96-bit nonce and 128-bit tag, following the applicable GCM guidance [S6]. Generate each DEK and nonce with the operating-system CSPRNG. A DEK is used for one encryption only; retries either reuse the complete already-encrypted envelope unchanged or generate a new DEK/nonce pair. Never reuse a key/nonce pair for different content.

```text
External KMS/HSM root of trust
  └── tenant-specific KEK (versioned, non-exportable where feasible)
        └── wrap fresh DEK for secret version
              └── AEAD encrypt secret bytes
PostgreSQL stores envelope, not plaintext:
  format_version, algorithm_id, tenant_id, secret_id, version_id,
  nonce, ciphertext_with_tag, wrapped_dek, KEK_reference, KEK_version
```

Use canonical, unambiguous length-framed AAD containing domain separator, envelope version, organization UUID, secret UUID, version UUID and payload type. AAD is recomputed from authorized immutable resource identity, never accepted blindly from stored bytes. Include immutable algorithm context; version algorithm changes explicitly. Bind wrapping context to the tenant and version where the provider supports authenticated context. Prevent substitution through server-approved KEK mapping and strict envelope validation even if a KMS lacks context support. A mutable alias is not AAD.

### 6.2 Write / read contracts

Write:
1. Authorize version addition and allocate immutable version ID.
2. Generate DEK and nonce; encrypt payload with canonical AAD.
3. Wrap DEK with authorized tenant KEK; obtain actual provider key/version.
4. Insert immutable authenticated envelope and metadata transactionally; zeroize temporary plaintext and DEK buffers on best-effort basis.
5. Record outcome, return only metadata. Handle KMS or DB failure without plaintext fallback.

Read:
1. Authenticate and authorize exact version; validate enabled state and audit admission.
2. Load tenant-scoped envelope; reject unknown format, invalid lengths, or unauthorized key reference.
3. Unwrap DEK using the trusted KMS identity; verify authenticated ciphertext with expected AAD before releasing any bytes.
4. Deliver only through authorized raw-access path or trusted credential adapter; finalize audit. Clear transient buffers.

**[REQ CR-02]** Never emit unauthenticated plaintext. Authentication failures are security events and generic client errors, not opportunities to try arbitrary keys. Bound payload lengths and decoding allocation. Cryptographic error details are restricted.

**[REQ CR-03]** DB compromise must not grant access to KMS operations. Separate DB administrator, KMS administrator, service identity and audit writer. KMS permission should be restricted to approved tenant keys, preferably separate identities per tenant/isolation tier. Do not infer key authorization from the stored key reference alone.

### 6.3 Key management and provider neutrality

The Secret Manager consumes a KMS abstraction, not a bespoke universal KMS. Define narrow operations: wrap, unwrap, key status, active version lookup, optionally rewrap. Managed cloud KMS, external KMS, HSM or self-hosted audited provider are adapters. Use authenticated transport and credential federation. A development software key provider must be explicitly unavailable in production.

Persist provider ID, stable key reference and actual key version. Never expose provider credentials to users/guests or log them. Pin providers and key mapping in approved control-plane configuration. Distinguish:
- payload rotation (external credential changes);
- KEK rotation (new wrapping version, existing ciphertext unchanged);
- DEK re-encryption (fresh encryption of plaintext, needed for some compromise cases);
- key revocation/destruction (availability and recovery implications).

On KEK rotation, new writes use the active version. Existing versions remain readable via previous enabled key versions until verified rewrap finishes; update envelopes with optimistic concurrency and record progress. If a KEK is compromised, rewrap alone may not undo exposure of copied old envelopes; assess DEK re-encryption and downstream credential rotation. Never destroy older keys before testing restore and accounting for backups. See Google CMEK and NIST key lifecycle guidance [G2, S7].

**[LATER]** CMEK/BYOK: customers authorize a dedicated key for their tenant, with region and provider policy, documented disable/delete semantics, monitored connectivity and migration. BYOK import is provider-specific; external key control is not equivalent to client-side encryption. Do not advertise FIPS compliance without validated module/configuration and evidence.

### 6.4 In-memory and transport protection

**[REQ CR-04]** TLS is mandatory on external and internal links crossing trust boundaries; prefer TLS 1.3, enforce certificate validation and mTLS for sensitive service-to-service calls. Trust stores and certificates have rotation procedures. Disable request/response body logging on all sensitive routes including proxies, tracing, error reporting and crash collection.

**[DESIGN]** Use secrecy/zeroize wrappers, non-Debug payload types, minimal copies, bounded allocation and explicit destruction paths. Disable core dumps and unauthorized debugger access, restrict swap and process inspection, use hardened service accounts. Memory zeroization is best effort, not a guarantee against compiler copies, OS snapshots or a compromised process. Do not use environment variables, command-line args or temporary files as default secret delivery.

### 6.5 Integrity beyond ciphertext

AEAD detects tampering with bound content but cannot detect replay of a previously valid envelope, unauthorized DB updates to policies, alias rollback or deletion. Protect policy/state integrity with separate administrative privileges, append-only change events and independent checkpoints. For stronger protection against malicious storage, design authenticated version manifests and freshness verification anchored outside PostgreSQL; evaluate transactional and recovery semantics before claiming rollback resistance.

## 7. Seal, unseal and bootstrap

**[REQ SEAL-01]** Define precisely what is prevented when sealed. A logical API lock is not cryptographic sealing. A sealed instance must not be able to obtain plaintext through a local cache, standing decrypt credential, active handle or background worker. Existing external credentials already issued cannot be recalled by sealing alone.

**[DESIGN]** Prefer external KMS per-request unwrap for the first production release, with no long-lived plaintext DEK/KEK cache. This is intentionally different from Vault's in-memory barrier key model [V1, V2]. KMS access is brokered by a short-lived service identity. For a meaningful cryptographic seal, disable/revoke unwrap authority externally and discard cached material; verify denial at the provider. A service-level lock alone is called *locked*, not *sealed*. If external KMS cannot revoke within a known bound, disclose that limitation.

Optional later design: an external root wraps a local barrier key; boot requires a distinct authorization to unwrap it. A sealed process discards that key and rejects data-plane operations until authorized unseal. For independent tenant seals, each tenant has separately protected key material and independent decrypt authority, not merely a database status flag [B2, B3].

| State | Behavior |
|---|---|
| Uninitialized | Bootstrap endpoint restricted to installation authority; no secret access |
| Locked / sealing | Deny new access, invalidate handles, drain or cancel in-flight calls, start external revocation |
| Sealed | No decrypt capability under the specified threat model; limited status/recovery endpoints |
| Unsealing | Verify operator or workload authorization, KMS health, audit and state integrity |
| Ready | Normal authorization and data-plane operations |
| Degraded | Explicit per-capability behavior; no bypass of encryption or IAM |

Cluster-level lock/seal requires a monotonic security epoch, durable intent and acknowledgement from every serving node; unreachable nodes must lose routing and decrypt authority. Avoid an auto-unseal restart undoing an emergency seal. Recovery must remain possible independently of stored OIDC client credentials or DB passwords.

**[REQ SEAL-02]** Root bootstrap material, KMS authentication and recovery access may not depend on secrets retrievable only from the same unavailable service. Use platform-attested service identity, independently provisioned DB bootstrap credentials or a separate trusted provider. Document the dependency graph between OIDC, PostgreSQL, KMS, DNS/TLS and the Secret Manager; test cold start from nothing.

**[LATER]** Manual quorum unseal using an audited secret-sharing implementation if customers require it. Separate recovery authorization shares from data encryption keys; quorum approval does not recover an irreversibly destroyed KMS key. Require authenticated operators, independently held recovery material, no logging, incident procedure, share rotation, and rehearsal. Never copy recovery shares into the Secret Manager.

## 8. PostgreSQL persistence and transaction model

### 8.1 Logical schema

| Table group | Key fields / purpose |
|---|---|
| organizations, projects, environments | tenant hierarchy, status, residency, security epoch |
| principals, tenant_memberships, groups, group_memberships | issuer/subject mapping, active membership |
| roles, role_permissions, policies, policy_bindings | versioned policy graph, grant constraints |
| secrets, secret_versions, secret_aliases | metadata, version state, immutable encrypted payload, alias revision |
| tenant_key_refs, key_migrations | provider mapping and key version lifecycle |
| engine_configs, engine_roles | secret references to provider credentials, approved operations |
| leases, lease_operations | owner/actor, external ID, expiry, state, generation, reconciliation |
| rotation_jobs, rotation_attempts | durable state machine, operation correlation, schedule |
| run_grants, approval_requests | bounded delegation and approvals |
| idempotency_records, outbox_events | request deduplication and reliable notifications |
| audit_admissions | durable security admission references; independent external sink remains authoritative |

**[REQ DB-01]** All tenant relationships include tenant ID in primary/unique/foreign keys; a secret or lease from another tenant cannot be linked accidentally. Validate path parentage in repository and policy code. RLS is defense in depth, not the sole boundary.

Illustrative schema fragment (not a complete migration):

```sql
CREATE TABLE secrets (
    organization_id uuid NOT NULL,
    secret_id uuid NOT NULL,
    environment_id uuid NOT NULL,
    name text NOT NULL,
    next_version bigint NOT NULL DEFAULT 1 CHECK (next_version > 0),
    PRIMARY KEY (organization_id, secret_id),
    UNIQUE (organization_id, environment_id, name)
    -- add composite FK to environments in full schema
);

CREATE TABLE secret_versions (
    organization_id uuid NOT NULL,
    secret_id uuid NOT NULL,
    version_id uuid NOT NULL,
    version_number bigint NOT NULL CHECK (version_number > 0),
    state text NOT NULL CHECK (state IN
      ('enabled','disabled','destroy-pending','destroyed')),
    envelope bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, secret_id, version_id),
    UNIQUE (organization_id, secret_id, version_number),
    FOREIGN KEY (organization_id, secret_id)
      REFERENCES secrets (organization_id, secret_id),
    CHECK ((state = 'destroyed' AND envelope IS NULL)
        OR (state <> 'destroyed' AND envelope IS NOT NULL))
);

ALTER TABLE secret_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret_versions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON secret_versions
  FOR ALL TO secret_runtime
  USING (organization_id =
    nullif(current_setting('app.organization_id', true), '')::uuid)
  WITH CHECK (organization_id =
    nullif(current_setting('app.organization_id', true), '')::uuid);
```

Apply equivalent controls to all tenant tables. The migration role owns them; runtime roles are not owners, superusers or BYPASSRLS roles and cannot change policies/schema. Use restricted GRANTs and narrowly scoped background roles. PostgreSQL explicitly documents RLS bypass and referential-integrity behavior [P1]. A session setting can be changed by a role capable of arbitrary SQL, so this strategy is not a defense against fully compromised DB credentials or arbitrary SQL execution.

Each request opens a transaction and sets verified tenant context with parameterized `SELECT set_config('app.organization_id', $1, true)`; all queries execute within that transaction. Never rely on session-scoped settings under connection pooling. Test reused connections, rolled-back transactions, unset context, prepared statements and PgBouncer transaction pooling. Avoid security-definer functions unless reviewed with fixed search_path and limited grants. Parameterize queries; never concatenate user-supplied SQL identifiers.

### 8.2 Consistency

Allocate monotonically increasing version numbers using an atomic per-secret counter or row lock; never use MAX+1 outside synchronization. Separate immutable envelope from mutable lifecycle state; only controlled rewrap migrations may change encryption headers. State and alias changes have optimistic revision checks (ETag/If-Match). Versions by UUID are authoritative; names and aliases resolve within tenant scopes. Enforce alias target eligibility transactionally.

Store write operations and outbox events atomically. Workers claim jobs via bounded batches and row locks (e.g. SKIP LOCKED), durable ownership deadlines and monotonic fencing tokens. Use uniqueness constraints for logical operation IDs. Do not hold DB transactions open across slow external calls; record intent, perform effect, then reconcile using provider IDs. A DB transaction cannot make an external credential issuance atomic.

**[REQ DB-02]** Idempotency keys are scoped to tenant/principal/action/resource, bounded in TTL and associated with request fingerprint; a mismatch is conflict. Sensitive request fingerprints must not be plain hashes of guessable passwords. Use a protected keyed MAC or avoid retaining payload-derived fingerprints; do not cache plaintext responses.

**[REQ DB-03]** Authoritative policy, revocation, lease and version reads must not use lagging replicas without a documented consistency guarantee. No replica may continue to issue credentials after losing leadership or authorization.

## 9. External API and SDK contracts

**[DESIGN]** Versioned HTTPS JSON API, OpenAPI definition, native Rust SDK and portable HTTP client. Opaque immutable IDs in URLs; tenant scope is a path selector, not identity proof. Payloads are binary-safe (base64 for JSON, no assumption of UTF-8). Set a configurable upper bound, initially 64 KiB per static payload. Base64 is transport encoding, not encryption.

| Method and suffix (under /v1/organizations/{org}) | Action |
|---|---|
| POST /projects | Create project |
| POST /projects/{project}/environments/{env}/secrets | Create metadata |
| GET /secrets/{secret} | Read metadata |
| GET /secrets | List metadata, scoped filters and cursor |
| POST /secrets/{secret}/versions | Add version |
| GET /secrets/{secret}/versions/{version} | Version metadata |
| POST /secrets/{secret}/versions/{version}:access | Raw plaintext access (separate permission) |
| POST /secrets/{secret}/versions/{version}:disable | Disable |
| POST /secrets/{secret}/versions/{version}:enable | Restore eligibility |
| POST /secrets/{secret}/versions/{version}:destroy | Schedule/finalize destruction |
| PUT /secrets/{secret}/aliases/{alias} | Promote with expected revision |
| POST /secrets/{secret}:rotate | Start durable rotation job |
| POST /engine-roles/{role}/leases | Issue credential or capability |
| POST /leases/{lease}:renew | Renew |
| POST /leases/{lease}:revoke | Revoke |
| POST /credential-uses | Execute approved typed operation via broker |
| GET /audit-events | Tenant-scoped filtered audit |
| PUT /policy-bindings/{binding} | Change binding with concurrency check |

Organization bootstrap, recovery and health endpoints are separate surfaces. Return stable machine-readable problem codes, request ID, and no secret detail. Use 401 invalid/missing auth, 403 forbidden, 404 where necessary to avoid resource existence leaks, 409 conflict, 412 revision mismatch, 429 quota, 503 sealed/degraded. Never leak another tenant through error differences, counts, pagination cursors or timings beyond documented residual side channels.

**[REQ API-01]** Payload responses use Cache-Control: no-store; no CDN caching, URL embedding, automatic body tracing or client-side persistent storage. CORS closed by default; browser cookie sessions require CSRF protections. Prefer a BFF for UI token handling. Raw reveal requires explicit permission; optional step-up for humans, and no bulk export by default.

**[DESIGN]** SDK types distinguish SecretRef, SecretMetadata, SecretBytes, CredentialHandle and LeaseId. Redacted Debug/Display implementations; no accidental serde serialization of plaintext. Avoid automatically retrying issuance, rotation or other ambiguous side effects without an operation ID and recovery contract. For lost responses, return status or require explicit reissue/revocation rather than replaying plaintext from an idempotency cache.

## 10. Secret lifecycle and rotation

### 10.1 Static versions

```text
enabled <-> disabled -> destroy-pending -> destroyed
                          |
                          +-> disabled (cancel before deadline)
```

- Payload is immutable per version.
- Disabled versions cannot be acquired; disabling is not downstream revocation.
- Destruction removes live ciphertext and wrapped DEK, creates a tombstone; backup copies may persist until retention expires. Claim immediate cryptographic erasure only if all decryptable copies are demonstrably inaccessible (e.g. unique independently destroyed key).
- Named aliases such as current and previous are mutable pointers. Production deploys should pin explicit versions or controlled aliases; avoid implicitly consuming latest [G3].
- Destroy requires explicit policy/approval, retention grace period and dependency checks; prevent accidental deletion of the active deployment version. Record impact and allow recovery only before destruction window.
- When a version is disabled or a run is cancelled, invalidate new broker resolutions immediately within the defined consistency contract. Copies already retrieved cannot be recalled.

### 10.2 Rotation orchestration

**[REQ ROT-01]** Rotation must change the credential at the authoritative target and coordinate consumption; updating a stored secret alone does not invalidate the old value. A schedule is a trigger, not proof of rotation success.

Use durable state machine:
```text
scheduled -> authorized -> staging -> credential-created
          -> stored-pending -> validated -> promoted
          -> consumers-confirmed -> old-revoke-pending -> completed
Any step -> retryable / needs-reconciliation / failed / manual-intervention
```

Prefer overlapping credentials when provider supports them. Validate new credentials against the intended provider and narrowly scoped operation; record expected account and resource, never the value. Promote by compare-and-swap. Wait for rollout or bounded overlap; revoke old credential and verify provider outcome. Rollback can point to old version only while that credential remains valid. Single-credential rotation needs a provider-specific procedure with carefully defined recovery and possible maintenance window [O1].

Workers use persisted operation ID, retry backoff/jitter, lease/fencing, per-secret concurrency limit, cancellation and authorization recheck. Do not blindly retry after a provider timeout: reconcile via external operation identifier or provider-side listing. Providers without safe reconciliation must expose uncertainty and may require operator intervention. Outbox events contain only references, version IDs and state, never payloads.

## 11. Dynamic engines and leases

### 11.1 Engine interface

**[DESIGN]** Begin with PostgreSQL read-only credentials for a configured downstream database; then add provider-specific OAuth, object storage STS and other connectors. Distinguish dynamic credentials newly created per lease from static credentials returned through short-lived handles. Do not label the latter as externally expiring unless the target enforces expiry.

An engine contract includes capabilities, validation of configuration/role, issue, renew (optional), revoke, reconcile, health and error classification. Inputs include verified tenant, role, requested TTL, operation ID and permitted destinations. Configuration holds a reference to a privileged provider credential, not tenant-supplied executable scripts. Connector secrets must be narrower than the manager's root authority.

For PostgreSQL, provision a dedicated engine account with only required role management privileges; use constrained role templates and generated identifiers (not concatenated arbitrary user SQL). Grant predefined least-privilege target roles. Verify expiry behavior, connection pool behavior and existing session termination separately: password expiry alone does not necessarily terminate already-established sessions. Revoke login/grants and handle active sessions as required by the customer contract.

### 11.2 Lease model

Lease metadata:
- tenant, lease UUID, engine/role version, subject, actor, run ID and parent grant;
- provider resource reference, issue operation ID, created/expiry/max-expiry timestamps;
- renewable flag, current generation, state, retry count, next reconciliation;
- encrypted recovery data if absolutely necessary, never plaintext in job records.

```text
issuing -> active -> revocation-pending -> revoked
   |        |                 |
   |        +-> expired ------+
   +-> uncertain ------------+-> reconciling -> revoked / active / manual
```

**[REQ LEASE-01]** TTL is bounded by the minimum of role, organization, caller/delegation lifetime and provider limit. Renewal requires current authorization, active lease, renewable engine and remaining maximum lifetime. Do not extend an expired/revoked lease. Use authoritative clock, UTC expiry, clock drift monitoring and generation CAS. Renewal racing revocation cannot resurrect a lease.

**[REQ LEASE-02]** Service expiry prevents local use and renewal; it does not prove external invalidation. Report revocation-pending until provider confirmation. Prefer externally enforced TTL where possible. If provider is unavailable, persist retries, alert on overdue cleanup and prohibit new issuance when risk limits are exceeded.

**[REQ LEASE-03]** Persist issuance intent before the external effect. On crash after creation but before response/persistence, reconcile using stable provider ID or tagged resource. If issuance is ambiguous, do not issue duplicates blindly. If safe rediscovery is impossible, document the provider limitation and require manual cleanup before retry. Use at-least-once jobs with idempotent handlers, not claims of exactly-once external actions.

Revoke by lease ID, run, principal or role with scoped permissions and bounded batch jobs. A cancellation or credential compromise triggers durable revocation, and policy re-evaluation denies renewal. Retain tombstones for audit and deduplication. Never return credentials through a lease listing endpoint.

## 12. WASI integration: explicit capabilities, not global secrets

Maintain vendor-neutral HTTP API for native/container/WASI clients when appropriate. For host-managed access, ship a versioned custom WIT package, independent of the WASI standard namespace. Code should be portable across hosts implementing that contract. WASI Preview 2 is the initial runtime target; do not depend on a future preview's specific behavior until verified.

### 12.1 Capability-oriented WIT

Illustrative interface (compile and validate against the chosen Component Model toolchain before implementation):

```wit
package platform:credentials@0.1.0;

interface broker {
    enum credential-error {
        denied,
        unavailable,
        expired,
        invalid-request,
        limit-exceeded,
    }

    record issue {
        number: u64,
        title: string,
    }

    resource github-reader {
        list-issues: func(repository: string) ->
            result<list<issue>, credential-error>;
    }

    open-github-reader: func(binding: string) ->
        result<github-reader, credential-error>;
}

world workload {
    import broker;
}
```

The binding is a logical deployment alias resolved through trusted manifests; it is not an arbitrary global secret URI. Repository is checked against the exact allowlist. Production interfaces may use connector-specific resources and request/response types, with pagination and limits. WIT resource handles represent host-managed objects [W1]; their lifetime is not a substitute for authorization.

**[REQ WASI-01]** The host derives organization and workload identity from trusted launch state, not guest arguments. Import only authorized interfaces. Never expose a host-wide token or raw secret lookup to an untrusted guest by default.

**[REQ WASI-02]** Opaque handle records include owning component/store instance, run, tenant, resource/role ID, operation set, destination restrictions, expiry, policy revision/epoch and usage budget. Handles are non-transferable by default; index reuse must not revive stale capabilities. Check ownership and current policy on every call; never accept arbitrary serialized resource IDs as authority. Explicitly invalidate on guest drop, run cancellation, timeout, policy change and host restart. Drop cleanup is best effort; server-side expiry and revocation remain essential.

**[REQ WASI-03]** A raw access import is separate and opt-in for trusted workloads with explicit policy and security justification. Once returned as bytes, confidentiality from guest code is lost. No claim that WASM sandboxing protects host credentials against compromise of the host itself.

### 12.2 Host enforcement and portability

Host resource table maps handles to broker state; guest receives neither token nor usable credential bytes. The trusted executor retrieves and uses the secret only at point of use. Enforce guest CPU/fuel, memory, wall-time, concurrency, outbound bytes and provider request budgets. Gate filesystem, environment, sockets and HTTP imports separately, including untrusted Python/code tools.

Avoid a generic authenticated HTTP proxy that accepts arbitrary URL, headers or query. Use typed connectors, server-controlled target configuration and allowlisted methods/resources. Validate canonical host/port/path, DNS, IPv4/IPv6 and egress routing; disallow redirects or reauthorize each hop without forwarding credentials, block internal metadata endpoints, and enforce certificate validation. Control DNS rebinding using a validated resolved connection destination and network policy. Ensure error and returned content cannot trivially reflect injected Authorization headers.

For a workload that legitimately needs generic HTTP, use an explicit destination- and operation-scoped policy, optional short-lived audience-limited credentials, and controlled egress. Do not expose arbitrary signing/decryption or authentication-oracle operations without separate purpose policy.

## 13. Harness integration and LLM safety

### 13.1 Separation of planning from privileged execution

```mermaid
sequenceDiagram
    participant M as LLM / planner
    participant H as Harness dispatcher
    participant P as Policy + Secret Manager
    participant C as Trusted connector
    participant E as External service
    M->>H: typed tool call + logical binding
    H->>P: delegated run identity + exact operation/resource
    P->>P: authorize, audit admission, resolve credential
    P->>C: credential or short-lived use authorization
    C->>E: bounded authenticated operation
    E-->>C: provider response
    C-->>H: filtered typed business result
    H-->>M: result without credentials
```

Example model-visible request:
```json
{"tool":"github.list_issues","repository":"customer/reports","credential_binding":"github-read"}
```

Model may propose the binding and repository; dispatcher chooses actual credential and validates them against run configuration. Model output is never a grant. The tool schema should usually hide credential selection entirely when fixed in the manifest.

**[REQ AG-01]** No secret bytes, access tokens, recovery data, unwrapped keys or privileged connector headers enter prompts, model output, conversation history, memory, embedding/vector stores, knowledge or reasoning graphs, planner state, trajectory reports, training exports or debug logs. Merely redacting strings after generation is insufficient.

**[REQ AG-02]** Treat tool results, retrieved documents, webpages and prompts as untrusted. A prompt injection cannot mutate IAM, expand tool scope, select arbitrary credential destinations, or authorize raw access. Sensitive tool changes require independent authoritative policy and optional human approval, not natural-language confirmation inferred by the agent.

**[REQ AG-03]** Per-run identity and quotas limit tool calls, data returned, network destinations, credential TTL and side effects. Sub-agents inherit narrower permissions. On cancellation, revoke run grants and leases; prevent stale capability callbacks. Use operation-specific approval for destructive or externally consequential actions.

**[DESIGN]** Model-visible results use allowlisted fields, size limits and structured error codes. Apply additional secret detection and redaction as defense in depth; it cannot detect every encoding or unknown secret. Do not allow arbitrary code execution in the same privilege context as the broker. Isolate tool execution and enforce egress independently of the model. A legitimate authenticated API response may still contain sensitive business data or credentials; treat each connector's output schema as a security review surface.

## 14. Audit, observability and governance

**[REQ AUD-01]** Record authentication decisions, sensitive allow/deny decisions, payload access, capability resolutions, secret lifecycle, policy/member changes, engine configuration, leases, key operations, seal/unseal, administrative overrides and audit configuration. Never record secret material, bearer tokens, private keys, plaintext request bodies or raw upstream error dumps.

Example event:
```json
{
  "schema_version": 1,
  "event_id": "uuid",
  "occurred_at": "2026-12-26T17:00:00Z",
  "organization_id": "org-a",
  "subject_id": "user-123",
  "actor_id": "run-agent-456",
  "run_id": "run-456",
  "request_id": "request-789",
  "action": "credential.use",
  "resource_id": "secret-uuid",
  "version_id": "version-uuid",
  "policy_revision": 42,
  "decision": "allow",
  "phase": "completed",
  "outcome": "success"
}
```

Use identifiers rather than names where feasible. Treat metadata, source addresses, recipient and resource names as sensitive; sanitize user-controlled fields, enforce field lengths and retention. Audit queries are tenant-scoped and themselves audited.

**[REQ AUD-02]** Sensitive reads/issuance/mutations require durable audit admission before plaintext or external effects. If required audit destinations are unavailable, fail closed for those operations. Use redundant independent sinks or an explicitly durable local admission store with bounded backlog. A normal asynchronous application log is not enough. Vault's multiple-device audit behavior is a useful availability reference [V4].

**[DESIGN]** Implement at-least-once durable events with stable IDs, separate attempt/outcome and reconciliation for crash windows. If outcome publication fails after an external side effect, retain durable intent and mark uncertain; do not pretend the effect never happened. Emergency revocation/lock should remain possible through a narrowly scoped independently audited path to avoid making audit failure a barrier to containment.

Use a separate audit writer identity and append-only retention-protected storage. Optional keyed hash chains and signed periodic checkpoints anchored externally can detect deletion/reordering after checkpoint; they do not prove that compromised trusted code logged every operation. Keep audit signing keys separate from payload encryption keys. Export to customer SIEM without sharing other tenants' events.

Metrics: request count/latency/error by operation class; denied access rate; KMS latency/error; policy cache staleness; pending revocations and age; rotation lag; audit backlog/health; pool saturation; seal state. Avoid secret names, token IDs and arbitrary tenant labels in high-cardinality telemetry. Never put payloads into traces. Alert on unexplained payload access spikes, new grants, key disable, provider errors, overdue revocation and audit failure.

## 15. Availability, disaster recovery and operational security

### 15.1 Deployment

**[DESIGN]** Start with a modular Rust service deployed as multiple stateless API instances, independently scalable workers, an external KMS, HA PostgreSQL and independent durable audit sinks. Keep connector processes isolated from API and database where practical. The trusted WASI host and harness broker are consumers. Native Rust trusted core is recommended for the first release, even if clients/connectors use WASI, because its OS crypto and operational controls are easier to validate. No vendor SDK in domain logic.

Use TLS, dedicated network segments, restrictive service identities, non-root images, read-only filesystem where practical, minimized container capabilities, signed artifacts, dependency scanning and automatic patch process. Runtime hosts must be independently hardened; shared tenant workload processes should not coexist with the KMS-decrypt-capable core.

PostgreSQL: primary + failover, synchronous replication where required by RPO, fenced old primaries, health-aware routing and PITR backups. For active/passive multi-region, define single-writer leadership and region-specific KMS availability. Avoid active-active conflict resolution of IAM, versions and leases until proven. Use a unique epoch on takeover. Workers rely on provider idempotency/reconciliation even with fencing since external systems may not understand DB fencing tokens.

### 15.2 Failure behavior

| Failure | Expected behavior |
|---|---|
| KMS unavailable | Metadata if safe; decrypt/new encrypted writes fail closed; no plaintext fallback |
| OIDC unavailable | Valid cached signing keys may validate unexpired tokens; sensitive current-state checks fail closed if unavailable |
| Policy store unavailable | Deny sensitive operations; no stale grants beyond explicit bound |
| DB failover | Reconnect, retry only safe operations, reauthorize, fence stale workers |
| Audit unavailable | Block operations requiring admission; use independent emergency containment path |
| Connector timeout | Persist uncertain state, reconcile before retry, alert on expired unrevoked leases |
| Node partition | Remove from routing; prevent use of stale authorities or worker leadership |
| Tenant quota exceeded | 429, scoped backpressure, no cross-tenant resource starvation |
| Secret Manager restore | Start locked, reconcile external credentials and current revocation state before enabling access |

Use timeouts, circuit breakers, bounded queues, connection pooling, fairness and jittered retry. Reserve capacity for revocation/security operations. Separate readiness (ability to safely serve) from liveness; do not restart repeatedly because a dependency is temporarily unavailable.

### 15.3 Initial service objectives

| Metric | Proposed objective (validate before customer commitment) |
|---|---|
| Authorized static read availability | 99.9% initially; 99.95% after multi-zone validation |
| Read latency | p95 ≤ 200 ms same region including external KMS under nominal load |
| Policy invalidation | ≤ 5 s ordinary operations; sensitive reads use authoritative checks |
| Revocation processing | enqueue immediately; first attempt within 10 s; provider completion measured separately |
| Disaster recovery | RPO ≤ 5 min for regional catastrophe, RTO ≤ 60 min, subject to deployment tier |
| Audit | no successful sensitive operation without durable admission; backlog age alert |
| Recovery drill | quarterly at minimum, plus after key/backup topology change |

These targets are not derived from measured results. Define p99, burst profile, error budgets, provider dependencies and tenant-specific SLOs before contracts. For HA failover within a zone set, a stricter RPO may require synchronous DB commit. Disaster RPO is incompatible with a zero-loss claim; after restore, reconcile security changes and external credentials before serving.

### 15.4 Backups and recovery

Back up ciphertext, metadata, IAM and lease state, key references, audit checkpoints and configuration. Separate backup trust from live service; use encryption, immutability, restricted restore access and region policy. Preserve required historical KMS versions independently. Restore into isolated environment, verify checksums, envelope access, policy integrity and all tenant mappings, and reconcile leases/rotations against downstream state. Restoring an old database can resurrect revoked grants or disabled versions: compare independent security epochs, current IdP membership and revocation/audit history; require operator review when freshness cannot be established.

Incident runbooks: suspected secret exposure, identity compromise, KMS/key compromise, connector compromise, policy escalation, loss of audit, leaked backup, tenant offboarding, region failover. Each has detection, scoped containment, downstream credential revocation/rotation, evidence preservation, recovery validation and communication ownership. Record which secrets may have been accessed; do not claim sealing undoes disclosure.

## 16. Rust implementation architecture

Suggested Cargo workspace:
```text
crates/
  domain/             # IDs, states, policies, invariants; no transport/provider dependencies
  application/        # commands, authorization enforcement and orchestration
  authn-oidc/         # access-token validation / federation
  iam/                # principal resolution and deterministic policy evaluation
  crypto/             # envelope encoding, AEAD, protected bytes
  kms-api/            # narrow provider abstraction
  kms-adapters/       # integrations with external KMS/HSM
  storage-postgres/   # SQL repositories, transaction/tenant context
  audit/              # admission, event schemas, durable export
  engines-api/        # provider capabilities and lifecycle contracts
  engine-postgres/    # first dynamic engine
  worker/             # leases, outbox, rotation, reconciliation
  http-api/           # Axum request boundaries and API contracts
  sdk/                # native/portable HTTP client
  wasi-host/          # WIT adapter, resource table and capability broker
  harness-adapter/    # run delegation and typed use integration
  test-support/       # fixtures, test KMS, fault injection
  server/             # composition, config, startup/shutdown
```

**[DESIGN]** Axum/Tokio, tokio-postgres with direct parameterized SQL, refinery migrations, rustls, reviewed AEAD and randomness providers (e.g. aws-lc-rs or RustCrypto as appropriate), secrecy/zeroize, reviewed JWT verifier, OpenTelemetry with data minimization, Wasmtime component bindings. Evaluate dependency versions, licenses, target support, crypto provider guarantees and CVEs at implementation time; this is not a locked dependency list. Do not assume cryptographic library choice alone satisfies FIPS or other certification.

Domain uses newtypes for OrganizationId, SecretId, VersionId, PrincipalId, LeaseId, RunId, PolicyRevision. Repository methods take an authenticated TenantContext, not a freely constructed organization string. Sensitive use cases take an authorized capability object created only by the policy layer. Rust private constructors/modules help prevent accidental misuse, but process memory and unsafe/FFI boundaries remain trusted.

Define trait contracts around Kms, PolicyEvaluator, TenantRepository, AuditAdmission, Clock, Engine and EgressBroker. Keep provider adapters outside the domain. Avoid generic plugin loading into the decrypt-capable process. For extension WASI components, import only restricted operation interfaces; do not give them root provider credentials. Use separate process/tenant-scoped credentials when connectors require plaintext.

Maintain explicit error taxonomy: authentication, forbidden, not-found, conflict, unavailable, invalid-input, cryptographic-integrity, provider-uncertain. Public error mapping redacts details. All telemetry paths use sanitized structured data. Never derive Debug or broad serialization on secret bytes. Audit unsafe blocks, FFI and crypto dependencies.

## 17. Verification and security testing

Test with actual PostgreSQL, external-KMS-compatible test adapter plus staging KMS, actual WASI runtime and mock downstream providers capable of injecting partial failures. A test-only local KMS is not production security evidence. Use independent end-to-end tests, not only mocked unit tests.

| Test ID | Requirement and acceptance condition |
|---|---|
| SEC-01 | TEN-01/02: cross-tenant requests, aliases, IDs, exports, jobs and cache collisions never reveal or mutate another tenant |
| SEC-02 | DB-01: direct runtime-role queries with missing/wrong tenant context cannot access other rows; pooled connections do not leak context; composite FKs reject cross-tenant linkage |
| SEC-03 | ID-01/02: reject wrong issuer/audience/type/alg, expired token, forged signature, attacker key URL, malformed claims, ID token; verify safe JWKS rollover and outage |
| SEC-04 | ID-03/04: removed member, paused org, cancelled run, delegated scope escalation and child-run widening denied |
| SEC-05 | IAM-01/02: default deny, inherited deny, metadata vs payload separation, unauthorized self-grant, role/group escalation and forbidden connector changes |
| SEC-06 | CR-01/02: known-answer tests; corrupt ciphertext/tag/nonce/AAD, move envelope across tenant/version, tamper key reference and algorithms; no plaintext |
| SEC-07 | CR-03: DB dump/backup alone cannot decrypt; KMS denies unauthorized tenant identities; verify historical key restore and rotation |
| SEC-08 | SEAL-01/02: lock/seal across nodes, restart, partition, stale handles, revoked unwrap rights, cold-start and recovery without circular dependency |
| SEC-09 | API-01: inspect proxy, client cache, traces, logs, error responses and idempotency store for planted canary secrets; no leakage |
| SEC-10 | ROT-01: inject crash after each transition, failed validation, partial rollout, concurrent rotation, provider timeout and old credential revocation failure |
| SEC-11 | LEASE-01/02/03: expiry boundary, renew/revoke races, cancelled run, worker crash after provider issuance, failover, ambiguous downstream result, orphan detection |
| SEC-12 | WASI-01/02: malicious guest, forged binding, resource-handle reuse, cross-instance transfer, stale policy, revoked run, oversized requests and denied imports |
| SEC-13 | AG-01/02/03: prompt-injection corpus requests raw secrets, alternate destination, credential reflection, arbitrary code execution, redirect/DNS tricks and scope escalation; no secret or unauthorized effect |
| SEC-14 | AUD-01/02: sink failure before access blocks sensitive operations; crash after effects preserves intent; tampering detection, tenant-scoped export, no sensitive log values |
| SEC-15 | HA: split-brain prevention, lagged replica, failover under peak load, KMS and IdP outage, restore with stale revoked grants, outage of audit sinks |
| SEC-16 | Quotas and abuse: tenant A exhausts requests/leases/payload sizes while tenant B remains within its SLO; revocation reserved resources remain |
| SEC-17 | Backup lifecycle: restore predecessor versions, rotate keys, enforce deletion claims and retention; detect unavailable keys and report unrecoverable data accurately |

Additional methods:
- Property-based state-machine testing of version, alias, approval and lease transitions; invariant checks under concurrent mutation.
- Fuzz envelope parsers, JWT claim decoding boundaries, WIT bindings, resource identifiers and policy syntax. Cap CPU and allocation.
- Use deterministic clocks and injected provider timeouts; simulate process kill before/after durable intent and result.
- Model-check critical renewal/revoke and worker fencing protocols where feasible; verify with integration stress tests.
- Run dependency/license scanning, SBOM, artifact signature verification, secret scanners and external penetration test. Review crypto and policy code with security specialists.
- Maintain threat-to-test traceability; any unmet mandatory requirement blocks the affected feature from production.
- Verify every SDK and UI also follows redaction, cache and permission constraints. Use synthetic canary values, never production secrets in test fixtures.

## 18. Roadmap, exit gates and acceptance

| Phase | Deliverables | Exit gate |
|---|---|---|
| 0 — Security architecture | threat model, ADRs, identity contract, trust/bootstrap graph, isolation tiers, provider evaluation | approved threat model, key recovery design, identified residual risks |
| 1 — Core static service | tenant model, OIDC validation, typed IAM, external KMS envelope, PostgreSQL RLS, versions, HTTP, audit admission | SEC-01–07, SEC-09, SEC-14 pass for core; no plaintext storage/logging |
| 2 — Operational readiness | HA, locks/seals as defined, backups, incident response, key rotation, quotas | SEC-08, SEC-15–17; restore and failover rehearsal; independent review |
| 3 — Platform integration | SDK, WASI handles, typed broker, harness run delegation | SEC-12–13 and delegation tests; hostile guest/model test corpus |
| 4 — Dynamic credentials | first PostgreSQL engine, durable leases, renew/revoke, reconciliation, rotation jobs | SEC-10–11; verified provider-side cleanup and crash recovery |
| 5 — Enterprise extensions | customer KMS, dedicated planes, federation, approvals, regional policies, SIEM, additional engines | feature-specific threat tests, customer isolation evidence, compliance review |

Phases are capability gates, not time estimates. Security testing starts in phase 0. Do not expose phase 1 to external production customers until core operational controls and independent review are complete. A limited internal pilot may precede phase 2 using synthetic/non-critical secrets and explicit risk limits.

### 18.1 Architecture decision records to write first

| ADR | Recommended starting decision | Alternatives / open decisions |
|---|---|---|
| ADR-001 | External KMS, per-tenant KEKs, per-version DEKs | Shared KEK vs dedicated KMS instance; customer ownership |
| ADR-002 | Single authoritative tenant scope; PostgreSQL RLS + composite IDs | Per-tenant schema/database or dedicated deployment |
| ADR-003 | Existing OIDC provider + workload identities | Need token-exchange, federation, sender-binding support? |
| ADR-004 | Typed RBAC/ABAC, deny precedence | Cedar/OPA vs minimal reviewed engine |
| ADR-005 | Durable audit admission | Independent durable event service vs protected local spool |
| ADR-006 | Version-pinned consumption, CAS promotion | Which alias and retention defaults? |
| ADR-007 | Opaque operation-specific broker handles | Which first connector and raw access exceptions? |
| ADR-008 | Stateful lease jobs with reconciliation | Provider-specific idempotency capabilities |
| ADR-009 | External unwrap denial vs local barrier seal | Required operator isolation and recovery guarantees |
| ADR-010 | Multi-zone single-writer HA | Customer RPO/RTO, residency, dedicated regions |

### 18.2 Open questions for the existing platform

1. Does the OIDC system issue resource-specific access tokens, handle current membership and support token exchange? Which federation and credential mechanisms exist already?
2. Which component of the WASI platform attests workload identity and controls imports/egress? What prevents guest-controlled launch metadata?
3. Is the harness executor process isolated from model-controlled code/Python, and can it enforce per-run policies independently?
4. Which external KMS/HSM is available in self-hosted and commercial deployments, and who controls its root? Can the service revoke tenant-specific unwrap authority independently?
5. What is required of platform operators: logical separation, tenant-controlled keys, or inability to read customer secrets even when operating the live data plane?
6. Which customer residency, retention, recovery and audit requirements apply? Are regional keys and dedicated deployments mandatory?
7. Which dynamic credential provider is first, and can it support bounded expiry, revocation, stable IDs and reconciliation?
8. Will browser UI support raw reveal or only metadata? Who may approve and read audit history?
9. How are initial DB, identity issuer, TLS and KMS credentials provisioned without circular dependencies?
10. What are anticipated tenant count, read QPS, burst load, payload size and active lease limits?

## 19. Production release checklist

- [ ] Security boundary and operator trust statements are explicit in customer documentation.
- [ ] Tenant isolation proven at API, policy, SQL, cache, job, audit and key levels.
- [ ] Access-token authentication validated against existing OIDC implementation.
- [ ] KMS root independent of storage; key rotation and restore rehearsed.
- [ ] No mandatory sensitive operation bypasses audit admission.
- [ ] Static payload copies never enter logs, traces, environment or agent context by default.
- [ ] Raw versus brokered use is explicit; capability limits enforced on every operation.
- [ ] Backup and restore preserve revocation semantics or remain locked pending reconciliation.
- [ ] Provider revocation uncertainty visible and monitored for dynamic features.
- [ ] External security assessment completed; critical/high findings resolved or formally accepted before release.
- [ ] Security contacts, incident response, patch process, operational runbooks and customer-facing limits documented.

## 20. References

Official resources consulted for this architecture, accessed 2026-12-26. The requirements and design proposals above are original synthesis; product documentation is used as reference, not as evidence of this implementation's security. Standards and documentation evolve; pin applicable revisions during implementation.

### Google Cloud
- [G1] [Secret Manager best practices](https://docs.cloud.google.com/secret-manager/docs/best-practices)
- [G2] [Customer-managed encryption keys](https://docs.cloud.google.com/secret-manager/docs/cmek)
- [G3] [Rotation recommendations](https://docs.cloud.google.com/secret-manager/docs/rotation-recommendations)

### HashiCorp Vault
- [V1] [Security model](https://developer.hashicorp.com/vault/docs/internals/security)
- [V2] [How Vault works](https://developer.hashicorp.com/vault/docs/about-vault/how-vault-works)
- [V3] [Lease, renew and revoke](https://developer.hashicorp.com/vault/docs/concepts/lease)
- [V4] [Audit devices](https://developer.hashicorp.com/vault/docs/audit)

### OpenBao
- [B1] [Namespaces](https://openbao.org/docs/concepts/namespaces/)
- [B2] [Seal/unseal](https://openbao.org/docs/concepts/seal/)
- [B3] [Sealable namespaces](https://openbao.org/docs/concepts/namespaces/sealable-namespaces/) (verify supported product version)

### Security standards and platform documentation
- [O1] [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
- [S1] [RFC 9700 — Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700)
- [S2] [RFC 8725 — JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725)
- [S3] [RFC 9068 — JWT Profile for OAuth 2.0 Access Tokens](https://www.rfc-editor.org/rfc/rfc9068)
- [S4] [RFC 8693 — OAuth 2.0 Token Exchange](https://www.rfc-editor.org/rfc/rfc8693)
- [S5] [SPIFFE concepts](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/)
- [S6] [NIST SP 800-38D — GCM and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final) (review current revision)
- [S7] [NIST SP 800-57 Part 1 Rev. 5 — Key Management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)
- [P1] [PostgreSQL Row Security Policies](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)
- [W1] [WebAssembly Component Model — WIT reference](https://component-model.bytecodealliance.org/design/wit.html)

Additional standards to evaluate during implementation: OpenID Connect Core 1.0, RFC 8705 (OAuth mTLS), RFC 9449 (DPoP), RFC 7662 (token introspection), RFC 7009 (token revocation), RFC 8446 (TLS 1.3), SCIM RFCs 7643/7644 and RFC 9457 (HTTP problem details). Their adoption depends on the existing identity provider and customer architecture.
