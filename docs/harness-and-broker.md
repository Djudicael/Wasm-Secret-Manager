# Harness Integration and Opaque Credential Brokering

Enterprise WASM Secret Manager separates **`credential.use`** (opaque brokered execution) from **`secret.payload.access`** (raw plaintext disclosure) so LLMs and untrusted agent code in **`wasmcloud_platform_harness`** never see secret bytes.

## How zero-disclosure brokering works

1. The trusted Harness coordinator opens a bounded **`RunGrant`** (`POST /v1/organizations/{org}/run-grants`) that maps logical binding names (e.g. `github-read`) to immutable `SecretId`s, restricts `approved_tools`, sets `max_uses` and `ttl_seconds`, and binds an `actor_id`.
2. During execution, the Harness dispatcher calls `POST /v1/organizations/{org}/credential-uses` using a delegated OIDC access token carrying RFC 8693 `act.sub`, `run_id`, and the narrow `credential.use` scope.
3. The Secret Manager validates the run grant, verifies the tool and logical binding, consumes 1 budget unit atomically, writes a durable audit admission, decrypts the secret **strictly in trusted server memory**, injects it into an allowlisted `http_typed_connector` request (exact origin match, `allowed_methods` in `GET`/`POST`/`PUT`, configurable `auth_mode` of `bearer`, `x-api-key`, or custom `header`, no redirects, bounded 64 KiB response, field allowlist + defensive redaction), zeroizes `SecretBytes`, and returns **only filtered business data (`disclosed_secret_bytes: 0`)**.
4. Attempting `secret.payload.access` or IAM mutations with a delegated run token is unconditionally rejected with `403 Forbidden`.
5. At run completion or cancellation, the coordinator calls `POST /v1/organizations/{org}/run-grants/{run}/revoke`, which immediately invalidates the grant and cascade-revokes any dynamic leases bound to that `run_id`.

## Managing Run Grants in the Console

Open **Harness Run Grants** (`/runs`) to issue bounded run grants, monitor usage budgets (`used_count / max_uses`), and revoke active grants immediately.

![Harness Run Grants page showing active run grants, approved tools, and usage budgets](assets/harness/run-grants.png)

## Integrating `sm-sdk` and `wit/credentials.wit`

`crates/sm-sdk` compiles for both **`wasm32-wasip3`** (using `sm-wasi-http`) and native Rust (using `reqwest`).

```rust
use sm_sdk::{CreateRunGrantParams, HarnessBrokerSession, SecretManagerClient};

let client = SecretManagerClient::new("http://secret-manager-api.security.internal:9080", coordinator_jwt)?;
let session = HarnessBrokerSession::start(client, org_id, &params).await?;

// Execute a typed operation using the delegated run token (zero secret bytes returned)
let outcome = session
    .use_binding(
        &delegated_run_jwt,
        "github-read",
        "github.list_issues",
        "list",
        Some("github-connector".into()),
        Some("https://api.github.com/repos/acme/reports/issues"),
        serde_json::json!({}),
    )
    .await?;

assert_eq!(outcome.disclosed_secret_bytes, 0);

// Always revoke at end of run
session.revoke().await?;
```

For WASI component hosts implementing capability-based imports, see [wit/credentials.wit](../wit/credentials.wit) (`package platform:credentials@0.1.0`), which separates `interface broker` (opaque `credential-handle` resource) from the opt-in `interface raw-access`.
