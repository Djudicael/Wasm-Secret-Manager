# Dynamic Leases and Engines

Enterprise WASM Secret Manager supports both **typed HTTP connectors** (`http_typed_connector`) for zero-disclosure Harness brokering and **dynamic PostgreSQL read-only credentials** (`postgres_readonly`) provisioned on demand over `wasi-pg-client`.

## Configuring Engines and TTL Roles

1. Open **Workspace → Dynamic Leases** (`/leases`) and switch to the **Engines & Roles** tab.
2. Under **Configure Engine / Typed Connector**:
   - Choose `http_typed_connector` (with `Allowed Destinations`, `Methods` in `GET`/`POST`/`PUT`, and `Auth Mode` of `Bearer`, `X-API-Key`, or custom header) or `postgres_readonly` (configured with the target database URI).
   - Click **Create Engine** (`POST /v1/organizations/{org}/engines`).
3. Under **Create Lease Role**, select the engine, enter a role slug (for example `ro-analyst`), set the default TTL, and click **Create Role** (`POST /v1/organizations/{org}/engines/{engine}/roles`).

![Dynamic Leases and Engines console showing configured engines and TTL roles](assets/governance/leases-engines.png)

## Issuing, Renewing, Revoking, and Reconciling Leases

- **Issue (`POST /v1/organizations/{org}/engine-roles/{role}/leases`)**: bounds TTL to `min(requested, role.max, org.max, run_grant.remaining)`.
  - For **`postgres_readonly`**: connects via `wasi-pg-client` (both on `wasm32-wasip3` and native), creates a temporary `sm_ro_<hex>` role with a CSPRNG password, `VALID UNTIL`, and `GRANT pg_read_all_data`.
  - For **`oauth_client`**: decrypts the engine's vaulted OAuth2 client secret (`{"client_id", "client_secret"}`), validates `config_metadata.token_endpoint` against `allowed_destinations` (HTTPS/loopback/mesh, no redirects), exchanges `grant_type=client_credentials` directly from `sm_api_wasi.wasm`, and returns a short-lived leased access token while immediately zeroizing the client secret.
- **Renew (`POST /v1/organizations/{org}/leases/{lease}/renew`)**: extends an active renewable lease without exceeding `max_expires_at` using optimistic generation checks.
- **Revoke (`POST /v1/organizations/{org}/leases/{lease}/revoke`)**: terminates active sessions (`pg_terminate_backend`), revokes grants, and executes `DROP ROLE IF EXISTS`.
- **Reconcile Expired (`POST /v1/organizations/{org}/leases/reconcile` or the Reconcile Expired button)**: cleans up any expired active leases whose clients crashed before revoking.
