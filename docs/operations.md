# Operations and Wasm-Cloud-Platform Deployment

## External KMS (`HttpKmsProvider`)

`SM_KMS_PROVIDER=dev-local` is **rejected at startup** when `SM_ENVIRONMENT=production`. In production, configure an external OpenBao / Vault Transit-compatible KMS:

```bash
SM_ENVIRONMENT=production
SM_KMS_PROVIDER=http
SM_KMS_ENDPOINT=https://kms.security.internal:8200
SM_KMS_AUTH_TOKEN=<short-lived-service-token>
```

`HttpKmsProvider` binds each DEK wrap/unwrap call with the canonical base64 `context` (tenant + secret + version AAD) and uses `sm-wasi-http` on `wasm32-wasip3` with bounded timeouts and no HTTP redirects.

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
