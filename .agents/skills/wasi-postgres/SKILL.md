---
name: wasi-postgres
description: Access PostgreSQL from Enterprise WASM Secret Manager (WASI 0.3 / P3 async components and native tests) with wasi-pg-client 0.4.0. Use when writing sm-repository repositories, parameterized SQL queries, RLS tenant-scoped transactions, error mapping, or migrations in migrations/postgresql and sm-migrate. Do not use sqlx, diesel, or tokio-postgres.
---

# PostgreSQL & RLS (`sm-repository` / `sm-migrate`)

The only database client is **`wasi-pg-client` 0.4.0** (P3 async sockets on `wasm32-wasip3`, `tokio-transport` on native).

## Rules

1. **Always parameterize** (`$1`, `$2`, …). Never interpolate user input into SQL.
2. **Composite tenant keys + FORCE RLS**: Every tenant-owned table includes `organization_id` in its `PRIMARY KEY` and `FOREIGN KEY` constraints and enables `FORCE ROW LEVEL SECURITY` bound to `current_setting('app.organization_id', true)::uuid`.
3. **Tenant-scoped transactions**: Always wrap tenant queries in `with_tenant_tx!(conn, org_id, { ... })`, which executes `BEGIN`, `SELECT set_config('app.organization_id', $1, true)`, the body, and `COMMIT`/`ROLLBACK`.
4. **Hardened runtime role**: Run `sm-migrate` as schema owner, and run `sm-api-wasi` as a `NOSUPERUSER NOBYPASSRLS` role (`sm_runtime`) with only DML grants.
5. **Migrations**: Files live in `migrations/postgresql/V<n>__<snake_description>.sql`. Never edit an applied migration; add the next sequential version. Components never migrate at startup.
6. **Error mapping**: Map SQLSTATE `23505` to `SmError::Conflict` and `23503` to `SmError::InvalidInput` via `mapper::pg_err`; log raw DB errors with `tracing::error!` and return generic messages to clients.
