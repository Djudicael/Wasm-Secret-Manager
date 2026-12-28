---
name: wasi-dev-stack
description: Operate or extend the sm-dev local environment CLI (crates/sm-dev) which manages Podman PostgreSQL 17, applies migrations with the hardened sm_runtime role, and runs WASI 0.3 smoke tests on sm_api_wasi.wasm and sm_admin_wasi.wasm via wasmtime serve.
---

# Local Development Stack (`sm-dev`)

`crates/sm-dev` is a native-only CLI (never included in `wasm32-wasip3` builds).

## Commands

| Command | Action |
|---|---|
| `cargo run -p sm-dev -- smoke` | Ephemeral Podman PostgreSQL 17 + migrations + `wasmtime serve` for both WASI 0.3 components + HTTP/P3-SQL/UI verification + automatic cleanup |
| `cargo run -p sm-dev -- start` | Start persistent local PostgreSQL 17 (`sm-dev-postgres`, port `5439`) + migrations + `sm_runtime` role |
| `cargo run -p sm-dev -- stop` | Stop `sm-dev-postgres` (preserves data) |
| `cargo run -p sm-dev -- status` | Inspect `sm-dev-postgres` container state |

## Wasmtime P3 Flags

Always serve `sm_api_wasi.wasm` with:
```bash
wasmtime serve -W component-model-async=y -S p3=y -S cli=y \
  -S inherit-network=y -S inherit-env=y -S tcp=y -S allow-ip-name-lookup=y \
  target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm
```

Always track spawned child processes and ephemeral containers in RAII guards so Ctrl-C or failures leave no orphans.
