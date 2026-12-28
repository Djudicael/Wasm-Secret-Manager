---
name: update-dependencies
description: Safely discover, update, and validate Rust Cargo and npm frontend dependencies in Enterprise WASM Secret Manager. Use for dependency bumps, Rust toolchain upgrades, wasi-pg-client upgrades, Cargo.lock or package-lock.json refreshes, and npm audit follow-up across native and wasm32-wasip3 targets.
---

# Update Dependencies

1. Read `AGENTS.md`, root `Cargo.toml`, `rust-toolchain.toml`, and `front/admin/package.json`.
2. Query real registries (`cargo info <crate>`, `npm outdated`) — never guess versions.
3. Keep all Rust versions centralized in root `[workspace.dependencies]` and keep `[workspace.package].rust-version` aligned with `rust-toolchain.toml`.
4. Preserve WASI 0.3 (`wasm32-wasip3`) purity: no `sqlx`, `tokio-postgres`, `wstd`, or native-only transports in WASM dependency trees.
5. In `front/admin/`, keep runtime dependencies limited to `lit-html` and `esbuild`; run `npm audit`.
6. Validate in WSL with the full `wasi-testing` checklist (`npm run build`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `wasm32-wasip3` builds, `sm-dev smoke`).
