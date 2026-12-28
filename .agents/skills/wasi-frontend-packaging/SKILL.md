---
name: wasi-frontend-packaging
description: Package the built admin UI (front/admin/dist) into the sm-admin-wasi WASI 0.3 (P3 async) component that serves static assets with strict CSP and SPA fallback. Use when changing crates/sm-admin-wasi, build.rs asset checks, embedded assets, routes, headers, or npm/cargo build order.
---

# Packaging the Admin UI (`sm-admin-wasi`)

`crates/sm-admin-wasi` embeds `front/admin/dist/{index.html,js/index.js,style/bundle.css}` at compile time via `include_str!` / `include_bytes!`.

## Build Order

Always build the frontend before compiling `sm-admin-wasi`:

```bash
(cd front/admin && npm ci && npm run build)
cargo build -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release
```

## Routing & Headers

- `/`, `/index.html`, and extension-less SPA routes → `index.html` with `Cache-Control: no-store`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and strict `Content-Security-Policy`.
- Hashed assets (`/js/index.<hex>.js`, `/style/bundle.<hex>.css`) → `public, max-age=31536000, immutable`.
- Backend prefixes (`v1`, `api`, `oidc`, `realms`, `.well-known`, `health`) and file extensions (`.ico`, `.map`, etc.) → `404 Not Found` (never return SPA HTML for API errors).
