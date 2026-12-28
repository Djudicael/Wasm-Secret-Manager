---
name: wasi-frontend
description: Build the Enterprise WASM Secret Manager admin UI (front/admin) with native Web Components (Custom Elements) and lit-html templates, bundled by esbuild. Use when adding pages, components, routes, OIDC PKCE auth, styles, or Playwright e2e and screenshot tests. No React, Vue, Angular, Svelte, or LitElement; only HTMLElement + lit-html.
---

# Admin UI (`front/admin`)

- **Custom Elements** (`class X extends BaseComponent`) + **`lit-html`** only. No React/Vue/Angular/LitElement.
- **Bundling**: `npm run build` runs `buildJs.js --prod` (`esbuild`), outputting hashed `dist/js/index.<hash>.js`, `dist/style/bundle.<hash>.css`, and unhashed `dist/js/index.js` + `dist/style/bundle.css` for compile-time embedding in `sm-admin-wasi`.
- **Auth**: `app/auth/auth-service.js` runs OIDC Authorization Code + PKCE S256 against OpenID Connect WASI Hub (`/oidc`). Tokens stay in memory/`sessionStorage` (never `localStorage`).
- **Security**: Keep `lit-html` escaping (no `unsafeHTML`), no inline `<script>` or `on*` attributes, `Cache-Control: no-store` on API calls, and keep the CSP synchronized across `index.html`, `dev.js`, and `crates/sm-admin-wasi/src/lib.rs`.
- **Language**: Keep all UI labels and messages in English.

## Verification

```bash
source ~/.nvm/nvm.sh
(cd front/admin && npm ci && npm run build)
```
