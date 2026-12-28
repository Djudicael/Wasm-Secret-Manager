/**
 * OIDC Auth Service — Authorization Code + PKCE S256 against OpenID Connect WASI Hub.
 * Stores tokens strictly in memory + sessionStorage (never localStorage).
 */

const STORAGE_KEY = 'sm_oidc_tokens';
const STATE_KEY = 'sm_oidc_state';
const VERIFIER_KEY = 'sm_oidc_verifier';

function metaContent(name, fallback) {
  const el = document.querySelector(`meta[name="${name}"]`);
  return (el?.getAttribute('content') || '').trim() || fallback;
}

class AuthService {
  constructor() {
    this.config = {
      authority: metaContent('sm-oidc-authority', '/oidc'),
      client_id: metaContent('sm-oidc-client-id', 'secret-manager-ui'),
      redirect_uri: `${window.location.origin}/callback`,
      scope: 'openid profile email secret-manager',
    };
    this._memoryTokens = null;
    this._load();
  }

  _load() {
    try {
      const raw = sessionStorage.getItem(STORAGE_KEY);
      if (raw) {
        this._memoryTokens = JSON.parse(raw);
      }
    } catch {
      this._memoryTokens = null;
    }
  }

  _save(tokens) {
    this._memoryTokens = tokens;
    if (tokens) {
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(tokens));
    } else {
      sessionStorage.removeItem(STORAGE_KEY);
    }
  }

  isAuthenticated() {
    return Boolean(this._memoryTokens?.access_token && this._memoryTokens.expires_at > Date.now());
  }

  getAccessToken() {
    return this.isAuthenticated() ? this._memoryTokens.access_token : null;
  }

  getSubject() {
    try {
      const token = this._memoryTokens?.access_token;
      if (!token) return null;
      const payload = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
      return payload.preferred_username || payload.email || payload.sub || null;
    } catch {
      return null;
    }
  }

  /** Allow pasting a short-lived Bearer token during local development/testing. */
  setDevBearerToken(token) {
    this._save({
      access_token: token.trim(),
      expires_at: Date.now() + 3600 * 1000,
    });
  }

  async login() {
    const state = this._randomString(32);
    const { verifier, challenge } = await this._generatePKCE();
    sessionStorage.setItem(STATE_KEY, state);
    sessionStorage.setItem(VERIFIER_KEY, verifier);

    const url = new URL(`${this.config.authority}/authorize`, window.location.origin);
    url.searchParams.set('client_id', this.config.client_id);
    url.searchParams.set('redirect_uri', this.config.redirect_uri);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', this.config.scope);
    url.searchParams.set('state', state);
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');
    window.location.href = url.toString();
  }

  async handleCallback() {
    const params = new URLSearchParams(window.location.search);
    const code = params.get('code');
    const state = params.get('state');
    const error = params.get('error');
    if (error) throw new Error(`OIDC error: ${error}`);
    if (!code || !state) throw new Error('Missing OIDC code or state');
    if (state !== sessionStorage.getItem(STATE_KEY)) throw new Error('Invalid OIDC state');

    const verifier = sessionStorage.getItem(VERIFIER_KEY);
    if (!verifier) throw new Error('Missing PKCE verifier');

    const resp = await fetch(`${this.config.authority}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: this.config.redirect_uri,
        client_id: this.config.client_id,
        code_verifier: verifier,
      }),
    });
    if (!resp.ok) throw new Error(`Token exchange failed (${resp.status})`);
    const tokens = await resp.json();
    tokens.expires_at = Date.now() + Number(tokens.expires_in || 900) * 1000;
    this._save(tokens);
    sessionStorage.removeItem(STATE_KEY);
    sessionStorage.removeItem(VERIFIER_KEY);
  }

  logout() {
    this._save(null);
    sessionStorage.removeItem('sm_active_org_id');
  }

  _randomString(len) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
    const bytes = new Uint8Array(len);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => chars[b % chars.length]).join('');
  }

  async _generatePKCE() {
    const verifier = this._randomString(96);
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
    const challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    return { verifier, challenge };
  }
}

export const authService = new AuthService();
