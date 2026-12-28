import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { authService } from '../auth/auth-service.js';
import { appStore } from '../core/store.js';
import { navigate } from '../core/router.js';

class LoginPage extends BaseComponent {
  constructor() {
    super();
    this._state = { devToken: '', showDev: false };
  }

  _useDevToken(e) {
    e.preventDefault();
    if (!this._state.devToken.trim()) return;
    authService.setDevBearerToken(this._state.devToken);
    appStore.toast('Access token stored in session memory', 'success');
    navigate('/');
  }

  template() {
    return html`
      <div class="auth-shell">
        <div style="display:flex; align-items:center; gap:0.6rem; margin-bottom:1rem;">
          <span class="brand-mark" style="width:28px; height:28px;">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          </span>
          <span class="badge badge-info">Enterprise</span>
        </div>
        <h1 style="margin:0 0 0.4rem; font-size:1.3rem;">Sign in to Secret Manager</h1>
        <p class="muted" style="margin:0 0 1.4rem; font-size:0.84rem;">
          Authenticate via OpenID Connect Hub (Authorization Code + PKCE S256). Tokens are verified using Ed25519 / ML-DSA-65 and never stored in localStorage.
        </p>
        <div style="display: flex; gap: 0.65rem; flex-wrap:wrap;">
          <button class="btn btn-primary" @click=${() => authService.login()}>
            Sign in with OIDC Hub
          </button>
          <button class="btn" @click=${() => this.setState({ showDev: !this._state.showDev })}>
            Dev Bearer Token
          </button>
        </div>

        ${this._state.showDev
          ? html`
              <form style="margin-top: 1.25rem; padding-top:1.1rem; border-top:1px solid var(--border-subtle);" @submit=${(e) => this._useDevToken(e)}>
                <div class="form-row">
                  <label for="dev-token">Short-lived Access Token (JWT)</label>
                  <textarea
                    id="dev-token"
                    class="input mono"
                    rows="3"
                    .value=${this._state.devToken}
                    @input=${(e) => this.setState({ devToken: e.target.value })}
                    placeholder="eyJhbGciOiJFZERTQSIs..."
                  ></textarea>
                </div>
                <button type="submit" class="btn btn-primary">Continue</button>
              </form>
            `
          : ''}
      </div>
    `;
  }
}

class CallbackPage extends BaseComponent {
  constructor() {
    super();
    this._state = { error: null };
  }

  async connectedCallback() {
    super.connectedCallback();
    try {
      await authService.handleCallback();
      navigate('/');
    } catch (err) {
      this.setState({ error: err.message });
    }
  }

  template() {
    if (this._state.error) {
      return html`
        <div class="auth-shell" role="alert">
          <h2 style="margin-top:0;">Authentication failed</h2>
          <p class="muted">${this._state.error}</p>
          <button class="btn btn-primary" @click=${() => navigate('/login')}>Back to sign in</button>
        </div>
      `;
    }
    return html`<div class="auth-shell" role="status">Completing OIDC PKCE sign in…</div>`;
  }
}

customElements.define('login-page', LoginPage);
customElements.define('callback-page', CallbackPage);
