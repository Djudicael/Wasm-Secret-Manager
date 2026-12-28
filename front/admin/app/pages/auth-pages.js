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
      <div class="card" style="max-width: 480px; margin: 3rem auto;">
        <h1>Sign in to WASM Secret Manager</h1>
        <p class="muted">
          Authenticate via OpenID Connect WASI Hub (Authorization Code + PKCE S256).
        </p>
        <div style="margin-top: 1.25rem; display: flex; gap: 0.75rem;">
          <button class="btn btn-primary" @click=${() => authService.login()}>
            Sign in with OIDC Hub
          </button>
          <button class="btn" @click=${() => this.setState({ showDev: !this._state.showDev })}>
            Dev Bearer Token
          </button>
        </div>

        ${this._state.showDev
          ? html`
              <form style="margin-top: 1.25rem;" @submit=${(e) => this._useDevToken(e)}>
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
        <div class="card" role="alert">
          <h2>Authentication failed</h2>
          <p>${this._state.error}</p>
          <button class="btn btn-primary" @click=${() => navigate('/login')}>Back to sign in</button>
        </div>
      `;
    }
    return html`<div class="card" role="status">Completing OIDC PKCE sign in…</div>`;
  }
}

customElements.define('login-page', LoginPage);
customElements.define('callback-page', CallbackPage);
