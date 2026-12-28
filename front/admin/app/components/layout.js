import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { appStore } from '../core/store.js';
import { authService } from '../auth/auth-service.js';
import { api } from '../core/http.js';
import { navigate } from '../core/router.js';

class HeaderComponent extends BaseComponent {
  connectedCallback() {
    super.connectedCallback();
    this._unsub = appStore.subscribe(() => this._render());
    this._onRoute = () => {
      this._loadOrgs();
      this._render();
    };
    window.addEventListener('sm:route-change', this._onRoute);
    this._loadOrgs();
  }

  disconnectedCallback() {
    this._unsub?.();
    window.removeEventListener('sm:route-change', this._onRoute);
    super.disconnectedCallback();
  }

  async _loadOrgs() {
    if (!authService.isAuthenticated()) return;
    if (appStore.state.orgs.length > 0) return;
    try {
      const data = await api.listOrgs(this.signal);
      appStore.setOrgs(data.items || []);
    } catch {
      // handled per page
    }
  }

  _onOrgChange(e) {
    appStore.setOrgId(e.target.value);
    window.dispatchEvent(new CustomEvent('sm:org-change'));
  }

  _logout() {
    authService.logout();
    navigate('/login');
  }

  template() {
    const authed = authService.isAuthenticated();
    const { orgs, orgId, theme } = appStore.state;
    const subject = authService.getSubject();

    return html`
      <header class="header">
        <a href="/" class="header-brand" @click=${(e) => { e.preventDefault(); navigate('/'); }}>
          <span>WASM Secret Manager</span>
          <span class="badge">Enterprise</span>
        </a>
        <div class="header-actions">
          ${authed && orgs.length > 0
            ? html`
                <select class="input" aria-label="Active Organization" @change=${(e) => this._onOrgChange(e)}>
                  ${orgs.map(
                    (o) => html`
                      <option value=${o.organization_id} ?selected=${o.organization_id === orgId}>
                        ${o.display_name} (${o.slug})
                      </option>
                    `,
                  )}
                </select>
              `
            : ''}
          <button class="btn" @click=${() => appStore.toggleTheme()}>
            ${theme === 'dark' ? 'Light' : 'Dark'}
          </button>
          ${authed
            ? html`
                <span class="muted">${subject || 'Signed in'}</span>
                <button class="btn" @click=${() => this._logout()}>Sign out</button>
              `
            : ''}
        </div>
      </header>
    `;
  }
}

class SidebarComponent extends BaseComponent {
  connectedCallback() {
    super.connectedCallback();
    this._onRoute = () => this._render();
    window.addEventListener('sm:route-change', this._onRoute);
  }

  disconnectedCallback() {
    window.removeEventListener('sm:route-change', this._onRoute);
    super.disconnectedCallback();
  }

  template() {
    if (!authService.isAuthenticated()) return html``;
    const path = window.location.pathname;
    const items = [
      { href: '/', label: 'Overview' },
      { href: '/secrets', label: 'Secrets' },
      { href: '/runs', label: 'Harness Run Grants' },
      { href: '/leases', label: 'Dynamic Leases' },
      { href: '/policies', label: 'IAM & Policies' },
      { href: '/audit', label: 'Audit Trail' },
      { href: '/system', label: 'Seal & KMS Status' },
    ];
    return html`
      <aside class="sidebar" aria-label="Primary navigation">
        ${items.map(
          (item) => html`
            <a
              href=${item.href}
              class="nav-link ${path === item.href || (item.href !== '/' && path.startsWith(item.href)) ? 'active' : ''}"
              @click=${(e) => {
                e.preventDefault();
                navigate(item.href);
              }}
            >
              ${item.label}
            </a>
          `,
        )}
      </aside>
    `;
  }
}

class ToastComponent extends BaseComponent {
  connectedCallback() {
    super.connectedCallback();
    this._unsub = appStore.subscribe(() => this._render());
  }

  disconnectedCallback() {
    this._unsub?.();
    super.disconnectedCallback();
  }

  template() {
    const { toasts } = appStore.state;
    return html`
      <div class="toast-container" role="status" aria-live="polite">
        ${toasts.map((t) => html`<div class="toast ${t.type}">${t.message}</div>`)}
      </div>
    `;
  }
}

customElements.define('c-header', HeaderComponent);
customElements.define('c-sidebar', SidebarComponent);
customElements.define('c-toast', ToastComponent);
