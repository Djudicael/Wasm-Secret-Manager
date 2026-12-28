import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { appStore } from '../core/store.js';
import { authService } from '../auth/auth-service.js';
import { api } from '../core/http.js';
import { navigate } from '../core/router.js';

const icons = {
  brand: html`<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  overview: html`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v18h18"/><path d="M7 16v-5"/><path d="M12 16V8"/><path d="M17 16v-3"/></svg>`,
  secrets: html`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>`,
  runs: html`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>`,
  leases: html`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>`,
  policies: html`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  audit: html`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>`,
  system: html`<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
};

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
        <div class="header-left">
          <a href="/" class="header-brand" @click=${(e) => { e.preventDefault(); navigate('/'); }}>
            <span class="brand-mark">${icons.brand}</span>
            <span>Secret Manager</span>
          </a>
          ${authed && orgs.length > 0
            ? html`
                <span class="crumb-sep">/</span>
                <select class="org-select" aria-label="Active Organization" @change=${(e) => this._onOrgChange(e)}>
                  ${orgs.map(
                    (o) => html`
                      <option value=${o.organization_id} ?selected=${o.organization_id === orgId}>
                        ${o.display_name} (${o.slug})
                      </option>
                    `,
                  )}
                </select>
              `
            : html`<span class="badge badge-info">Enterprise</span>`}
        </div>
        <div class="header-actions">
          <button class="btn btn-ghost" @click=${() => appStore.toggleTheme()}>
            ${theme === 'dark' ? 'Light' : 'Dark'}
          </button>
          ${authed
            ? html`
                <span class="user-pill">${subject || 'Signed in'}</span>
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
    const workspaceItems = [
      { href: '/', label: 'Overview', icon: icons.overview },
      { href: '/secrets', label: 'Secrets', icon: icons.secrets },
      { href: '/runs', label: 'Harness Run Grants', icon: icons.runs, pill: 'Broker' },
      { href: '/leases', label: 'Dynamic Leases', icon: icons.leases },
    ];
    const governanceItems = [
      { href: '/policies', label: 'IAM & Policies', icon: icons.policies },
      { href: '/audit', label: 'Audit Trail', icon: icons.audit },
      { href: '/system', label: 'Seal & KMS Status', icon: icons.system },
    ];
    const renderLink = (item) => html`
      <a
        href=${item.href}
        class="nav-link ${path === item.href || (item.href !== '/' && path.startsWith(item.href)) ? 'active' : ''}"
        @click=${(e) => {
          e.preventDefault();
          navigate(item.href);
        }}
      >
        <span class="nav-link-inner">${item.icon}<span>${item.label}</span></span>
        ${item.pill ? html`<span class="nav-pill">${item.pill}</span>` : ''}
      </a>
    `;

    return html`
      <aside class="sidebar" aria-label="Primary navigation">
        <div class="sidebar-section">Workspace</div>
        ${workspaceItems.map(renderLink)}
        <div class="sidebar-section" style="margin-top: 0.75rem;">Governance</div>
        ${governanceItems.map(renderLink)}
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
    const toasts = (appStore.state.toasts || []).slice(-1);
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
