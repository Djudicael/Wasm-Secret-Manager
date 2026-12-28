import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { api } from '../core/http.js';
import { appStore } from '../core/store.js';

class DashboardPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      loading: false,
      seal: null,
      secretsCount: 0,
      runsCount: 0,
      leasesCount: 0,
      newOrgSlug: '',
      newOrgName: '',
    };
  }

  connectedCallback() {
    super.connectedCallback();
    this._unsub = appStore.subscribe(() => this._render());
    this._onOrg = () => this._load();
    window.addEventListener('sm:org-change', this._onOrg);
    this._load();
  }

  disconnectedCallback() {
    this._unsub?.();
    window.removeEventListener('sm:org-change', this._onOrg);
    super.disconnectedCallback();
  }

  async _load() {
    this.setState({ loading: true });
    try {
      const [orgsRes, seal] = await Promise.all([
        api.listOrgs(this.signal),
        api.getSealStatus(this.signal).catch(() => null),
      ]);
      appStore.setOrgs(orgsRes.items || []);
      const orgId = appStore.state.orgId;
      let secretsCount = 0;
      let runsCount = 0;
      let leasesCount = 0;
      if (orgId) {
        const [sec, runs, leases] = await Promise.all([
          api.listSecrets(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listRunGrants(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listLeases(orgId, this.signal).catch(() => ({ total: 0 })),
        ]);
        secretsCount = sec.total || 0;
        runsCount = runs.total || 0;
        leasesCount = leases.total || 0;
      }
      this.setState({ loading: false, seal, secretsCount, runsCount, leasesCount });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  async _createOrg(e) {
    e.preventDefault();
    try {
      const org = await api.createOrg({
        slug: this._state.newOrgSlug.trim(),
        display_name: this._state.newOrgName.trim(),
      });
      appStore.toast(`Organization ${org.display_name} created`, 'success');
      this.setState({ newOrgSlug: '', newOrgName: '' });
      const orgsRes = await api.listOrgs(this.signal);
      appStore.setOrgs(orgsRes.items || []);
      appStore.setOrgId(org.organization_id);
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { seal, secretsCount, runsCount, leasesCount, loading } = this._state;
    const { orgs } = appStore.state;
    return html`
      <div class="page-header">
        <h1>Security Overview</h1>
        ${seal
          ? html`<span class="badge ${seal.state === 'ready' ? 'badge-success' : 'badge-danger'}">
              System: ${seal.state} (epoch ${seal.security_epoch})
            </span>`
          : ''}
      </div>

      ${loading ? html`<div role="status" class="muted">Loading overview…</div>` : ''}

      <div class="grid-3">
        <div class="card">
          <div class="stat-label">Managed Secrets</div>
          <div class="stat-value">${secretsCount}</div>
        </div>
        <div class="card">
          <div class="stat-label">Harness Run Grants</div>
          <div class="stat-value">${runsCount}</div>
        </div>
        <div class="card">
          <div class="stat-label">Dynamic Leases</div>
          <div class="stat-value">${leasesCount}</div>
        </div>
      </div>

      <div class="card">
        <h2>Organizations (${orgs.length})</h2>
        <p class="muted">
          Each organization is isolated via composite PostgreSQL keys, FORCE RLS, and a dedicated tenant KEK reference.
        </p>
        <form style="display: flex; gap: 0.75rem; flex-wrap: wrap; align-items: flex-end;" @submit=${(e) => this._createOrg(e)}>
          <div class="form-row" style="margin: 0;">
            <label for="org-slug">Slug</label>
            <input
              id="org-slug"
              class="input"
              required
              placeholder="acme-prod"
              .value=${this._state.newOrgSlug}
              @input=${(e) => this.setState({ newOrgSlug: e.target.value })}
            />
          </div>
          <div class="form-row" style="margin: 0;">
            <label for="org-name">Display Name</label>
            <input
              id="org-name"
              class="input"
              required
              placeholder="Acme Production"
              .value=${this._state.newOrgName}
              @input=${(e) => this.setState({ newOrgName: e.target.value })}
            />
          </div>
          <button type="submit" class="btn btn-primary">Create Organization</button>
        </form>
      </div>
    `;
  }
}

customElements.define('dashboard-page', DashboardPage);
