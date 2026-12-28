import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { api } from '../core/http.js';
import { appStore } from '../core/store.js';
import { navigate } from '../core/router.js';

const spark = (points) => html`
  <svg class="sparkline" viewBox="0 0 72 28" fill="none">
    <polyline points=${points} stroke="var(--success)" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" />
  </svg>
`;

class DashboardPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      loading: false,
      tab: 'overview',
      seal: null,
      secretsCount: 0,
      runsCount: 0,
      leasesCount: 0,
      auditCount: 0,
      newOrgSlug: '',
      newOrgName: '',
      guardRawAccess: true,
      guardMaxSecrets: 1000,
      guardMaxLeases: 200,
      guardMaxTtl: 3600,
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
      let auditCount = 0;
      if (orgId) {
        const [sec, runs, leases, audit] = await Promise.all([
          api.listSecrets(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listRunGrants(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listLeases(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listAudit(orgId, this.signal).catch(() => ({ total: 0 })),
        ]);
        secretsCount = sec.total || 0;
        runsCount = runs.total || 0;
        leasesCount = leases.total || 0;
        auditCount = audit.total || 0;
      }
      const activeOrg = (orgsRes.items || []).find((o) => o.organization_id === orgId);
      this.setState({
        loading: false,
        seal,
        secretsCount,
        runsCount,
        leasesCount,
        auditCount,
        ...(activeOrg
          ? {
              guardRawAccess: activeOrg.allow_raw_payload_access,
              guardMaxSecrets: activeOrg.max_secrets,
              guardMaxLeases: activeOrg.max_active_leases,
              guardMaxTtl: activeOrg.max_lease_ttl_seconds,
            }
          : {}),
      });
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

  async _saveGuardrails(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      await api.updateOrg(orgId, {
        allow_raw_payload_access: this._state.guardRawAccess,
        max_secrets: Number(this._state.guardMaxSecrets),
        max_active_leases: Number(this._state.guardMaxLeases),
        max_lease_ttl_seconds: Number(this._state.guardMaxTtl),
      });
      appStore.toast('Organization guardrails & quotas updated', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { seal, secretsCount, runsCount, leasesCount, auditCount, tab, loading } = this._state;
    const { orgs } = appStore.state;
    const isReady = seal?.state === 'ready';

    return html`
      <div class="page-header">
        <div>
          <h1>Security Overview</h1>
          <p class="page-subtitle">Multi-tenant secrets, Harness credential brokering, and PostgreSQL FORCE RLS posture.</p>
        </div>
        ${seal
          ? html`
              <span class="badge ${isReady ? 'badge-success' : 'badge-danger'}">
                <span class="status-dot ${isReady ? '' : 'danger'}"></span>
                System: ${seal.state} (epoch ${seal.security_epoch})
              </span>
            `
          : ''}
      </div>

      <div class="banner">
        <div>
          <div class="banner-title">Zero-disclosure Harness Credential Broker active</div>
          <div class="banner-desc">
            Agent runs execute typed operations via logical bindings without ever exposing raw secret bytes to prompts or model memory.
          </div>
        </div>
        <button class="btn" @click=${() => navigate('/runs')}>Manage Run Grants</button>
      </div>

      <div class="tabs">
        <span class="tab ${tab === 'overview' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'overview' })}>Overview</span>
        <span class="tab ${tab === 'guardrails' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'guardrails' })}>Guardrails & Quotas</span>
      </div>

      ${tab === 'guardrails'
        ? html`
            <div class="card">
              <h2>Organization Guardrails & Quotas</h2>
              <p class="muted" style="margin:0 0 1rem; font-size:0.82rem;">
                Mandatory organization-level security guardrails cannot be relaxed by individual roles or policy bindings.
              </p>
              <form style="display:flex; gap:0.85rem; flex-wrap:wrap; align-items:flex-end;" @submit=${(e) => this._saveGuardrails(e)}>
                <div class="form-row" style="margin:0;">
                  <label>Raw Payload Access</label>
                  <select class="input" @change=${(e) => this.setState({ guardRawAccess: e.target.value === 'true' })}>
                    <option value="true" ?selected=${this._state.guardRawAccess}>Allowed (audited)</option>
                    <option value="false" ?selected=${!this._state.guardRawAccess}>Disabled (broker only)</option>
                  </select>
                </div>
                <div class="form-row" style="margin:0; width:120px;">
                  <label>Max Secrets</label>
                  <input class="input" type="number" min="1" .value=${this._state.guardMaxSecrets} @input=${(e) => this.setState({ guardMaxSecrets: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0; width:130px;">
                  <label>Max Active Leases</label>
                  <input class="input" type="number" min="1" .value=${this._state.guardMaxLeases} @input=${(e) => this.setState({ guardMaxLeases: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0; width:130px;">
                  <label>Max Lease TTL (s)</label>
                  <input class="input" type="number" min="30" .value=${this._state.guardMaxTtl} @input=${(e) => this.setState({ guardMaxTtl: e.target.value })} />
                </div>
                <button class="btn btn-primary" type="submit">Save Guardrails</button>
              </form>
            </div>
          `
        : ''}

      ${loading ? html`<div role="status" class="muted" style="margin-bottom:0.75rem;">Loading workspace metrics…</div>` : ''}

      <div class="grid-4">
        <div class="kpi-card">
          <div class="kpi-top">
            <div>
              <div class="stat-label">Managed Secrets</div>
              <div class="stat-value">${secretsCount}</div>
            </div>
            ${spark('2,22 18,20 32,21 46,14 58,15 70,6')}
          </div>
          <div class="stat-meta">AES-256-GCM envelope encrypted</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-top">
            <div>
              <div class="stat-label">Harness Run Grants</div>
              <div class="stat-value">${runsCount}</div>
            </div>
            ${spark('2,24 20,22 36,16 52,18 62,10 70,8')}
          </div>
          <div class="stat-meta">0 secret bytes disclosed</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-top">
            <div>
              <div class="stat-label">Dynamic Leases</div>
              <div class="stat-value">${leasesCount}</div>
            </div>
            ${spark('2,20 18,18 34,19 50,15 62,14 70,12')}
          </div>
          <div class="stat-meta">PostgreSQL read-only TTL</div>
        </div>

        <div class="kpi-card">
          <div class="kpi-top">
            <div>
              <div class="stat-label">Audit Events</div>
              <div class="stat-value">${auditCount}</div>
            </div>
            ${spark('2,24 16,20 30,17 44,12 58,9 70,5')}
          </div>
          <div class="stat-meta">SHA-256 hash-chained</div>
        </div>
      </div>

      <div class="card">
        <h2>Organizations (${orgs.length})</h2>
        <p class="muted" style="margin:0 0 1rem; font-size:0.82rem;">
          Each organization is isolated via composite PostgreSQL keys, FORCE RLS, and a dedicated tenant KEK reference.
        </p>
        <form style="display: flex; gap: 0.75rem; flex-wrap: wrap; align-items: flex-end;" @submit=${(e) => this._createOrg(e)}>
          <div class="form-row" style="margin: 0; min-width: 180px;">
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
          <div class="form-row" style="margin: 0; min-width: 240px;">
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
