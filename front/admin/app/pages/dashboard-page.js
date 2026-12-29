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
      metricsWindow: 24,
      orgMetrics: null,
      webhooks: [],
      whName: '',
      whUrl: '',
      whPatterns: 'deny, secret.payload.access, key.seal.*',
      lastWebhookSecret: '',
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
      let orgMetrics = null;
      let webhooks = [];
      if (orgId) {
        const [sec, runs, leases, audit, metricsRes, webhooksRes] = await Promise.all([
          api.listSecrets(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listRunGrants(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listLeases(orgId, this.signal).catch(() => ({ total: 0 })),
          api.listAudit(orgId, this.signal).catch(() => ({ total: 0 })),
          api.getOrgMetrics(orgId, this._state.metricsWindow, this.signal).catch(() => null),
          api.listWebhooks(orgId, this.signal).catch(() => ({ items: [] })),
        ]);
        secretsCount = sec.total || 0;
        runsCount = runs.total || 0;
        leasesCount = leases.total || 0;
        auditCount = audit.total || 0;
        orgMetrics = metricsRes;
        webhooks = webhooksRes.items || [];
      }
      const activeOrg = (orgsRes.items || []).find((o) => o.organization_id === orgId);
      this.setState({
        loading: false,
        seal,
        secretsCount,
        runsCount,
        leasesCount,
        auditCount,
        orgMetrics,
        webhooks,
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

  async _changeWindow(hours) {
    this.setState({ metricsWindow: hours });
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const orgMetrics = await api.getOrgMetrics(orgId, hours, this.signal);
      this.setState({ orgMetrics });
    } catch (err) {
      if (err.name !== 'AbortError') appStore.toast(err.message, 'error');
    }
  }

  async _createWebhook(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const event_patterns = this._state.whPatterns
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.createWebhook(orgId, {
        name: this._state.whName.trim(),
        endpoint_url: this._state.whUrl.trim(),
        event_patterns,
      });
      this.setState({
        whName: '',
        whUrl: '',
        lastWebhookSecret: res.signing_secret || '',
      });
      appStore.toast('Security alert webhook created (copy signing secret once)', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _testWebhook(webhookId) {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      await api.testWebhook(orgId, webhookId);
      appStore.toast('Signed test alert dispatched', 'success');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _deleteWebhook(webhookId) {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      await api.deleteWebhook(orgId, webhookId);
      appStore.toast('Webhook subscription removed', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const {
      seal,
      secretsCount,
      runsCount,
      leasesCount,
      auditCount,
      orgMetrics,
      metricsWindow,
      webhooks,
      lastWebhookSecret,
      tab,
      loading,
    } = this._state;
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
        <span class="tab ${tab === 'telemetry' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'telemetry' })}>Telemetry &amp; Actors</span>
        <span class="tab ${tab === 'alerts' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'alerts' })}>Alert Webhooks (${webhooks.length})</span>
        <span class="tab ${tab === 'guardrails' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'guardrails' })}>Guardrails &amp; Quotas</span>
      </div>

      ${tab === 'telemetry'
        ? html`
            <div class="card">
              <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem; margin-bottom:0.85rem;">
                <div>
                  <h2 style="margin:0;">Durable Security Telemetry ("Who did what")</h2>
                  <p class="muted" style="margin:0.2rem 0 0; font-size:0.82rem;">
                    Aggregated directly from PostgreSQL FORCE RLS audit trail — survives scale-to-zero restarts.
                  </p>
                </div>
                <div style="display:flex; gap:0.35rem;">
                  ${[
                    [1, '1h'],
                    [24, '24h'],
                    [168, '7d'],
                    [720, '30d'],
                  ].map(
                    ([hrs, label]) => html`
                      <button
                        class="btn ${metricsWindow === hrs ? 'btn-primary' : ''}"
                        @click=${() => this._changeWindow(hrs)}
                      >
                        ${label}
                      </button>
                    `
                  )}
                </div>
              </div>
              ${orgMetrics
                ? html`
                    <div class="grid-4" style="margin-bottom:1rem;">
                      <div class="kpi-card">
                        <div class="stat-label">Events (${metricsWindow}h)</div>
                        <div class="stat-value">${orgMetrics.total_events}</div>
                        <div class="stat-meta">${orgMetrics.allowed_events} allowed</div>
                      </div>
                      <div class="kpi-card">
                        <div class="stat-label">Denied Attempts</div>
                        <div class="stat-value" style="color:${orgMetrics.denied_events > 0 ? 'var(--danger)' : 'inherit'};">
                          ${orgMetrics.denied_events}
                        </div>
                        <div class="stat-meta">403 policy denials persisted</div>
                      </div>
                      <div class="kpi-card">
                        <div class="stat-label">Secret Reveals</div>
                        <div class="stat-value">${orgMetrics.secret_reveals}</div>
                        <div class="stat-meta">${orgMetrics.credential_uses} opaque broker uses</div>
                      </div>
                      <div class="kpi-card">
                        <div class="stat-label">Pending Approvals</div>
                        <div class="stat-value">${orgMetrics.pending_approvals}</div>
                        <div class="stat-meta">${orgMetrics.leases_issued} leases issued</div>
                      </div>
                    </div>

                    <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap:1rem;">
                      <div class="table-wrap">
                        <h3 style="margin:0.75rem 1rem 0.4rem; font-size:0.9rem;">Top Actors</h3>
                        <table class="table">
                          <thead>
                            <tr><th>Actor</th><th>Events</th><th>Denials</th><th>Last Seen</th></tr>
                          </thead>
                          <tbody>
                            ${(orgMetrics.top_actors || []).length === 0
                              ? html`<tr><td colspan="4" class="muted">No actor activity in this window.</td></tr>`
                              : orgMetrics.top_actors.map(
                                  (a) => html`
                                    <tr>
                                      <td class="mono">${a.actor_id}</td>
                                      <td>${a.total_events}</td>
                                      <td>
                                        <span class="badge ${a.denied_events > 0 ? 'badge-danger' : 'badge-success'}">
                                          ${a.denied_events}
                                        </span>
                                      </td>
                                      <td class="muted" style="font-size:0.78rem;">${a.last_seen_at}</td>
                                    </tr>
                                  `
                                )}
                          </tbody>
                        </table>
                      </div>

                      <div class="table-wrap">
                        <h3 style="margin:0.75rem 1rem 0.4rem; font-size:0.9rem;">Activity by Action</h3>
                        <table class="table">
                          <thead>
                            <tr><th>Action</th><th>Allowed</th><th>Denied</th></tr>
                          </thead>
                          <tbody>
                            ${(orgMetrics.by_action || []).length === 0
                              ? html`<tr><td colspan="3" class="muted">No audited actions in this window.</td></tr>`
                              : orgMetrics.by_action.map(
                                  (act) => html`
                                    <tr>
                                      <td class="mono">${act.action}</td>
                                      <td><span class="badge badge-success">${act.allowed}</span></td>
                                      <td>
                                        <span class="badge ${act.denied > 0 ? 'badge-danger' : ''}">${act.denied}</span>
                                      </td>
                                    </tr>
                                  `
                                )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  `
                : html`<p class="muted">Select an organization to inspect live telemetry.</p>`}
            </div>
          `
        : ''}

      ${tab === 'alerts'
        ? html`
            <div class="card">
              <h2>HMAC-SHA256 Security Alert Webhooks</h2>
              <p class="muted" style="margin:0 0 1rem; font-size:0.82rem;">
                Push real-time signed alerts (<span class="mono">X-SM-Signature-256</span>) on policy denials, secret reveals, or seal transitions.
              </p>
              ${lastWebhookSecret
                ? html`
                    <div class="banner" style="margin-bottom:1rem;">
                      <div>
                        <div class="banner-title">Copy webhook signing secret (shown once)</div>
                        <div class="mono" style="font-size:0.8rem; word-break:break-all;">${lastWebhookSecret}</div>
                      </div>
                      <button class="btn" @click=${() => this.setState({ lastWebhookSecret: '' })}>Dismiss</button>
                    </div>
                  `
                : ''}
              <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end; margin-bottom:1rem;" @submit=${(e) => this._createWebhook(e)}>
                <div class="form-row" style="margin:0; min-width:150px;">
                  <label>Name (slug)</label>
                  <input class="input" required placeholder="siem-alerts" .value=${this._state.whName} @input=${(e) => this.setState({ whName: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0; flex:1; min-width:240px;">
                  <label>HTTPS Endpoint URL</label>
                  <input class="input" required placeholder="https://siem.example.internal/hooks/sm" .value=${this._state.whUrl} @input=${(e) => this.setState({ whUrl: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0; min-width:240px;">
                  <label>Event Patterns</label>
                  <input class="input" .value=${this._state.whPatterns} @input=${(e) => this.setState({ whPatterns: e.target.value })} />
                </div>
                <button class="btn btn-primary" type="submit">Add Webhook</button>
              </form>

              <div class="table-wrap">
                <table class="table">
                  <thead>
                    <tr><th>Name</th><th>Endpoint</th><th>Patterns</th><th></th></tr>
                  </thead>
                  <tbody>
                    ${webhooks.length === 0
                      ? html`<tr><td colspan="4" class="muted">No security alert webhooks configured.</td></tr>`
                      : webhooks.map(
                          (w) => html`
                            <tr>
                              <td><strong>${w.name}</strong></td>
                              <td class="mono" style="font-size:0.78rem;">${w.endpoint_url}</td>
                              <td class="mono" style="font-size:0.78rem;">${(w.event_patterns || []).join(', ')}</td>
                              <td style="text-align:right; white-space:nowrap;">
                                <button class="btn" @click=${() => this._testWebhook(w.webhook_id)}>Test</button>
                                <button class="btn btn-danger" style="margin-left:0.4rem;" @click=${() => this._deleteWebhook(w.webhook_id)}>Delete</button>
                              </td>
                            </tr>
                          `
                        )}
                  </tbody>
                </table>
              </div>
            </div>
          `
        : ''}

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
