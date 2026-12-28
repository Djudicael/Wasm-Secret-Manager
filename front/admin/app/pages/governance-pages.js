import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { api } from '../core/http.js';
import { appStore } from '../core/store.js';

class RunsPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      loading: false,
      grants: [],
      secrets: [],
      actorId: 'harness-agent-worker',
      tools: 'github.list_issues',
      bindingName: 'github-read',
      bindingSecretId: '',
      maxUses: 25,
      ttlSeconds: 300,
    };
  }

  connectedCallback() {
    super.connectedCallback();
    this._onOrg = () => this._load();
    window.addEventListener('sm:org-change', this._onOrg);
    this._load();
  }

  disconnectedCallback() {
    window.removeEventListener('sm:org-change', this._onOrg);
    super.disconnectedCallback();
  }

  async _load() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    this.setState({ loading: true });
    try {
      const [grantsRes, secRes] = await Promise.all([
        api.listRunGrants(orgId, this.signal),
        api.listSecrets(orgId, this.signal),
      ]);
      const secrets = secRes.items || [];
      this.setState({
        loading: false,
        grants: grantsRes.items || [],
        secrets,
        bindingSecretId: this._state.bindingSecretId || secrets[0]?.secret_id || '',
      });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  async _createGrant(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    const { actorId, tools, bindingName, bindingSecretId, maxUses, ttlSeconds } = this._state;
    const allowed_bindings = bindingSecretId && bindingName ? { [bindingName.trim()]: bindingSecretId } : {};
    try {
      await api.createRunGrant(orgId, {
        actor_id: actorId.trim(),
        approved_tools: tools.split(',').map((s) => s.trim()).filter(Boolean),
        allowed_bindings,
        max_uses: Number(maxUses),
        ttl_seconds: Number(ttlSeconds),
      });
      appStore.toast('Bounded Harness Run Grant issued (zero secret disclosure to LLM)', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _revoke(runId) {
    const orgId = appStore.state.orgId;
    try {
      await api.revokeRunGrant(orgId, runId);
      appStore.toast('Run grant and associated leases revoked', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { grants, secrets, loading } = this._state;
    return html`
      <div class="page-header">
        <h1>Harness Run Grants (Opaque Credential Broker)</h1>
      </div>

      <div class="card">
        <h2>Issue Run-Scoped Delegation Grant</h2>
        <p class="muted">
          Bind logical names (e.g. <code>github-read</code>) to immutable secrets for a single agent run.
          Models only propose the binding name; the broker executes operations without disclosing secret bytes.
        </p>
        <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end;" @submit=${(e) => this._createGrant(e)}>
          <div class="form-row" style="margin:0;">
            <label>Actor / Agent ID</label>
            <input class="input" required .value=${this._state.actorId} @input=${(e) => this.setState({ actorId: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0;">
            <label>Approved Tools (comma-separated)</label>
            <input class="input" required .value=${this._state.tools} @input=${(e) => this.setState({ tools: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0;">
            <label>Binding Name</label>
            <input class="input" .value=${this._state.bindingName} @input=${(e) => this.setState({ bindingName: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0;">
            <label>Target Secret</label>
            <select class="input" @change=${(e) => this.setState({ bindingSecretId: e.target.value })}>
              ${secrets.map((s) => html`<option value=${s.secret_id} ?selected=${s.secret_id === this._state.bindingSecretId}>${s.name}</option>`)}
            </select>
          </div>
          <div class="form-row" style="margin:0; width:90px;">
            <label>Max Uses</label>
            <input class="input" type="number" min="1" .value=${this._state.maxUses} @input=${(e) => this.setState({ maxUses: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0; width:100px;">
            <label>TTL (s)</label>
            <input class="input" type="number" min="30" .value=${this._state.ttlSeconds} @input=${(e) => this.setState({ ttlSeconds: e.target.value })} />
          </div>
          <button class="btn btn-primary" type="submit">Issue Run Grant</button>
        </form>
      </div>

      <div class="card">
        ${loading ? html`<div role="status" class="muted">Loading run grants…</div>` : ''}
        <table class="table">
          <thead>
            <tr>
              <th>Run ID</th>
              <th>Actor</th>
              <th>Tools</th>
              <th>Budget</th>
              <th>State</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${grants.map(
              (g) => html`
                <tr>
                  <td class="mono">${g.run_id}</td>
                  <td>${g.actor_id}</td>
                  <td>${(g.approved_tools || []).join(', ')}</td>
                  <td>${g.used_count} / ${g.max_uses}</td>
                  <td><span class="badge ${g.state === 'active' ? 'badge-success' : 'badge-danger'}">${g.state}</span></td>
                  <td>
                    ${g.state === 'active'
                      ? html`<button class="btn btn-danger" @click=${() => this._revoke(g.run_id)}>Revoke</button>`
                      : ''}
                  </td>
                </tr>
              `,
            )}
          </tbody>
        </table>
      </div>
    `;
  }
}

class LeasesPage extends BaseComponent {
  constructor() {
    super();
    this._state = { loading: false, leases: [] };
  }

  connectedCallback() {
    super.connectedCallback();
    this._onOrg = () => this._load();
    window.addEventListener('sm:org-change', this._onOrg);
    this._load();
  }

  disconnectedCallback() {
    window.removeEventListener('sm:org-change', this._onOrg);
    super.disconnectedCallback();
  }

  async _load() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    this.setState({ loading: true });
    try {
      const res = await api.listLeases(orgId, this.signal);
      this.setState({ loading: false, leases: res.items || [] });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  async _revoke(leaseId) {
    const orgId = appStore.state.orgId;
    try {
      await api.revokeLease(orgId, leaseId);
      appStore.toast('Lease revoked', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { leases, loading } = this._state;
    return html`
      <div class="page-header"><h1>Dynamic Credential Leases</h1></div>
      <div class="card">
        ${loading ? html`<div role="status" class="muted">Loading leases…</div>` : ''}
        ${!loading && leases.length === 0
          ? html`<p class="muted">No dynamic leases issued yet.</p>`
          : html`
              <table class="table">
                <thead>
                  <tr><th>Lease ID</th><th>Provider Ref</th><th>State</th><th>Gen</th><th>Expires</th><th></th></tr>
                </thead>
                <tbody>
                  ${leases.map(
                    (l) => html`
                      <tr>
                        <td class="mono">${l.lease_id}</td>
                        <td class="mono">${l.provider_resource_ref}</td>
                        <td><span class="badge ${l.state === 'active' ? 'badge-success' : 'badge-warning'}">${l.state}</span></td>
                        <td>g${l.generation}</td>
                        <td>${l.expires_at}</td>
                        <td>
                          ${l.state === 'active'
                            ? html`<button class="btn btn-danger" @click=${() => this._revoke(l.lease_id)}>Revoke</button>`
                            : ''}
                        </td>
                      </tr>
                    `,
                  )}
                </tbody>
              </table>
            `}
      </div>
    `;
  }
}

class PoliciesPage extends BaseComponent {
  constructor() {
    super();
    this._state = { loading: false, memberships: [], bindings: [] };
  }

  connectedCallback() {
    super.connectedCallback();
    this._onOrg = () => this._load();
    window.addEventListener('sm:org-change', this._onOrg);
    this._load();
  }

  disconnectedCallback() {
    window.removeEventListener('sm:org-change', this._onOrg);
    super.disconnectedCallback();
  }

  async _load() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    this.setState({ loading: true });
    try {
      const [m, b] = await Promise.all([
        api.listMemberships(orgId, this.signal),
        api.listBindings(orgId, this.signal),
      ]);
      this.setState({ loading: false, memberships: m.items || [], bindings: b.items || [] });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  template() {
    const { memberships, bindings } = this._state;
    return html`
      <div class="page-header"><h1>IAM & Policy Bindings</h1></div>
      <div class="card">
        <h2>Tenant Memberships</h2>
        <table class="table">
          <thead><tr><th>Principal ID</th><th>Built-in Role</th><th>Active</th></tr></thead>
          <tbody>
            ${memberships.map(
              (m) => html`
                <tr>
                  <td class="mono">${m.principal_id}</td>
                  <td><span class="badge">${m.role}</span></td>
                  <td>${m.active ? 'Yes' : 'No'}</td>
                </tr>
              `,
            )}
          </tbody>
        </table>
      </div>
      <div class="card">
        <h2>Explicit Policy Bindings (Deny overrides Allow)</h2>
        <table class="table">
          <thead><tr><th>Binding ID</th><th>Effect</th><th>Actions</th><th>Rev</th></tr></thead>
          <tbody>
            ${bindings.map(
              (b) => html`
                <tr>
                  <td class="mono">${b.binding_id}</td>
                  <td><span class="badge ${b.effect === 'allow' ? 'badge-success' : 'badge-danger'}">${b.effect}</span></td>
                  <td class="mono">${(b.actions || []).join(', ')}</td>
                  <td>r${b.revision}</td>
                </tr>
              `,
            )}
          </tbody>
        </table>
      </div>
    `;
  }
}

class AuditPage extends BaseComponent {
  constructor() {
    super();
    this._state = { loading: false, events: [] };
  }

  connectedCallback() {
    super.connectedCallback();
    this._onOrg = () => this._load();
    window.addEventListener('sm:org-change', this._onOrg);
    this._load();
  }

  disconnectedCallback() {
    window.removeEventListener('sm:org-change', this._onOrg);
    super.disconnectedCallback();
  }

  async _load() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    this.setState({ loading: true });
    try {
      const res = await api.listAudit(orgId, this.signal);
      this.setState({ loading: false, events: res.items || [] });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  template() {
    const { events, loading } = this._state;
    return html`
      <div class="page-header"><h1>Durable Audit Trail (Hash-Chained)</h1></div>
      <div class="card">
        ${loading ? html`<div role="status" class="muted">Loading audit events…</div>` : ''}
        <table class="table">
          <thead>
            <tr><th>Time</th><th>Action</th><th>Decision</th><th>Outcome</th><th>Actor</th><th>Hash</th></tr>
          </thead>
          <tbody>
            ${events.map(
              (ev) => html`
                <tr>
                  <td class="mono">${ev.occurred_at}</td>
                  <td class="mono">${ev.action}</td>
                  <td><span class="badge ${ev.decision === 'allow' ? 'badge-success' : 'badge-danger'}">${ev.decision}</span></td>
                  <td>${ev.outcome} (${ev.reason_code})</td>
                  <td class="mono">${ev.actor_id}</td>
                  <td class="mono">${(ev.event_hash || '').slice(0, 12)}…</td>
                </tr>
              `,
            )}
          </tbody>
        </table>
      </div>
    `;
  }
}

class SystemPage extends BaseComponent {
  constructor() {
    super();
    this._state = { seal: null, reason: '' };
  }

  connectedCallback() {
    super.connectedCallback();
    this._load();
  }

  async _load() {
    try {
      const seal = await api.getSealStatus(this.signal);
      this.setState({ seal });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
    }
  }

  async _lock() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const seal = await api.lockSystem(orgId, this._state.reason || 'emergency operator lock');
      this.setState({ seal, reason: '' });
      appStore.toast('Secret Manager locked — data plane operations denied', 'warning');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _unseal() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const seal = await api.unsealSystem(orgId, this._state.reason || 'operator verified unseal');
      this.setState({ seal, reason: '' });
      appStore.toast('Secret Manager ready', 'success');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { seal } = this._state;
    return html`
      <div class="page-header"><h1>Seal & KMS Controls</h1></div>
      <div class="card">
        <h2>Cluster Security State</h2>
        ${seal
          ? html`
              <p>
                Status: <span class="badge ${seal.state === 'ready' ? 'badge-success' : 'badge-danger'}">${seal.state}</span>
                &nbsp;|&nbsp; Security Epoch: <strong>${seal.security_epoch}</strong>
                &nbsp;|&nbsp; Last reason: <em>${seal.reason}</em>
              </p>
            `
          : html`<p class="muted">Loading status…</p>`}
        <div class="form-row" style="max-width: 420px; margin-top: 1rem;">
          <label>Audit Reason</label>
          <input class="input" .value=${this._state.reason} @input=${(e) => this.setState({ reason: e.target.value })} placeholder="Incident ticket or maintenance reason" />
        </div>
        <div style="display:flex; gap:0.75rem;">
          <button class="btn btn-danger" @click=${() => this._lock()}>Emergency Lock</button>
          <button class="btn btn-primary" @click=${() => this._unseal()}>Unseal / Resume</button>
        </div>
      </div>
    `;
  }
}

customElements.define('runs-page', RunsPage);
customElements.define('leases-page', LeasesPage);
customElements.define('policies-page', PoliciesPage);
customElements.define('audit-page', AuditPage);
customElements.define('system-page', SystemPage);
