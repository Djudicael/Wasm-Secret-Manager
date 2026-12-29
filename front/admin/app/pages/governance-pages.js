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
        <div>
          <h1>Harness Run Grants</h1>
          <p class="page-subtitle">Bind logical credential names to immutable secrets for a single agent run with zero plaintext disclosure.</p>
        </div>
        <span class="badge badge-info">Opaque Broker · credential.use</span>
      </div>

      <div class="tabs">
        <span class="tab active">Run Grants (${grants.length})</span>
        <span class="tab">Typed Connectors</span>
      </div>

      <div class="card">
        <h2>Issue Run-Scoped Delegation Grant</h2>
        <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end; margin-top:0.65rem;" @submit=${(e) => this._createGrant(e)}>
          <div class="form-row" style="margin:0;">
            <label>Actor / Agent ID</label>
            <input class="input" required .value=${this._state.actorId} @input=${(e) => this.setState({ actorId: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0;">
            <label>Approved Tools</label>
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
          <div class="form-row" style="margin:0; width:82px;">
            <label>Max Uses</label>
            <input class="input" type="number" min="1" .value=${this._state.maxUses} @input=${(e) => this.setState({ maxUses: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0; width:90px;">
            <label>TTL (s)</label>
            <input class="input" type="number" min="30" .value=${this._state.ttlSeconds} @input=${(e) => this.setState({ ttlSeconds: e.target.value })} />
          </div>
          <button class="btn btn-primary" type="submit">Issue Run Grant</button>
        </form>
      </div>

      <div class="table-wrap">
        ${loading ? html`<div role="status" class="muted" style="padding:1rem;">Loading run grants…</div>` : ''}
        <table class="table">
          <thead>
            <tr>
              <th>Run ID</th>
              <th>Actor</th>
              <th>Approved Tools</th>
              <th>Budget</th>
              <th>State</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            ${grants.map(
              (g) => html`
                <tr>
                  <td class="mono muted">${g.run_id}</td>
                  <td><strong>${g.actor_id}</strong></td>
                  <td class="mono">${(g.approved_tools || []).join(', ')}</td>
                  <td><span class="badge">${g.used_count} / ${g.max_uses}</span></td>
                  <td><span class="badge ${g.state === 'active' ? 'badge-success' : 'badge-danger'}">${g.state}</span></td>
                  <td style="text-align:right;">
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
    this._state = {
      loading: false,
      tab: 'leases',
      leases: [],
      engines: [],
      roles: [],
      engName: '',
      engType: 'http_typed_connector',
      engDestinations: 'https://api.github.com',
      engMethods: 'GET,POST',
      engAuthMode: 'bearer',
      engTokenEndpoint: 'https://auth.example.internal/oidc/token',
      engOauthScope: 'api.read',
      roleEngineId: '',
      roleName: '',
      roleDefaultTtl: 300,
      roleMaxTtl: 3600,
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
      const [leasesRes, enginesRes, rolesRes] = await Promise.all([
        api.listLeases(orgId, this.signal),
        api.listEngines(orgId, this.signal).catch(() => ({ items: [] })),
        api.listEngineRoles(orgId, this.signal).catch(() => ({ items: [] })),
      ]);
      const engines = enginesRes.items || [];
      this.setState({
        loading: false,
        leases: leasesRes.items || [],
        engines,
        roles: rolesRes.items || [],
        roleEngineId: this._state.roleEngineId || engines[0]?.engine_id || '',
      });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  async _createEngine(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    const {
      engName,
      engType,
      engDestinations,
      engMethods,
      engAuthMode,
      engTokenEndpoint,
      engOauthScope,
    } = this._state;
    const allowed_destinations = engDestinations.split(',').map((s) => s.trim()).filter(Boolean);
    const config_metadata =
      engType === 'http_typed_connector'
        ? {
            allowed_methods: engMethods.split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
            auth_mode: engAuthMode,
          }
        : engType === 'oauth_client'
          ? {
              token_endpoint: engTokenEndpoint.trim(),
              scope: engOauthScope.trim(),
            }
          : {};
    try {
      await api.createEngine(orgId, {
        name: engName.trim(),
        engine_type: engType,
        allowed_destinations,
        config_metadata,
      });
      appStore.toast(`Engine ${engName.trim()} configured`, 'success');
      this.setState({ engName: '' });
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _createRole(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    const { roleEngineId, roleName, roleDefaultTtl, roleMaxTtl } = this._state;
    if (!roleEngineId) return;
    try {
      await api.createEngineRole(orgId, roleEngineId, {
        name: roleName.trim(),
        default_ttl_seconds: Number(roleDefaultTtl),
        max_ttl_seconds: Number(roleMaxTtl),
        renewable: true,
      });
      appStore.toast(`Role ${roleName.trim()} created`, 'success');
      this.setState({ roleName: '' });
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _issueLease(roleId) {
    const orgId = appStore.state.orgId;
    try {
      await api.issueLease(orgId, roleId, 300);
      appStore.toast('Dynamic lease issued', 'success');
      this.setState({ tab: 'leases' });
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _renew(leaseId) {
    const orgId = appStore.state.orgId;
    try {
      await api.renewLease(orgId, leaseId, 300);
      appStore.toast('Lease renewed (+300s)', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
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

  async _reconcile() {
    const orgId = appStore.state.orgId;
    try {
      const res = await api.reconcileLeases(orgId);
      appStore.toast(`Reconciled ${res.reconciled} expired leases (${res.failed} failed)`, 'info');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { leases, engines, roles, tab, loading } = this._state;
    return html`
      <div class="page-header">
        <div>
          <h1>Dynamic Leases & Engines</h1>
          <p class="page-subtitle">Configure typed HTTP connectors, PostgreSQL read-only engines, TTL roles, and reconcile expired leases.</p>
        </div>
        <button class="btn" @click=${() => this._reconcile()}>Reconcile Expired</button>
      </div>

      <div class="tabs">
        <span class="tab ${tab === 'leases' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'leases' })}>
          Active Leases (${leases.length})
        </span>
        <span class="tab ${tab === 'engines' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'engines' })}>
          Engines & Roles (${engines.length})
        </span>
      </div>

      ${tab === 'engines'
        ? html`
            <div class="card">
              <h2>Configure Engine / Typed Connector</h2>
              <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end; margin-top:0.65rem;" @submit=${(e) => this._createEngine(e)}>
                <div class="form-row" style="margin:0;">
                  <label>Engine Slug</label>
                  <input class="input" required placeholder="github-connector" .value=${this._state.engName} @input=${(e) => this.setState({ engName: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0;">
                  <label>Type</label>
                  <select class="input" @change=${(e) => this.setState({ engType: e.target.value })}>
                    <option value="http_typed_connector" ?selected=${this._state.engType === 'http_typed_connector'}>http_typed_connector</option>
                    <option value="postgres_readonly" ?selected=${this._state.engType === 'postgres_readonly'}>postgres_readonly</option>
                    <option value="oauth_client" ?selected=${this._state.engType === 'oauth_client'}>oauth_client (OAuth2)</option>
                  </select>
                </div>
                <div class="form-row" style="margin:0; min-width:210px;">
                  <label>Allowed Destinations</label>
                  <input class="input" .value=${this._state.engDestinations} @input=${(e) => this.setState({ engDestinations: e.target.value })} />
                </div>
                ${this._state.engType === 'http_typed_connector'
                  ? html`
                      <div class="form-row" style="margin:0; width:120px;">
                        <label>Methods</label>
                        <input class="input" .value=${this._state.engMethods} @input=${(e) => this.setState({ engMethods: e.target.value })} />
                      </div>
                      <div class="form-row" style="margin:0;">
                        <label>Auth Mode</label>
                        <select class="input" @change=${(e) => this.setState({ engAuthMode: e.target.value })}>
                          <option value="bearer">Bearer</option>
                          <option value="x-api-key">X-API-Key</option>
                        </select>
                      </div>
                    `
                  : ''}
                ${this._state.engType === 'oauth_client'
                  ? html`
                      <div class="form-row" style="margin:0; min-width:230px;">
                        <label>OAuth2 Token Endpoint</label>
                        <input class="input" .value=${this._state.engTokenEndpoint} @input=${(e) => this.setState({ engTokenEndpoint: e.target.value })} />
                      </div>
                      <div class="form-row" style="margin:0; width:140px;">
                        <label>Scope</label>
                        <input class="input" .value=${this._state.engOauthScope} @input=${(e) => this.setState({ engOauthScope: e.target.value })} />
                      </div>
                    `
                  : ''}
                <button class="btn btn-primary" type="submit">Create Engine</button>
              </form>
            </div>

            ${engines.length > 0
              ? html`
                  <div class="card">
                    <h2>Create Lease Role</h2>
                    <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end; margin-top:0.65rem;" @submit=${(e) => this._createRole(e)}>
                      <div class="form-row" style="margin:0;">
                        <label>Engine</label>
                        <select class="input" @change=${(e) => this.setState({ roleEngineId: e.target.value })}>
                          ${engines.map((en) => html`<option value=${en.engine_id} ?selected=${en.engine_id === this._state.roleEngineId}>${en.name}</option>`)}
                        </select>
                      </div>
                      <div class="form-row" style="margin:0;">
                        <label>Role Slug</label>
                        <input class="input" required placeholder="ro-analyst" .value=${this._state.roleName} @input=${(e) => this.setState({ roleName: e.target.value })} />
                      </div>
                      <div class="form-row" style="margin:0; width:100px;">
                        <label>TTL (s)</label>
                        <input class="input" type="number" min="30" .value=${this._state.roleDefaultTtl} @input=${(e) => this.setState({ roleDefaultTtl: e.target.value })} />
                      </div>
                      <button class="btn btn-primary" type="submit">Create Role</button>
                    </form>
                  </div>
                `
              : ''}

            <div class="table-wrap">
              <div style="padding:0.85rem 0.9rem; border-bottom:1px solid var(--border-subtle); font-weight:600; font-size:0.88rem;">
                Configured Roles (${roles.length})
              </div>
              ${roles.length === 0
                ? html`<p class="muted" style="padding:1rem; margin:0;">No engine roles configured yet.</p>`
                : html`
                    <table class="table">
                      <thead><tr><th>Role</th><th>Default / Max TTL</th><th>Renewable</th><th></th></tr></thead>
                      <tbody>
                        ${roles.map(
                          (r) => html`
                            <tr>
                              <td><strong>${r.name}</strong><div class="mono muted">${r.role_id}</div></td>
                              <td>${r.default_ttl_seconds}s / ${r.max_ttl_seconds}s</td>
                              <td>${r.renewable ? 'Yes' : 'No'}</td>
                              <td style="text-align:right;">
                                <button class="btn btn-primary" @click=${() => this._issueLease(r.role_id)}>Issue Lease</button>
                              </td>
                            </tr>
                          `,
                        )}
                      </tbody>
                    </table>
                  `}
            </div>
          `
        : html`
            <div class="table-wrap">
              ${loading ? html`<div role="status" class="muted" style="padding:1rem;">Loading leases…</div>` : ''}
              ${!loading && leases.length === 0
                ? html`<p class="muted" style="padding:1.25rem; margin:0;">No dynamic leases issued yet. Switch to Engines & Roles to configure one.</p>`
                : html`
                    <table class="table">
                      <thead>
                        <tr><th>Lease ID</th><th>Provider Ref</th><th>State</th><th>Gen</th><th>Expires</th><th></th></tr>
                      </thead>
                      <tbody>
                        ${leases.map(
                          (l) => html`
                            <tr>
                              <td class="mono muted">${l.lease_id}</td>
                              <td class="mono">${l.provider_resource_ref}</td>
                              <td><span class="badge ${l.state === 'active' ? 'badge-success' : 'badge-warning'}">${l.state}</span></td>
                              <td>g${l.generation}</td>
                              <td class="mono muted">${l.expires_at}</td>
                              <td style="text-align:right;">
                                <div style="display:inline-flex; gap:0.4rem;">
                                  ${l.state === 'active' && l.renewable
                                    ? html`<button class="btn" @click=${() => this._renew(l.lease_id)}>Renew</button>`
                                    : ''}
                                  ${l.state === 'active'
                                    ? html`<button class="btn btn-danger" @click=${() => this._revoke(l.lease_id)}>Revoke</button>`
                                    : ''}
                                </div>
                              </td>
                            </tr>
                          `,
                        )}
                      </tbody>
                    </table>
                  `}
            </div>
          `}
    `;
  }
}

class PoliciesPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      loading: false,
      memberships: [],
      bindings: [],
      memIssuer: 'http://localhost:8080/oidc',
      memSubject: '',
      memRole: 'credential_consumer',
      bindPrincipalId: '',
      bindEffect: 'deny',
      bindAction: 'secret.payload.access',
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
      const [m, b] = await Promise.all([
        api.listMemberships(orgId, this.signal),
        api.listBindings(orgId, this.signal),
      ]);
      const memberships = m.items || [];
      this.setState({
        loading: false,
        memberships,
        bindings: b.items || [],
        bindPrincipalId: this._state.bindPrincipalId || memberships[0]?.principal_id || '',
      });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  async _saveMembership(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    try {
      await api.upsertMembership(orgId, {
        issuer: this._state.memIssuer.trim(),
        subject: this._state.memSubject.trim(),
        role: this._state.memRole,
        active: true,
      });
      appStore.toast('Tenant membership updated', 'success');
      this.setState({ memSubject: '' });
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _saveBinding(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    if (!this._state.bindPrincipalId) return;
    try {
      await api.upsertBinding(orgId, crypto.randomUUID(), {
        principal_id: this._state.bindPrincipalId,
        effect: this._state.bindEffect,
        actions: [this._state.bindAction],
      });
      appStore.toast('Policy binding created', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { memberships, bindings } = this._state;
    return html`
      <div class="page-header">
        <div>
          <h1>IAM & Policies</h1>
          <p class="page-subtitle">Default-deny RBAC/ABAC evaluation where explicit deny bindings and organization guardrails always take precedence.</p>
        </div>
      </div>

      <div class="tabs">
        <span class="tab active">Memberships & Bindings</span>
        <span class="tab">Guardrails</span>
      </div>

      <div class="card">
        <h2>Assign OIDC Principal Role</h2>
        <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end; margin-top:0.65rem;" @submit=${(e) => this._saveMembership(e)}>
          <div class="form-row" style="margin:0; min-width:220px;">
            <label>OIDC Issuer</label>
            <input class="input" required .value=${this._state.memIssuer} @input=${(e) => this.setState({ memIssuer: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0;">
            <label>Subject (sub)</label>
            <input class="input" required placeholder="svc-harness-worker" .value=${this._state.memSubject} @input=${(e) => this.setState({ memSubject: e.target.value })} />
          </div>
          <div class="form-row" style="margin:0;">
            <label>Built-in Role</label>
            <select class="input" @change=${(e) => this.setState({ memRole: e.target.value })}>
              <option value="credential_consumer">credential_consumer</option>
              <option value="secret_manager">secret_manager</option>
              <option value="metadata_reader">metadata_reader</option>
              <option value="auditor">auditor</option>
              <option value="security_admin">security_admin</option>
              <option value="connector_admin">connector_admin</option>
              <option value="org_owner">org_owner</option>
            </select>
          </div>
          <button class="btn btn-primary" type="submit">Assign Role</button>
        </form>
      </div>

      <div class="table-wrap">
        <div style="padding:0.85rem 0.9rem; border-bottom:1px solid var(--border-subtle); font-weight:600; font-size:0.88rem;">
          Tenant Memberships (${memberships.length})
        </div>
        <table class="table">
          <thead><tr><th>Principal ID</th><th>Built-in Role</th><th>Status</th></tr></thead>
          <tbody>
            ${memberships.map(
              (m) => html`
                <tr>
                  <td class="mono muted">${m.principal_id}</td>
                  <td><span class="badge badge-info">${m.role}</span></td>
                  <td><span class="badge ${m.active ? 'badge-success' : 'badge-danger'}">${m.active ? 'active' : 'disabled'}</span></td>
                </tr>
              `,
            )}
          </tbody>
        </table>
      </div>

      <div class="card">
        <h2>Add Explicit Allow / Deny Binding</h2>
        <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end; margin-top:0.65rem;" @submit=${(e) => this._saveBinding(e)}>
          <div class="form-row" style="margin:0; min-width:240px;">
            <label>Principal</label>
            <select class="input" @change=${(e) => this.setState({ bindPrincipalId: e.target.value })}>
              ${memberships.map((m) => html`<option value=${m.principal_id} ?selected=${m.principal_id === this._state.bindPrincipalId}>${m.principal_id} (${m.role})</option>`)}
            </select>
          </div>
          <div class="form-row" style="margin:0;">
            <label>Effect</label>
            <select class="input" @change=${(e) => this.setState({ bindEffect: e.target.value })}>
              <option value="deny">deny</option>
              <option value="allow">allow</option>
            </select>
          </div>
          <div class="form-row" style="margin:0;">
            <label>Permission</label>
            <select class="input" @change=${(e) => this.setState({ bindAction: e.target.value })}>
              <option value="secret.payload.access">secret.payload.access</option>
              <option value="credential.use">credential.use</option>
              <option value="secret.version.destroy">secret.version.destroy</option>
              <option value="policy.delegate">policy.delegate</option>
              <option value="audit.read">audit.read</option>
            </select>
          </div>
          <button class="btn btn-primary" type="submit">Add Binding</button>
        </form>
      </div>

      <div class="table-wrap">
        <div style="padding:0.85rem 0.9rem; border-bottom:1px solid var(--border-subtle); font-weight:600; font-size:0.88rem;">
          Explicit Policy Bindings (${bindings.length})
        </div>
        <table class="table">
          <thead><tr><th>Binding ID</th><th>Effect</th><th>Actions</th><th>Rev</th></tr></thead>
          <tbody>
            ${bindings.map(
              (b) => html`
                <tr>
                  <td class="mono muted">${b.binding_id}</td>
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
    this._state = {
      loading: false,
      tab: 'log',
      events: [],
      total: 0,
      checkpoints: [],
      verification: null,
      filterAction: '',
      filterDecision: '',
      filterActor: '',
      filterTrace: '',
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
      const filters = {
        action: this._state.filterAction,
        decision: this._state.filterDecision,
        actor_id: this._state.filterActor,
        trace_id: this._state.filterTrace,
      };
      const [res, verification, checkpointsRes] = await Promise.all([
        api.listAudit(orgId, filters, this.signal),
        api.verifyAuditChain(orgId, this.signal).catch(() => null),
        api.listAuditCheckpoints(orgId, this.signal).catch(() => ({ items: [] })),
      ]);
      this.setState({
        loading: false,
        events: res.items || [],
        total: res.total || 0,
        verification,
        checkpoints: checkpointsRes.items || [],
      });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  _applyFilters(e) {
    e.preventDefault();
    this._load();
  }

  _resetFilters() {
    this.setState({
      filterAction: '',
      filterDecision: '',
      filterActor: '',
      filterTrace: '',
    });
    this._load();
  }

  async _signCheckpoint() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const cp = await api.createAuditCheckpoint(orgId);
      appStore.toast(`Signed checkpoint created (${cp.event_count} events)`, 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _exportSiem() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const bundle = await api.exportAuditSiem(orgId);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `audit-siem-${orgId.slice(0, 8)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      appStore.toast(`Exported ${bundle.event_count} audit events for SIEM`, 'success');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { events, total, checkpoints, verification, loading, tab } = this._state;
    return html`
      <div class="page-header">
        <div>
          <h1>Audit Trail</h1>
          <p class="page-subtitle">Durable SHA-256 hash-chained admission log with W3C Trace Context, client IP, and RFC 8705 mTLS thumbprint forensics.</p>
        </div>
        <div style="display:flex; gap:0.5rem; align-items:center; flex-wrap:wrap;">
          ${verification
            ? html`
                <span class="badge ${verification.valid ? 'badge-success' : 'badge-danger'}">
                  <span class="status-dot ${verification.valid ? '' : 'danger'}"></span>
                  ${verification.valid
                    ? `SHA-256 verified · ${verification.checked_events} events`
                    : `Tampered at ${verification.broken_at} (${verification.broken_reason || 'mismatch'})`}
                </span>
              `
            : html`<span class="badge badge-success">${total} events</span>`}
          <button class="btn" @click=${() => this._signCheckpoint()}>Sign Checkpoint</button>
          <button class="btn" @click=${() => this._exportSiem()}>Export SIEM</button>
        </div>
      </div>

      <div class="tabs">
        <span class="tab ${tab === 'log' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'log' })}>
          Admission Log (${total})
        </span>
        <span class="tab ${tab === 'chain' ? 'active' : ''}" style="cursor:pointer;" @click=${() => this.setState({ tab: 'chain' })}>
          Integrity Chain &amp; Checkpoints (${checkpoints.length})
        </span>
      </div>

      ${tab === 'log'
        ? html`
            <div class="card" style="margin-bottom:0.85rem;">
              <form style="display:flex; gap:0.65rem; flex-wrap:wrap; align-items:flex-end;" @submit=${(e) => this._applyFilters(e)}>
                <div class="form-row" style="margin:0; min-width:170px;">
                  <label>Action</label>
                  <input class="input" placeholder="secret.payload.access" .value=${this._state.filterAction} @input=${(e) => this.setState({ filterAction: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0; width:125px;">
                  <label>Decision</label>
                  <select class="input" @change=${(e) => this.setState({ filterDecision: e.target.value })}>
                    <option value="" ?selected=${this._state.filterDecision === ''}>All</option>
                    <option value="allow" ?selected=${this._state.filterDecision === 'allow'}>Allow</option>
                    <option value="deny" ?selected=${this._state.filterDecision === 'deny'}>Deny (403)</option>
                  </select>
                </div>
                <div class="form-row" style="margin:0; min-width:160px;">
                  <label>Actor</label>
                  <input class="input" placeholder="actor subject" .value=${this._state.filterActor} @input=${(e) => this.setState({ filterActor: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0; min-width:190px;">
                  <label>W3C Trace ID</label>
                  <input class="input" placeholder="32-hex trace_id" .value=${this._state.filterTrace} @input=${(e) => this.setState({ filterTrace: e.target.value })} />
                </div>
                <button class="btn btn-primary" type="submit">Filter</button>
                <button class="btn" type="button" @click=${() => this._resetFilters()}>Reset</button>
              </form>
            </div>

            <div class="table-wrap">
              ${loading ? html`<div role="status" class="muted" style="padding:1rem;">Loading audit events…</div>` : ''}
              <table class="table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Action</th>
                    <th>Decision</th>
                    <th>Outcome</th>
                    <th>Actor</th>
                    <th>Source / mTLS</th>
                    <th>Trace ID</th>
                    <th>Chain Hash</th>
                  </tr>
                </thead>
                <tbody>
                  ${events.map(
                    (ev) => html`
                      <tr>
                        <td class="mono muted" style="font-size:0.78rem;">${ev.occurred_at}</td>
                        <td class="mono"><strong>${ev.action}</strong></td>
                        <td><span class="badge ${ev.decision === 'allow' ? 'badge-success' : 'badge-danger'}">${ev.decision}</span></td>
                        <td>${ev.outcome} <span class="muted">(${ev.reason_code})</span></td>
                        <td class="mono muted">${ev.actor_id}</td>
                        <td class="mono muted" style="font-size:0.78rem;">
                          ${ev.client_ip || '—'}
                          ${ev.mtls_thumbprint
                            ? html` <span class="badge badge-info" title=${ev.mtls_thumbprint}>mTLS</span>`
                            : ''}
                        </td>
                        <td class="mono muted" style="font-size:0.78rem;" title=${ev.trace_id || ''}>
                          ${ev.trace_id ? `${ev.trace_id.slice(0, 12)}…` : '—'}
                        </td>
                        <td class="mono muted" style="font-size:0.78rem;">${(ev.event_hash || '').slice(0, 14)}…</td>
                      </tr>
                    `,
                  )}
                </tbody>
              </table>
            </div>
          `
        : html`
            <div class="card">
              <h2>Cryptographic Chain Integrity</h2>
              <p class="muted" style="margin:0 0 0.75rem; font-size:0.82rem;">
                Every event hash is cryptographically recomputed using SHA-256 over canonical fields, previous hash, client IP, mTLS thumbprint, and W3C trace ID.
              </p>
              ${verification
                ? html`
                    <div style="display:flex; gap:1rem; flex-wrap:wrap; align-items:center;">
                      <span class="badge ${verification.valid ? 'badge-success' : 'badge-danger'}">
                        ${verification.valid ? 'VALID' : 'BROKEN'}
                      </span>
                      <span class="muted">Checked Events: <strong>${verification.checked_events}</strong></span>
                      <span class="muted">Latest Hash: <span class="mono">${(verification.latest_hash || '').slice(0, 24)}…</span></span>
                    </div>
                  `
                : html`<p class="muted">Verification unavailable.</p>`}
            </div>

            <div class="table-wrap">
              <div style="padding:0.85rem 0.9rem; border-bottom:1px solid var(--border-subtle); font-weight:600; font-size:0.88rem;">
                Signed HMAC-SHA256 Audit Checkpoints (${checkpoints.length})
              </div>
              <table class="table">
                <thead>
                  <tr><th>Created</th><th>Events</th><th>Latest Chain Hash</th><th>HMAC-SHA256 Signature</th></tr>
                </thead>
                <tbody>
                  ${checkpoints.length === 0
                    ? html`<tr><td colspan="4" class="muted">No checkpoints signed yet. Click "Sign Checkpoint" above.</td></tr>`
                    : checkpoints.map(
                        (cp) => html`
                          <tr>
                            <td class="mono muted">${cp.created_at}</td>
                            <td><strong>${cp.event_count}</strong></td>
                            <td class="mono muted">${(cp.latest_event_hash || '').slice(0, 18)}…</td>
                            <td class="mono">${(cp.checkpoint_signature || '').slice(0, 24)}…</td>
                          </tr>
                        `,
                      )}
                </tbody>
              </table>
            </div>
          `}
    `;
  }
}

class SystemPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      seal: null,
      quorum: null,
      reason: '',
      quorumThreshold: 3,
      quorumTotal: 5,
      unsealShare: '',
      generatedShares: [],
    };
  }

  connectedCallback() {
    super.connectedCallback();
    this._load();
  }

  async _load() {
    try {
      const [seal, quorum] = await Promise.all([
        api.getSealStatus(this.signal),
        api.getQuorumStatus(this.signal).catch(() => null),
      ]);
      this.setState({ seal, quorum });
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

  async _rotateKek() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const res = await api.rotateTenantKek(orgId);
      appStore.toast(`Tenant KEK rotated (${res.rewrapped_versions} envelopes re-wrapped)`, 'success');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _initQuorum(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const res = await api.initQuorum(orgId, this._state.quorumThreshold, this._state.quorumTotal);
      this.setState({ quorum: res.status, generatedShares: res.shares || [] });
      appStore.toast('Shamir quorum initialized — store generated shares securely offline', 'success');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _submitShare(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    if (!orgId || !this._state.unsealShare.trim()) return;
    try {
      const quorum = await api.unsealQuorumShare(orgId, this._state.unsealShare.trim());
      this.setState({ quorum, unsealShare: '' });
      appStore.toast(
        quorum.sealed
          ? `Share accepted (${quorum.progress}/${quorum.threshold})`
          : 'Quorum threshold reached — KMS unsealed',
        'success',
      );
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _sealQuorum() {
    const orgId = appStore.state.orgId;
    if (!orgId) return;
    try {
      const quorum = await api.sealQuorum(orgId);
      this.setState({ quorum, generatedShares: [] });
      appStore.toast('Quorum KMS sealed and root KEK zeroized in memory', 'warning');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { seal, quorum, generatedShares } = this._state;
    const isReady = seal?.state === 'ready';
    return html`
      <div class="page-header">
        <div>
          <h1>Seal &amp; KMS Controls</h1>
          <p class="page-subtitle">Monotonic security epoch, emergency data-plane lock, tenant KEK rotation, and autonomous Shamir quorum unseal.</p>
        </div>
      </div>

      <div class="card">
        <h2>Cluster Security State</h2>
        ${seal
          ? html`
              <div style="display:flex; gap:1rem; align-items:center; flex-wrap:wrap; margin:0.75rem 0 1.25rem;">
                <span class="badge ${isReady ? 'badge-success' : 'badge-danger'}">
                  <span class="status-dot ${isReady ? '' : 'danger'}"></span>
                  ${seal.state}
                </span>
                <span class="muted">Security Epoch: <strong style="color:var(--text-primary);">${seal.security_epoch}</strong></span>
                <span class="muted">Reason: <em style="color:var(--text-primary);">${seal.reason}</em></span>
              </div>
            `
          : html`<p class="muted">Loading status…</p>`}
        <div class="form-row" style="max-width: 440px;">
          <label>Audit Reason</label>
          <input class="input" .value=${this._state.reason} @input=${(e) => this.setState({ reason: e.target.value })} placeholder="Incident ticket or maintenance reason" />
        </div>
        <div style="display:flex; gap:0.65rem;">
          <button class="btn btn-danger" @click=${() => this._lock()}>Emergency Lock</button>
          <button class="btn btn-primary" @click=${() => this._unseal()}>Unseal / Resume</button>
        </div>
      </div>

      <div class="card">
        <h2>Autonomous Shamir Quorum Unseal (t-of-n)</h2>
        ${quorum
          ? html`
              <div style="display:flex; gap:1rem; align-items:center; flex-wrap:wrap; margin:0.5rem 0 1rem;">
                <span class="badge ${quorum.sealed ? 'badge-danger' : 'badge-success'}">
                  ${quorum.sealed ? 'SEALED' : 'UNSEALED'}
                </span>
                <span class="muted">Progress: <strong>${quorum.progress} / ${quorum.threshold}</strong></span>
                ${quorum.key_fingerprint
                  ? html`<span class="muted">Fingerprint: <span class="mono">${quorum.key_fingerprint.slice(0, 16)}…</span></span>`
                  : ''}
              </div>

              ${generatedShares.length > 0
                ? html`
                    <div class="banner" style="margin-bottom:1rem; flex-direction:column; align-items:stretch;">
                      <div class="banner-title">Generated Shamir Shares (shown once — distribute to operators)</div>
                      <pre class="mono" style="font-size:0.76rem; white-space:pre-wrap; margin:0.5rem 0;">${generatedShares.join('\n')}</pre>
                      <button class="btn" style="align-self:flex-end;" @click=${() => this.setState({ generatedShares: [] })}>Dismiss Shares</button>
                    </div>
                  `
                : ''}

              <form style="display:flex; gap:0.65rem; flex-wrap:wrap; align-items:flex-end; margin-bottom:1rem;" @submit=${(e) => this._submitShare(e)}>
                <div class="form-row" style="margin:0; flex:1; min-width:260px;">
                  <label>Submit Unseal Share</label>
                  <input class="input" type="password" placeholder="sm-share-v1:1:..." .value=${this._state.unsealShare} @input=${(e) => this.setState({ unsealShare: e.target.value })} />
                </div>
                <button class="btn btn-primary" type="submit">Submit Share</button>
                <button class="btn btn-danger" type="button" @click=${() => this._sealQuorum()}>Seal &amp; Zeroize</button>
              </form>

              <form style="display:flex; gap:0.65rem; flex-wrap:wrap; align-items:flex-end;" @submit=${(e) => this._initQuorum(e)}>
                <div class="form-row" style="margin:0; width:110px;">
                  <label>Threshold (t)</label>
                  <input class="input" type="number" min="2" max="15" .value=${this._state.quorumThreshold} @input=${(e) => this.setState({ quorumThreshold: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0; width:110px;">
                  <label>Total Shares (n)</label>
                  <input class="input" type="number" min="2" max="15" .value=${this._state.quorumTotal} @input=${(e) => this.setState({ quorumTotal: e.target.value })} />
                </div>
                <button class="btn" type="submit">Initialize New Quorum</button>
              </form>
            `
          : html`
              <p class="muted" style="margin:0; font-size:0.82rem;">
                Quorum unseal is inactive on this instance. Start the API with <span class="mono">SM_KMS_PROVIDER=quorum-unseal</span> to enable autonomous t-of-n memory unsealing.
              </p>
            `}
      </div>

      <div class="card">
        <h2>Tenant Key Encryption Key (KEK) Rotation</h2>
        <p class="muted" style="margin:0 0 1rem; font-size:0.82rem;">
          Re-wrap all active secret version DEKs under the current tenant KEK via KMS without exposing or modifying plaintext.
        </p>
        <button class="btn" @click=${() => this._rotateKek()}>Rotate Tenant KEK &amp; Re-wrap DEKs</button>
      </div>
    `;
  }
}

customElements.define('runs-page', RunsPage);
customElements.define('leases-page', LeasesPage);
customElements.define('policies-page', PoliciesPage);
customElements.define('audit-page', AuditPage);
customElements.define('system-page', SystemPage);
