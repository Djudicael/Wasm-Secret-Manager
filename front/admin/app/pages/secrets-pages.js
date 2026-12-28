import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { api } from '../core/http.js';
import { appStore } from '../core/store.js';
import { navigate } from '../core/router.js';

class SecretsPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      loading: false,
      secrets: [],
      projects: [],
      environments: [],
      selectedProject: '',
      selectedEnv: '',
      newProjectSlug: '',
      newProjectName: '',
      newSecretName: '',
      newSecretDesc: '',
      newSecretType: 'api-token',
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
      const [secRes, projRes] = await Promise.all([
        api.listSecrets(orgId, this.signal),
        api.listProjects(orgId, this.signal),
      ]);
      const projects = projRes.items || [];
      let selectedProject = this._state.selectedProject || projects[0]?.project_id || '';
      let environments = [];
      let selectedEnv = '';
      if (selectedProject) {
        const envRes = await api.listEnvironments(orgId, selectedProject, this.signal);
        environments = envRes.items || [];
        selectedEnv = environments[0]?.environment_id || '';
      }
      this.setState({
        loading: false,
        secrets: secRes.items || [],
        projects,
        selectedProject,
        environments,
        selectedEnv,
      });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  async _onProjectChange(e) {
    const selectedProject = e.target.value;
    const orgId = appStore.state.orgId;
    const envRes = await api.listEnvironments(orgId, selectedProject, this.signal);
    const environments = envRes.items || [];
    this.setState({
      selectedProject,
      environments,
      selectedEnv: environments[0]?.environment_id || '',
    });
  }

  async _createProject(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    try {
      await api.createProject(orgId, {
        slug: this._state.newProjectSlug.trim(),
        display_name: this._state.newProjectName.trim(),
      });
      appStore.toast('Project created with production & staging environments', 'success');
      this.setState({ newProjectSlug: '', newProjectName: '' });
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _createSecret(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    const { selectedProject, selectedEnv, newSecretName, newSecretDesc, newSecretType } = this._state;
    if (!selectedProject || !selectedEnv) {
      appStore.toast('Create a project first', 'error');
      return;
    }
    try {
      const secret = await api.createSecret(orgId, selectedProject, selectedEnv, {
        name: newSecretName.trim(),
        description: newSecretDesc.trim(),
        payload_type: newSecretType,
      });
      appStore.toast(`Secret ${secret.name} created`, 'success');
      this.setState({ newSecretName: '', newSecretDesc: '' });
      navigate(`/secrets/${secret.secret_id}`);
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { secrets, projects, environments, selectedProject, selectedEnv, loading } = this._state;
    if (!appStore.state.orgId) {
      return html`<div class="card">Select or create an organization on the Overview page first.</div>`;
    }
    return html`
      <div class="page-header">
        <h1>Secrets</h1>
      </div>

      ${projects.length === 0
        ? html`
            <div class="card">
              <h2>Create your first Project</h2>
              <form style="display:flex; gap:0.75rem; align-items:flex-end;" @submit=${(e) => this._createProject(e)}>
                <div class="form-row" style="margin:0;">
                  <label>Project Slug</label>
                  <input class="input" required placeholder="payments" .value=${this._state.newProjectSlug} @input=${(e) => this.setState({ newProjectSlug: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0;">
                  <label>Display Name</label>
                  <input class="input" required placeholder="Payments Platform" .value=${this._state.newProjectName} @input=${(e) => this.setState({ newProjectName: e.target.value })} />
                </div>
                <button class="btn btn-primary" type="submit">Create Project</button>
              </form>
            </div>
          `
        : html`
            <div class="card">
              <h2>New Secret Metadata</h2>
              <form style="display:flex; gap:0.75rem; flex-wrap:wrap; align-items:flex-end;" @submit=${(e) => this._createSecret(e)}>
                <div class="form-row" style="margin:0;">
                  <label>Project</label>
                  <select class="input" @change=${(e) => this._onProjectChange(e)}>
                    ${projects.map((p) => html`<option value=${p.project_id} ?selected=${p.project_id === selectedProject}>${p.display_name}</option>`)}
                  </select>
                </div>
                <div class="form-row" style="margin:0;">
                  <label>Environment</label>
                  <select class="input" @change=${(e) => this.setState({ selectedEnv: e.target.value })}>
                    ${environments.map((en) => html`<option value=${en.environment_id} ?selected=${en.environment_id === selectedEnv}>${en.display_name}</option>`)}
                  </select>
                </div>
                <div class="form-row" style="margin:0;">
                  <label>Secret Name</label>
                  <input class="input" required placeholder="GITHUB_API_TOKEN" .value=${this._state.newSecretName} @input=${(e) => this.setState({ newSecretName: e.target.value })} />
                </div>
                <div class="form-row" style="margin:0;">
                  <label>Type</label>
                  <input class="input" .value=${this._state.newSecretType} @input=${(e) => this.setState({ newSecretType: e.target.value })} />
                </div>
                <button class="btn btn-primary" type="submit">Create Secret</button>
              </form>
            </div>
          `}

      <div class="card">
        ${loading ? html`<div role="status" class="muted">Loading secrets…</div>` : ''}
        ${!loading && secrets.length === 0
          ? html`<p class="muted">No secrets in this organization yet.</p>`
          : html`
              <table class="table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Next Version</th>
                    <th>Secret ID</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  ${secrets.map(
                    (s) => html`
                      <tr>
                        <td><strong>${s.name}</strong><div class="muted">${s.description}</div></td>
                        <td><span class="badge">${s.payload_type}</span></td>
                        <td>v${s.next_version - 1}</td>
                        <td class="mono">${s.secret_id}</td>
                        <td>
                          <button class="btn" @click=${() => navigate(`/secrets/${s.secret_id}`)}>
                            Manage
                          </button>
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

class SecretDetailPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      loading: false,
      secret: null,
      versions: [],
      aliases: [],
      newPayload: '',
      revealed: {},
    };
  }

  connectedCallback() {
    super.connectedCallback();
    this._load();
  }

  async _load() {
    const orgId = appStore.state.orgId;
    const secretId = this.routeParams?.id;
    if (!orgId || !secretId) return;
    this.setState({ loading: true });
    try {
      const data = await api.getSecret(orgId, secretId, this.signal);
      this.setState({
        loading: false,
        secret: data.secret,
        versions: data.versions || [],
        aliases: data.aliases || [],
      });
    } catch (err) {
      if (err.name === 'AbortError') return;
      appStore.toast(err.message, 'error');
      this.setState({ loading: false });
    }
  }

  async _addVersion(e) {
    e.preventDefault();
    const orgId = appStore.state.orgId;
    const secretId = this.routeParams?.id;
    const bytes = new TextEncoder().encode(this._state.newPayload);
    const b64 = btoa(String.fromCharCode(...bytes));
    try {
      await api.addVersion(orgId, secretId, b64);
      appStore.toast('Encrypted secret version added (AES-256-GCM)', 'success');
      this.setState({ newPayload: '' });
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _reveal(versionId) {
    const orgId = appStore.state.orgId;
    const secretId = this.routeParams?.id;
    try {
      const res = await api.accessVersion(orgId, secretId, versionId);
      const raw = atob(res.payload_base64);
      this.setState({ revealed: { ...this._state.revealed, [versionId]: raw } });
      appStore.toast('Raw payload accessed (recorded in durable audit log)', 'info');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _toggleState(v) {
    const orgId = appStore.state.orgId;
    const secretId = this.routeParams?.id;
    try {
      if (v.state === 'enabled') {
        await api.disableVersion(orgId, secretId, v.version_id);
      } else {
        await api.enableVersion(orgId, secretId, v.version_id);
      }
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _promoteCurrent(versionId) {
    const orgId = appStore.state.orgId;
    const secretId = this.routeParams?.id;
    try {
      await api.promoteAlias(orgId, secretId, 'current', versionId);
      appStore.toast('Alias "current" updated', 'success');
      this._load();
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  async _rotate() {
    const orgId = appStore.state.orgId;
    const secretId = this.routeParams?.id;
    try {
      const job = await api.rotateSecret(orgId, secretId);
      appStore.toast(`Rotation job scheduled (${job.job_id})`, 'success');
    } catch (err) {
      appStore.toast(err.message, 'error');
    }
  }

  template() {
    const { secret, versions, aliases, loading, revealed } = this._state;
    if (loading || !secret) return html`<div class="card" role="status">Loading secret…</div>`;

    return html`
      <div class="page-header">
        <div>
          <h1>${secret.name}</h1>
          <div class="muted mono">${secret.secret_id}</div>
        </div>
        <div style="display:flex; gap:0.5rem;">
          <button class="btn" @click=${() => this._rotate()}>Schedule Rotation</button>
          <button class="btn" @click=${() => navigate('/secrets')}>Back</button>
        </div>
      </div>

      <div class="card">
        <h2>Add New Immutable Version</h2>
        <form @submit=${(e) => this._addVersion(e)}>
          <div class="form-row">
            <label for="secret-payload">Secret Payload (encrypted client-to-server over TLS, stored as AES-256-GCM envelope)</label>
            <textarea
              id="secret-payload"
              class="input mono"
              rows="3"
              required
              .value=${this._state.newPayload}
              @input=${(e) => this.setState({ newPayload: e.target.value })}
              placeholder="Paste credential or secret value…"
            ></textarea>
          </div>
          <button type="submit" class="btn btn-primary">Encrypt & Store Version</button>
        </form>
      </div>

      <div class="card">
        <h2>Aliases</h2>
        ${aliases.length === 0
          ? html`<p class="muted">No aliases assigned yet.</p>`
          : html`
              <table class="table">
                <thead><tr><th>Alias</th><th>Target Version ID</th><th>Revision</th></tr></thead>
                <tbody>
                  ${aliases.map((a) => html`<tr><td><span class="badge badge-success">${a.alias_name}</span></td><td class="mono">${a.version_id}</td><td>r${a.revision}</td></tr>`)}
                </tbody>
              </table>
            `}
      </div>

      <div class="card">
        <h2>Versions</h2>
        <table class="table">
          <thead>
            <tr>
              <th>Version</th>
              <th>State</th>
              <th>KMS Key</th>
              <th>Size</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${versions.map(
              (v) => html`
                <tr>
                  <td><strong>v${v.version_number}</strong><div class="mono muted">${v.version_id}</div></td>
                  <td><span class="badge ${v.state === 'enabled' ? 'badge-success' : 'badge-warning'}">${v.state}</span></td>
                  <td class="mono">${v.kek_provider_id}/${v.kek_version}</td>
                  <td>${v.payload_size_bytes} B</td>
                  <td style="display:flex; gap:0.4rem; flex-wrap:wrap;">
                    ${v.state === 'enabled'
                      ? html`
                          <button class="btn" @click=${() => this._reveal(v.version_id)}>Reveal</button>
                          <button class="btn" @click=${() => this._promoteCurrent(v.version_id)}>Set current</button>
                        `
                      : ''}
                    ${v.state === 'enabled' || v.state === 'disabled'
                      ? html`<button class="btn" @click=${() => this._toggleState(v)}>${v.state === 'enabled' ? 'Disable' : 'Enable'}</button>`
                      : ''}
                  </td>
                </tr>
                ${revealed[v.version_id] !== undefined
                  ? html`
                      <tr>
                        <td colspan="5">
                          <div class="secret-reveal-box">
                            ${revealed[v.version_id]}
                            <button class="btn" style="float:right;" @click=${() => {
                              const next = { ...this._state.revealed };
                              delete next[v.version_id];
                              this.setState({ revealed: next });
                            }}>Hide</button>
                          </div>
                        </td>
                      </tr>
                    `
                  : ''}
              `,
            )}
          </tbody>
        </table>
      </div>
    `;
  }
}

customElements.define('secrets-page', SecretsPage);
customElements.define('secret-detail-page', SecretDetailPage);
