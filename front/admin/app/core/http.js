import { authService } from '../auth/auth-service.js';

function apiBase() {
  const el = document.querySelector('meta[name="sm-api-base-url"]');
  return (el?.getAttribute('content') || '').replace(/\/$/, '');
}

export class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export async function http(path, options = {}) {
  const token = authService.getAccessToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const resp = await fetch(`${apiBase()}${path}`, {
    ...options,
    headers,
    credentials: 'same-origin',
    cache: 'no-store',
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new HttpError(resp.status, data.code || 'error', data.error || `HTTP ${resp.status}`);
  }
  return data;
}

export const api = {
  // Organizations, Projects, Environments
  listOrgs: (signal) => http('/v1/organizations', { signal }),
  createOrg: (body) => http('/v1/organizations', { method: 'POST', body: JSON.stringify(body) }),
  listProjects: (orgId, signal) => http(`/v1/organizations/${orgId}/projects`, { signal }),
  createProject: (orgId, body) =>
    http(`/v1/organizations/${orgId}/projects`, { method: 'POST', body: JSON.stringify(body) }),
  listEnvironments: (orgId, projectId, signal) =>
    http(`/v1/organizations/${orgId}/projects/${projectId}/environments`, { signal }),

  // Secrets, Versions, Aliases, Rotation
  listSecrets: (orgId, signal) => http(`/v1/organizations/${orgId}/secrets`, { signal }),
  createSecret: (orgId, projectId, envId, body) =>
    http(`/v1/organizations/${orgId}/projects/${projectId}/environments/${envId}/secrets`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getSecret: (orgId, secretId, signal) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}`, { signal }),
  addVersion: (orgId, secretId, payloadBase64) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}/versions`, {
      method: 'POST',
      body: JSON.stringify({ payload_base64: payloadBase64 }),
    }),
  accessVersion: (orgId, secretId, versionId) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}/versions/${versionId}/access`, {
      method: 'POST',
    }),
  disableVersion: (orgId, secretId, versionId) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}/versions/${versionId}/disable`, {
      method: 'POST',
    }),
  enableVersion: (orgId, secretId, versionId) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}/versions/${versionId}/enable`, {
      method: 'POST',
    }),
  destroyVersion: (orgId, secretId, versionId, immediate = false) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}/versions/${versionId}/destroy`, {
      method: 'POST',
      body: JSON.stringify({ immediate }),
    }),
  promoteAlias: (orgId, secretId, alias, versionId) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}/aliases/${alias}`, {
      method: 'PUT',
      body: JSON.stringify({ version_id: versionId }),
    }),
  rotateSecret: (orgId, secretId) =>
    http(`/v1/organizations/${orgId}/secrets/${secretId}/rotate`, { method: 'POST' }),

  // IAM
  listMemberships: (orgId, signal) => http(`/v1/organizations/${orgId}/memberships`, { signal }),
  listBindings: (orgId, signal) => http(`/v1/organizations/${orgId}/policy-bindings`, { signal }),

  // Harness Run Grants & Broker
  listRunGrants: (orgId, signal) => http(`/v1/organizations/${orgId}/run-grants`, { signal }),
  createRunGrant: (orgId, body) =>
    http(`/v1/organizations/${orgId}/run-grants`, { method: 'POST', body: JSON.stringify(body) }),
  revokeRunGrant: (orgId, runId) =>
    http(`/v1/organizations/${orgId}/run-grants/${runId}/revoke`, { method: 'POST' }),

  // Leases
  listLeases: (orgId, signal) => http(`/v1/organizations/${orgId}/leases`, { signal }),
  revokeLease: (orgId, leaseId) =>
    http(`/v1/organizations/${orgId}/leases/${leaseId}/revoke`, { method: 'POST' }),

  // Audit & System Seal
  listAudit: (orgId, signal) => http(`/v1/organizations/${orgId}/audit-events`, { signal }),
  getSealStatus: (signal) => http('/v1/system/seal', { signal }),
  lockSystem: (orgId, reason) =>
    http(`/v1/organizations/${orgId}/system/lock`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  unsealSystem: (orgId, reason) =>
    http(`/v1/organizations/${orgId}/system/unseal`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
};
