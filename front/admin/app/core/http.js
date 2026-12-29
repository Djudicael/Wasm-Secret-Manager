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
  upsertMembership: (orgId, body) =>
    http(`/v1/organizations/${orgId}/memberships`, { method: 'PUT', body: JSON.stringify(body) }),
  listBindings: (orgId, signal) => http(`/v1/organizations/${orgId}/policy-bindings`, { signal }),
  upsertBinding: (orgId, bindingId, body) =>
    http(`/v1/organizations/${orgId}/policy-bindings/${bindingId}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),

  // Harness Run Grants & Broker
  listRunGrants: (orgId, signal) => http(`/v1/organizations/${orgId}/run-grants`, { signal }),
  createRunGrant: (orgId, body) =>
    http(`/v1/organizations/${orgId}/run-grants`, { method: 'POST', body: JSON.stringify(body) }),
  revokeRunGrant: (orgId, runId) =>
    http(`/v1/organizations/${orgId}/run-grants/${runId}/revoke`, { method: 'POST' }),

  // Engines, Roles & Dynamic Leases
  listEngines: (orgId, signal) => http(`/v1/organizations/${orgId}/engines`, { signal }),
  createEngine: (orgId, body) =>
    http(`/v1/organizations/${orgId}/engines`, { method: 'POST', body: JSON.stringify(body) }),
  listEngineRoles: (orgId, signal) => http(`/v1/organizations/${orgId}/engine-roles`, { signal }),
  createEngineRole: (orgId, engineId, body) =>
    http(`/v1/organizations/${orgId}/engines/${engineId}/roles`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  listLeases: (orgId, signal) => http(`/v1/organizations/${orgId}/leases`, { signal }),
  issueLease: (orgId, roleId, ttlSeconds) =>
    http(`/v1/organizations/${orgId}/engine-roles/${roleId}/leases`, {
      method: 'POST',
      body: JSON.stringify({ ttl_seconds: ttlSeconds }),
    }),
  renewLease: (orgId, leaseId, incrementSeconds = 300) =>
    http(`/v1/organizations/${orgId}/leases/${leaseId}/renew`, {
      method: 'POST',
      body: JSON.stringify({ increment_seconds: incrementSeconds }),
    }),
  revokeLease: (orgId, leaseId) =>
    http(`/v1/organizations/${orgId}/leases/${leaseId}/revoke`, { method: 'POST' }),
  reconcileLeases: (orgId) =>
    http(`/v1/organizations/${orgId}/leases/reconcile`, { method: 'POST' }),

  // Audit, Telemetry, Webhooks & System Seal
  listAudit: (orgId, filtersOrSignal, maybeSignal) => {
    const isSignal = filtersOrSignal && typeof filtersOrSignal === 'object' && 'aborted' in filtersOrSignal;
    const signal = isSignal ? filtersOrSignal : maybeSignal;
    const filters = isSignal ? {} : filtersOrSignal || {};
    const qs = new URLSearchParams();
    for (const key of ['action', 'decision', 'actor_id', 'trace_id', 'limit', 'offset']) {
      if (filters[key] !== undefined && filters[key] !== null && String(filters[key]).trim() !== '') {
        qs.set(key, String(filters[key]).trim());
      }
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return http(`/v1/organizations/${orgId}/audit-events${suffix}`, { signal });
  },
  verifyAuditChain: (orgId, signal) =>
    http(`/v1/organizations/${orgId}/audit-events/verify`, { signal }),
  getOrgMetrics: (orgId, windowHours = 24, signal) =>
    http(`/v1/organizations/${orgId}/metrics?window_hours=${windowHours}`, { signal }),
  listWebhooks: (orgId, signal) => http(`/v1/organizations/${orgId}/webhooks`, { signal }),
  createWebhook: (orgId, body) =>
    http(`/v1/organizations/${orgId}/webhooks`, { method: 'POST', body: JSON.stringify(body) }),
  deleteWebhook: (orgId, webhookId) =>
    http(`/v1/organizations/${orgId}/webhooks/${webhookId}`, { method: 'DELETE' }),
  testWebhook: (orgId, webhookId) =>
    http(`/v1/organizations/${orgId}/webhooks/${webhookId}/test`, { method: 'POST' }),
  createAuditCheckpoint: (orgId) =>
    http(`/v1/organizations/${orgId}/audit-events/checkpoint`, { method: 'POST' }),
  listAuditCheckpoints: (orgId, signal) =>
    http(`/v1/organizations/${orgId}/audit-events/checkpoints`, { signal }),
  exportAuditSiem: (orgId) => http(`/v1/organizations/${orgId}/audit-events/export`),

  // Organization Guardrails, KEK Rotation, Rotation Jobs & Approvals
  updateOrg: (orgId, body) =>
    http(`/v1/organizations/${orgId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  rotateTenantKek: (orgId) =>
    http(`/v1/organizations/${orgId}/keys/rotate`, { method: 'POST' }),
  listRotationJobs: (orgId, signal) =>
    http(`/v1/organizations/${orgId}/rotation-jobs`, { signal }),
  advanceRotationJob: (orgId, jobId) =>
    http(`/v1/organizations/${orgId}/rotation-jobs/${jobId}/advance`, { method: 'POST' }),
  listApprovals: (orgId, signal) => http(`/v1/organizations/${orgId}/approvals`, { signal }),
  createApproval: (orgId, body) =>
    http(`/v1/organizations/${orgId}/approvals`, { method: 'POST', body: JSON.stringify(body) }),
  approveRequest: (orgId, approvalId) =>
    http(`/v1/organizations/${orgId}/approvals/${approvalId}/approve`, { method: 'POST' }),
  rejectRequest: (orgId, approvalId) =>
    http(`/v1/organizations/${orgId}/approvals/${approvalId}/reject`, { method: 'POST' }),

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
  getQuorumStatus: (signal) => http('/v1/system/quorum', { signal }),
  initQuorum: (orgId, threshold, totalShares) =>
    http(`/v1/organizations/${orgId}/system/quorum/init`, {
      method: 'POST',
      body: JSON.stringify({ threshold: Number(threshold), total_shares: Number(totalShares) }),
    }),
  unsealQuorumShare: (orgId, share) =>
    http(`/v1/organizations/${orgId}/system/quorum/unseal`, {
      method: 'POST',
      body: JSON.stringify({ share }),
    }),
  sealQuorum: (orgId) =>
    http(`/v1/organizations/${orgId}/system/quorum/seal`, { method: 'POST' }),
};
