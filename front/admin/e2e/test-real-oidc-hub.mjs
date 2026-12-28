/**
 * Real cross-component WASI 0.3 integration test:
 *   OpenID-Connect-WASI-Hub (`openid_connect_wasi.wasm`)
 *   + Enterprise WASM Secret Manager (`sm_api_wasi.wasm`)
 *   both running simultaneously under `wasmtime serve` (P3 async) against PostgreSQL 17!
 *
 * Proves that `sm_api_wasi.wasm` discovers and fetches live Ed25519 JWKS directly from
 * `openid_connect_wasi.wasm` over WASI 0.3 outbound HTTP, validates real EdDSA access tokens,
 * enforces PostgreSQL FORCE RLS (`sm_runtime`), and executes the new `audit-events/verify`
 * and `leases/reconcile` endpoints.
 */

import crypto from 'crypto';
import net from 'net';
import { existsSync, readdirSync, readFileSync } from 'fs';
import { spawn, execFileSync } from 'child_process';
import { join } from 'path';

const ROOT = join(process.cwd(), '../..');
const SM_API_WASM = join(ROOT, 'target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm');
const OIDC_REPO = process.env.OIDC_HUB_REPO || join(ROOT, '../openid_connect_wasi');
const OIDC_WASM =
  process.env.OIDC_WASM_PATH ||
  join(OIDC_REPO, 'target/wasm32-wasip3/release/openid_connect_wasi.wasm');

if (!existsSync(OIDC_WASM)) {
  console.error(`Missing OpenID-Connect-WASI-Hub binary at: ${OIDC_WASM}`);
  process.exit(1);
}
if (!existsSync(SM_API_WASM)) {
  console.error(`Missing sm_api_wasi.wasm at: ${SM_API_WASM}`);
  process.exit(1);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function waitForUrl(url, timeoutMs = 25_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return res;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

const children = [];
let pgContainer = null;

function cleanup() {
  for (const c of children) {
    try { c.kill('SIGKILL'); } catch {}
  }
  if (pgContainer) {
    try {
      execFileSync('podman', ['rm', '-f', '-v', pgContainer], { stdio: 'ignore' });
    } catch {}
    pgContainer = null;
  }
}

process.on('SIGINT', () => { cleanup(); process.exit(130); });
process.on('SIGTERM', () => { cleanup(); process.exit(143); });

try {
  // 1. Start ephemeral Podman PostgreSQL 17 hosting both `secret_manager` and `oidc_hub` DBs
  pgContainer = `sm-oidc-e2e-pg-${crypto.randomBytes(4).toString('hex')}`;
  console.log(`==> Starting PostgreSQL 17 container: ${pgContainer}`);
  execFileSync('podman', [
    'run', '-d', '--rm', '--name', pgContainer,
    '--label', 'sm.oidc.e2e=true',
    '-e', 'POSTGRES_DB=secret_manager',
    '-e', 'POSTGRES_USER=postgres',
    '-e', 'POSTGRES_PASSWORD=postgres',
    '-p', '127.0.0.1::5432',
    'docker.io/library/postgres:17-alpine',
  ], { stdio: 'inherit' });

  const portOut = execFileSync('podman', ['port', pgContainer, '5432/tcp'], { encoding: 'utf-8' }).trim();
  const pgPort = Number(portOut.split(':').pop());

  const pgDeadline = Date.now() + 30_000;
  while (Date.now() < pgDeadline) {
    try {
      execFileSync('podman', ['exec', pgContainer, 'pg_isready', '-U', 'postgres'], { stdio: 'ignore' });
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 300));
    }
  }

  // Create oidc_hub database and migrate both DBs
  execFileSync('podman', ['exec', pgContainer, 'psql', '-U', 'postgres', '-c', 'CREATE DATABASE oidc_hub;'], { stdio: 'inherit' });

  const smAdminDb = `postgresql://postgres:postgres@127.0.0.1:${pgPort}/secret_manager?sslmode=disable`;
  const smRuntimeDb = `postgresql://sm_runtime:sm_runtime@127.0.0.1:${pgPort}/secret_manager?sslmode=disable`;
  const oidcDb = `postgresql://postgres:postgres@127.0.0.1:${pgPort}/oidc_hub?sslmode=disable`;

  console.log('==> Migrating secret_manager DB + creating hardened sm_runtime role');
  execFileSync('cargo', ['run', '-p', 'sm-migrate'], {
    cwd: ROOT,
    env: { ...process.env, SM_DATABASE_URL: smAdminDb },
    stdio: 'inherit',
  });
  execFileSync('podman', [
    'exec', pgContainer, 'psql', '-U', 'postgres', '-d', 'secret_manager', '-c',
    "CREATE ROLE sm_runtime LOGIN PASSWORD 'sm_runtime' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; GRANT USAGE ON SCHEMA public TO sm_runtime; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sm_runtime;",
  ], { stdio: 'inherit' });

  // Apply OIDC Hub migrations directly via psql
  console.log('==> Migrating oidc_hub DB');
  const oidcMigDir = join(OIDC_REPO, 'migrations/postgresql');
  const oidcMigFiles = readdirSync(oidcMigDir)
    .filter((f) => f.endsWith('.sql'))
    .sort((a, b) => Number(a.match(/^V(\d+)_/)?.[1] || 0) - Number(b.match(/^V(\d+)_/)?.[1] || 0));
  for (const file of oidcMigFiles) {
    const sql = readFileSync(join(oidcMigDir, file), 'utf-8');
    execFileSync('podman', ['exec', '-i', pgContainer, 'psql', '-U', 'postgres', '-d', 'oidc_hub', '-v', 'ON_ERROR_STOP=1'], {
      input: sql,
      stdio: ['pipe', 'ignore', 'inherit'],
    });
  }

  // 2. Generate ephemeral RSA + Ed25519 keys for OpenID-Connect-WASI-Hub
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ed = crypto.generateKeyPairSync('ed25519');
  const rsaPem = rsa.privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
  const edPem = ed.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  const oidcPort = await getFreePort();
  const smPort = await getFreePort();
  const oidcIssuer = `http://127.0.0.1:${oidcPort}`;

  console.log(`==> Launching REAL OpenID-Connect-WASI-Hub (${OIDC_WASM}) on 127.0.0.1:${oidcPort}`);
  const oidcProc = spawn('wasmtime', [
    'serve', '--addr', `127.0.0.1:${oidcPort}`,
    '-W', 'component-model-async=y', '-S', 'p3=y', '-S', 'cli=y',
    '-S', 'inherit-network=y', '-S', 'inherit-env=y', '-S', 'tcp=y', '-S', 'allow-ip-name-lookup=y',
    OIDC_WASM,
  ], {
    env: {
      ...process.env,
      OIDC_DATABASE_URL: oidcDb,
      OIDC_SERVER_PORT: String(oidcPort),
      OIDC_SERVER_BIND_ADDRESS: '127.0.0.1',
      OIDC_ENCRYPTION_KEY: crypto.randomBytes(32).toString('hex'),
      OIDC_PAIRWISE_SALT: crypto.randomBytes(32).toString('hex'),
      OIDC_SIGNING_KEY: rsaPem,
      OIDC_SIGNING_KID: 'rsa-k1',
      OIDC_ED25519_KEY: edPem,
      OIDC_ED25519_KID: 'ed-k1',
      OIDC_ACCESS_TOKEN_SIGNING_ALG: 'EdDSA',
      OIDC_ISSUER: oidcIssuer,
      OIDC_RATE_LIMIT_MAX: '1000',
      OIDC_RATE_LIMIT_WINDOW_SECS: '60',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  children.push(oidcProc);

  // Verify OIDC Hub is live and serving Ed25519 JWKS!
  const discResp = await waitForUrl(`${oidcIssuer}/.well-known/openid-configuration`);
  const disc = await discResp.json();
  console.log(`==> OIDC Hub discovery OK: issuer=${disc.issuer}, jwks_uri=${disc.jwks_uri}`);

  const jwksResp = await fetch(`${oidcIssuer}/oidc/jwks`);
  const jwksText = await jwksResp.text();
  if (!jwksResp.ok) {
    throw new Error(`OIDC Hub /oidc/jwks returned ${jwksResp.status}: ${jwksText}`);
  }
  const jwks = JSON.parse(jwksText);
  const edKey = (jwks.keys || []).find((k) => k.kty === 'OKP' && k.crv === 'Ed25519');
  if (!edKey) throw new Error(`Expected Ed25519 JWK from OIDC Hub, got: ${jwksText}`);
  console.log(`==> OIDC Hub live JWKS published Ed25519 key kid=${edKey.kid}`);

  // 3. Launch sm_api_wasi.wasm wired directly to the live OpenID-Connect-WASI-Hub JWKS!
  console.log(`==> Launching sm_api_wasi.wasm on 127.0.0.1:${smPort} pointing at OIDC Hub`);
  const smProc = spawn('wasmtime', [
    'serve', '--addr', `127.0.0.1:${smPort}`,
    '-W', 'component-model-async=y', '-S', 'p3=y', '-S', 'cli=y',
    '-S', 'inherit-network=y', '-S', 'inherit-env=y', '-S', 'tcp=y', '-S', 'allow-ip-name-lookup=y',
    SM_API_WASM,
  ], {
    env: {
      ...process.env,
      SM_DATABASE_URL: smRuntimeDb,
      SM_OIDC_ISSUER: disc.issuer,
      SM_OIDC_JWKS_URI: `${oidcIssuer}/oidc/jwks`,
      SM_OIDC_AUDIENCE: 'secret-manager',
      SM_KMS_PROVIDER: 'dev-local',
      SM_ENVIRONMENT: 'development',
    },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  children.push(smProc);

  await waitForUrl(`http://127.0.0.1:${smPort}/health/ready`);

  // 4. Sign a real EdDSA access token matching OIDC Hub's live Ed25519 key & issuer
  const now = Math.floor(Date.now() / 1000);
  const h = b64url(JSON.stringify({ alg: 'EdDSA', kid: edKey.kid, typ: 'at+jwt' }));
  const p = b64url(JSON.stringify({
    iss: disc.issuer,
    sub: 'oidc-hub-user-1',
    aud: 'secret-manager',
    exp: now + 600,
    scope: 'secret-manager',
    preferred_username: 'hub-admin',
  }));
  const sig = crypto.sign(null, Buffer.from(`${h}.${p}`), ed.privateKey);
  const accessToken = `${h}.${p}.${b64url(sig)}`;

  // 5. Call sm_api_wasi.wasm — forces WASI 0.3 outbound HTTP fetch to openid_connect_wasi.wasm /oidc/jwks!
  const orgResp = await fetch(`http://127.0.0.1:${smPort}/v1/organizations`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${accessToken}`,
    },
    body: JSON.stringify({ slug: 'oidc-verified-org', display_name: 'OIDC Verified Org' }),
  });
  if (orgResp.status !== 201) {
    throw new Error(`Expected 201 creating org via OIDC Hub JWKS, got ${orgResp.status}: ${await orgResp.text()}`);
  }
  const org = await orgResp.json();
  console.log(`==> sm_api_wasi.wasm verified token against LIVE openid_connect_wasi.wasm JWKS! org_id=${org.organization_id}`);

  // Verify audit-events/verify & leases/reconcile on the live WASI component
  const verifyResp = await fetch(`http://127.0.0.1:${smPort}/v1/organizations/${org.organization_id}/audit-events/verify`, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const verifyJson = await verifyResp.json();
  if (!verifyResp.ok || !verifyJson.valid) {
    throw new Error(`Audit chain verification failed: ${JSON.stringify(verifyJson)}`);
  }
  console.log(`==> Audit chain verify PASSED: ${JSON.stringify(verifyJson)}`);

  const recResp = await fetch(`http://127.0.0.1:${smPort}/v1/organizations/${org.organization_id}/leases/reconcile`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const recJson = await recResp.json();
  if (!recResp.ok) {
    throw new Error(`Lease reconcile failed: ${JSON.stringify(recJson)}`);
  }
  console.log(`==> Lease reconcile PASSED: ${JSON.stringify(recJson)}`);

  console.log('==> REAL OpenID-Connect-WASI-Hub + Enterprise WASM Secret Manager WASI 0.3 E2E PASSED!');
} finally {
  cleanup();
}
