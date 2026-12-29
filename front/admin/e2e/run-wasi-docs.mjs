/**
 * Self-contained live WASI 0.3 deployment + Playwright documentation screenshot runner.
 *
 * Orchestrates:
 * 1. Ephemeral Podman PostgreSQL 17 + SQL migrations + hardened `sm_runtime` (NOBYPASSRLS) role
 * 2. Local Ed25519 OIDC JWKS server (validates real JWT signatures over WASI 0.3 outbound HTTP)
 * 3. `wasmtime serve` (P3 async) for `sm_api_wasi.wasm` and `sm_admin_wasi.wasm`
 * 4. Same-origin reverse proxy routing `/v1/*` and `/health*` to API and `/` to Admin UI
 * 5. Playwright capture of live documentation screenshots into `docs/assets/`
 * 6. Guaranteed cleanup of all child processes and the ephemeral Podman container
 */

import crypto from 'crypto';
import http from 'http';
import net from 'net';
import { spawn, execFileSync } from 'child_process';
import { join } from 'path';

const ROOT = join(process.cwd(), '../..');
const API_WASM = join(ROOT, 'target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm');
const ADMIN_WASM = join(ROOT, 'target/wasm32-wasip3/wasi-release/sm_admin_wasi.wasm');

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

async function waitForUrl(url, timeoutMs = 20_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url}`);
}

const children = [];
let pgContainer = null;
const servers = [];

function cleanup() {
  for (const s of servers) {
    try { s.close(); } catch {}
  }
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
  // 1. Start ephemeral Podman PostgreSQL 17
  pgContainer = `sm-docs-pg-${crypto.randomBytes(4).toString('hex')}`;
  console.log(`==> Starting ephemeral PostgreSQL 17 container: ${pgContainer}`);
  execFileSync('podman', [
    'run', '-d', '--rm', '--name', pgContainer,
    '--label', 'sm.docs.capture=true',
    '-e', 'POSTGRES_DB=secret_manager',
    '-e', 'POSTGRES_USER=postgres',
    '-e', 'POSTGRES_PASSWORD=postgres',
    '-p', '127.0.0.1::5432',
    'docker.io/library/postgres:17-alpine',
  ], { stdio: 'inherit' });

  const portOut = execFileSync('podman', ['port', pgContainer, '5432/tcp'], { encoding: 'utf-8' }).trim();
  const pgPort = Number(portOut.split(':').pop());

  // Wait for Postgres ready
  const pgDeadline = Date.now() + 30_000;
  while (Date.now() < pgDeadline) {
    try {
      execFileSync('podman', ['exec', pgContainer, 'pg_isready', '-U', 'postgres', '-d', 'secret_manager'], { stdio: 'ignore' });
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 300));
    }
  }

  // Run migrations via cargo sm-migrate & create hardened sm_runtime role
  const adminDbUrl = `postgresql://postgres:postgres@127.0.0.1:${pgPort}/secret_manager?sslmode=disable`;
  const runtimeDbUrl = `postgresql://sm_runtime:sm_runtime@127.0.0.1:${pgPort}/secret_manager?sslmode=disable`;
  console.log('==> Applying SQL migrations with sm-migrate');
  execFileSync('cargo', ['run', '-p', 'sm-migrate'], {
    cwd: ROOT,
    env: { ...process.env, SM_DATABASE_URL: adminDbUrl },
    stdio: 'inherit',
  });
  execFileSync('podman', [
    'exec', pgContainer, 'psql', '-U', 'postgres', '-d', 'secret_manager', '-c',
    "CREATE ROLE sm_runtime LOGIN PASSWORD 'sm_runtime' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; GRANT USAGE ON SCHEMA public TO sm_runtime; GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sm_runtime;",
  ], { stdio: 'inherit' });

  // 2. Start local Ed25519 OIDC JWKS server
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const jwksPort = await getFreePort();
  const issuer = `http://127.0.0.1:${jwksPort}/oidc`;
  const jwksServer = http.createServer((req, res) => {
    if (req.url === '/oidc/jwks') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        keys: [{ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', use: 'sig', kid: 'docs-k1', x: pubJwk.x }],
      }));
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });
  await new Promise((r) => jwksServer.listen(jwksPort, '127.0.0.1', r));
  servers.push(jwksServer);

  // Mint EdDSA access token for synthetic demo operator
  const now = Math.floor(Date.now() / 1000);
  const headerB64 = b64url(JSON.stringify({ alg: 'EdDSA', kid: 'docs-k1', typ: 'at+jwt' }));
  const payloadB64 = b64url(JSON.stringify({
    iss: issuer,
    sub: 'demo-operator-alice',
    aud: 'secret-manager',
    exp: now + 1800,
    scope: 'secret-manager',
    preferred_username: 'alice@acme.example',
  }));
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.sign(null, Buffer.from(signingInput), privateKey);
  const demoToken = `${signingInput}.${b64url(sig)}`;

  // 3. Launch sm_api_wasi.wasm and sm_admin_wasi.wasm via `wasmtime serve` (P3 async)
  const apiPort = await getFreePort();
  const adminPort = await getFreePort();
  const proxyPort = await getFreePort();

  console.log(`==> Launching sm_api_wasi.wasm on 127.0.0.1:${apiPort} (wasmtime serve P3)`);
  const apiProc = spawn('wasmtime', [
    'serve', '--addr', `127.0.0.1:${apiPort}`,
    '-W', 'component-model-async=y', '-S', 'p3=y', '-S', 'cli=y',
    '-S', 'inherit-network=y', '-S', 'inherit-env=y', '-S', 'tcp=y', '-S', 'allow-ip-name-lookup=y',
    API_WASM,
  ], {
    env: {
      ...process.env,
      SM_DATABASE_URL: runtimeDbUrl,
      SM_OIDC_ISSUER: issuer,
      SM_OIDC_JWKS_URI: `${issuer}/jwks`,
      SM_OIDC_AUDIENCE: 'secret-manager',
      SM_KMS_PROVIDER: 'dev-local',
      SM_ENVIRONMENT: 'development',
    },
    stdio: ['ignore', 'ignore', 'inherit'],
  });
  children.push(apiProc);

  console.log(`==> Launching sm_admin_wasi.wasm on 127.0.0.1:${adminPort} (wasmtime serve P3)`);
  const adminProc = spawn('wasmtime', [
    'serve', '--addr', `127.0.0.1:${adminPort}`,
    '-W', 'component-model-async=y', '-S', 'p3=y', '-S', 'cli=y',
    ADMIN_WASM,
  ], { stdio: ['ignore', 'ignore', 'inherit'] });
  children.push(adminProc);

  await waitForUrl(`http://127.0.0.1:${apiPort}/health/ready`);
  await waitForUrl(`http://127.0.0.1:${adminPort}/`);

  // 4. Same-origin reverse proxy (matches deploy/proxy-cookbook.md)
  const proxyServer = http.createServer((req, res) => {
    const isApi = req.url?.startsWith('/v1/') || req.url?.startsWith('/health');
    const targetPort = isApi ? apiPort : adminPort;
    const proxyReq = http.request(
      { host: '127.0.0.1', port: targetPort, path: req.url, method: req.method, headers: req.headers },
      (proxyRes) => {
        res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
        proxyRes.pipe(res, { end: true });
      },
    );
    proxyReq.on('error', (err) => {
      res.writeHead(502);
      res.end(err.message);
    });
    req.pipe(proxyReq, { end: true });
  });
  await new Promise((r) => proxyServer.listen(proxyPort, '127.0.0.1', r));
  servers.push(proxyServer);

  console.log(`==> Live WASI 0.3 stack ready at http://127.0.0.1:${proxyPort} — running Playwright capture`);
  await new Promise((resolve, reject) => {
    const pw = spawn('npx', ['playwright', 'test', 'e2e/capture-docs.spec.js'], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PLAYWRIGHT_BASE_URL: `http://127.0.0.1:${proxyPort}`,
        SM_E2E_TOKEN: demoToken,
      },
      stdio: 'inherit',
    });
    pw.on('error', reject);
    pw.on('exit', (code) => {
      if (code === 0) resolve();
      else reject(new Error(`Playwright exited with code ${code}`));
    });
  });

  console.log('==> All live WASI 0.3 e2e assertions and documentation screenshots succeeded!');
} finally {
  cleanup();
}
