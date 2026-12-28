/**
 * Lightweight zero-dependency static dev server for `front/admin/dist`
 * with the exact same CSP, security headers, and SPA fallback rules as `sm-admin-wasi`.
 */
import http from 'http';
import { readFile } from 'fs/promises';
import { join } from 'path';

const PORT = Number(process.env.SM_ADMIN_PORT || 3009);
const HOST = process.env.SM_ADMIN_BIND_ADDRESS || '127.0.0.1';
const DIST = join(process.cwd(), 'dist');
const CSP =
  "default-src 'self'; script-src 'self'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self';";

const BACKEND_PREFIXES = new Set(['v1', 'api', 'oidc', 'realms', '.well-known', 'health', 'js', 'style']);

function isSpaPath(pathname) {
  const trimmed = pathname.replace(/^\/+|\/+$/g, '');
  if (!trimmed) return true;
  const parts = trimmed.split('/');
  if (parts[parts.length - 1].includes('.')) return false;
  return !BACKEND_PREFIXES.has(parts[0]);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${HOST}:${PORT}`);
  const p = url.pathname;

  try {
    if (p.startsWith('/js/')) {
      const content = await readFile(join(DIST, 'js/index.js'));
      res.writeHead(200, {
        'Content-Type': 'text/javascript; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'public, max-age=300',
      });
      res.end(content);
      return;
    }
    if (p.startsWith('/style/')) {
      const content = await readFile(join(DIST, 'style/bundle.css'));
      res.writeHead(200, {
        'Content-Type': 'text/css; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'public, max-age=300',
      });
      res.end(content);
      return;
    }
    if (p === '/' || p === '/index.html' || isSpaPath(p)) {
      const html = await readFile(join(DIST, 'index.html'));
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'strict-origin-when-cross-origin',
        'Content-Security-Policy': CSP,
      });
      res.end(html);
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('not found');
  } catch (err) {
    res.writeHead(500, { 'Content-Type': 'text/plain' });
    res.end(`dev server error: ${err.message}`);
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Admin UI dev server listening on http://${HOST}:${PORT}`);
});
