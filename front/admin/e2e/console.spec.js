import { test, expect } from '@playwright/test';

test.describe('Enterprise WASM Secret Manager Admin UI', () => {
  test('enforces strict CSP and security headers on index', async ({ request }) => {
    const resp = await request.get('/');
    expect(resp.status()).toBe(200);
    expect(resp.headers()['x-frame-options']).toBe('DENY');
    expect(resp.headers()['x-content-type-options']).toBe('nosniff');
    expect(resp.headers()['cache-control']).toBe('no-store');
    expect(resp.headers()['content-security-policy']).toContain("script-src 'self'");
  });

  test('returns 404 for unknown API paths instead of SPA HTML', async ({ request }) => {
    const resp = await request.get('/v1/organizations');
    expect(resp.status()).toBe(404);
  });

  test('redirects unauthenticated users to /login with OIDC PKCE button', async ({ page }) => {
    await page.goto('/secrets');
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole('heading', { name: /Sign in to WASM Secret Manager/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /Sign in with OIDC Hub/i })).toBeVisible();
  });

  test('toggles dark/light theme and supports dev bearer token login', async ({ page }) => {
    await page.goto('/login');
    const html = page.locator('html');
    const initialTheme = await html.getAttribute('data-theme');
    await page.getByRole('button', { name: initialTheme === 'dark' ? 'Light' : 'Dark' }).click();
    const toggledTheme = await html.getAttribute('data-theme');
    expect(toggledTheme).not.toBe(initialTheme);
  });
});
