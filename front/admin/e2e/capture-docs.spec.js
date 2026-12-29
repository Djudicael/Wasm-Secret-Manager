import { test, expect } from '@playwright/test';
import { mkdir } from 'fs/promises';
import { join, dirname } from 'path';

const DOCS_ASSETS = join(process.cwd(), '../../docs/assets');

async function snap(page, relativePath) {
  const fullPath = join(DOCS_ASSETS, relativePath);
  await mkdir(dirname(fullPath), { recursive: true });
  await page.screenshot({ path: fullPath, fullPage: false });
}

test.describe('Live WASI 0.3 Secret Manager — E2E & Documentation Screenshots', () => {
  test.use({ viewport: { width: 1280, height: 800 } });

  test('exercises every console workflow against wasmtime serve and captures docs screenshots', async ({ page }) => {
    const token = process.env.SM_E2E_TOKEN;
    expect(token, 'SM_E2E_TOKEN must be provided by run-wasi-docs.mjs').toBeTruthy();

    // 1. Login screen (unauthenticated redirect)
    await page.goto('/secrets');
    await expect(page).toHaveURL(/\/login$/);
    await expect(page.getByRole('heading', { name: /Sign in to Secret Manager/i })).toBeVisible();
    await snap(page, 'getting-started/login.png');

    // Authenticate with the short-lived EdDSA access token minted by the local JWKS issuer
    await page.getByRole('button', { name: 'Dev Bearer Token' }).click();
    await page.locator('#dev-token').fill(token);
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByRole('heading', { name: 'Security Overview' })).toBeVisible();

    // 2. Create Organization on Overview page
    await page.locator('#org-slug').fill('acme-cloud');
    await page.locator('#org-name').fill('Acme Cloud Corp');
    await page.getByRole('button', { name: 'Create Organization' }).click();
    await expect(page.getByText('Organizations (1)')).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(300);

    // 3. Navigate to Secrets, create Project + first Secret
    await page.getByRole('link', { name: 'Secrets' }).click();
    await expect(page).toHaveURL(/\/secrets$/);
    await expect(page.getByRole('heading', { name: 'Create your first Project' })).toBeVisible();

    const projInputs = page.locator('form input');
    await projInputs.nth(0).fill('payments-api');
    await projInputs.nth(1).fill('Payments API');
    await page.getByRole('button', { name: 'Create Project' }).click();
    await expect(page.getByRole('heading', { name: 'New Secret Metadata' })).toBeVisible({ timeout: 10_000 });

    const secretNameInput = page.locator('input[placeholder="GITHUB_API_TOKEN"]');
    await secretNameInput.fill('GITHUB_READ_TOKEN');
    await page.getByRole('button', { name: 'Create Secret' }).click();
    await expect(page).toHaveURL(/\/secrets\/[0-9a-f-]+$/);
    await expect(page.getByRole('heading', { name: 'GITHUB_READ_TOKEN' })).toBeVisible({ timeout: 10_000 });

    // 4. Add an encrypted secret version (non-sensitive synthetic demo value)
    await page.locator('#secret-payload').fill('demo-synthetic-token-not-a-real-secret');
    await page.getByRole('button', { name: 'Encrypt & Store Version' }).click();
    await expect(page.getByText('v1', { exact: true })).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('current', { exact: true })).toBeVisible();
    await page.waitForTimeout(300);
    await snap(page, 'secrets/secret-detail.png');

    // Back to Secrets list screenshot
    await page.getByRole('button', { name: 'Back' }).click();
    await expect(page).toHaveURL(/\/secrets$/);
    await expect(page.getByText('GITHUB_READ_TOKEN')).toBeVisible();
    await page.waitForTimeout(250);
    await snap(page, 'secrets/secrets-list.png');

    // 5. Harness Run Grants page — issue a bounded run grant
    await page.getByRole('link', { name: 'Harness Run Grants' }).click();
    await expect(page).toHaveURL(/\/runs$/);
    await expect(page.getByRole('heading', { name: /Harness Run Grants/i })).toBeVisible();
    await page.getByRole('button', { name: 'Issue Run Grant' }).click();
    await expect(page.getByText('harness-agent-worker')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('0 / 25')).toBeVisible();
    await page.waitForTimeout(250);
    await snap(page, 'harness/run-grants.png');

    // 6. Dynamic Leases & Engines page — configure engine + role + issue lease
    await page.getByRole('link', { name: 'Dynamic Leases' }).click();
    await expect(page).toHaveURL(/\/leases$/);
    await page.getByText(/Engines & Roles/).click();
    await page.locator('input[placeholder="github-connector"]').fill('github-connector');
    await page.getByRole('button', { name: 'Create Engine' }).click();
    await expect(page.getByRole('heading', { name: 'Create Lease Role' })).toBeVisible({ timeout: 10_000 });
    await page.locator('input[placeholder="ro-analyst"]').fill('github-reader');
    await page.getByRole('button', { name: 'Create Role' }).click();
    await expect(page.getByText('github-reader')).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(250);
    await snap(page, 'governance/leases-engines.png');

    // 7. Overview page now shows populated counters (1 secret, 1 run grant, system ready)
    await page.getByRole('link', { name: 'Overview' }).click();
    await expect(page).toHaveURL(/\/$/);
    await expect(page.getByText(/System: ready/)).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(300);
    await snap(page, 'getting-started/overview.png');

    // 7b. Live Telemetry & Actors ("Who did what") tab on Overview
    await page.getByText('Telemetry & Actors').click();
    await expect(page.getByRole('heading', { name: /Durable Security Telemetry/i })).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(300);
    await snap(page, 'governance/telemetry-actors.png');

    // 7. IAM & Policies page
    await page.getByRole('link', { name: 'IAM & Policies' }).click();
    await expect(page).toHaveURL(/\/policies$/);
    await expect(page.locator('span.badge', { hasText: 'secret_manager' })).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(250);
    await snap(page, 'governance/policies.png');

    // 8. Durable Audit Trail page (hash-chained events + SHA-256 verification badge)
    await page.getByRole('link', { name: 'Audit Trail' }).click();
    await expect(page).toHaveURL(/\/audit$/);
    await expect(page.getByText('secret.version.add')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/SHA-256 verified/)).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(250);
    await snap(page, 'governance/audit-trail.png');

    // 9. Seal & KMS Status page
    await page.getByRole('link', { name: 'Seal & KMS Status' }).click();
    await expect(page).toHaveURL(/\/system$/);
    await expect(page.getByText(/Security Epoch:/)).toBeVisible({ timeout: 10_000 });
    await page.waitForTimeout(250);
    await snap(page, 'governance/seal-status.png');
  });
});
