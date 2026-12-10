import { test, expect } from '@playwright/test';

const MOCK_SLACK_BASE = 'http://127.0.0.1:4011';

test.describe('Slack request flow end-to-end', () => {
  test.beforeEach(async () => {
    // Reset mock Slack state
    await fetch(`${MOCK_SLACK_BASE}/test/reset`, { method: 'POST' });
  });

  test('/slack routes are mounted', async ({ baseURL }) => {
    const API_BASE = baseURL || 'http://127.0.0.1:4173';
    const response = await fetch(`${API_BASE}/slack`, { method: 'GET' });
    // Slack install page should return 200 (not 404)
    expect(response.status).toBe(200);
  });

  test('expired link page shows correct reason=used', async ({ page }) => {
    await page.goto('/expired?reason=used');
    await expect(page.getByRole('heading', { name: 'Link already used' }).first()).toBeVisible();
    await expect(page.locator('text=This link has already been used')).toBeVisible();
  });

  test('expired link page shows correct reason=invalid', async ({ page }) => {
    await page.goto('/expired?reason=invalid');
    await expect(page.getByRole('heading', { name: 'Invalid link' }).first()).toBeVisible();
    await expect(page.locator('text=This link is invalid or has been revoked')).toBeVisible();
  });

  test('expired link page shows correct reason=expired', async ({ page }) => {
    await page.goto('/expired?reason=expired');
    await expect(page.getByRole('heading', { name: 'Link expired' }).first()).toBeVisible();
    await expect(page.locator('text=This link has expired')).toBeVisible();
  });

  test('slack token is stripped from URL', async ({ page }) => {
    // Visit a page with slack_token in URL
    await page.goto('/request?slack_token=test_token_12345&slack_sender=U123');
    
    // Check that URL no longer contains slack_token
    await page.waitForTimeout(500); // Wait for history.replaceState
    const url = new URL(page.url());
    expect(url.searchParams.has('slack_token')).toBe(false);
    expect(url.searchParams.has('slack_sender')).toBe(false);
  });
});
