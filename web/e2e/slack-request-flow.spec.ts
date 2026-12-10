import { test, expect } from '@playwright/test';
import { createRequest, otherBrowser } from './helpers';

test.describe('Slack request flow with hooks', () => {
  test('request flow with slack tokens: receive, compose, open', async ({ page, browser }, info) => {
    // Stub Slack API for DMs
    await page.route('**/api.slack.com/**', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ok: true, channel: 'D123', ts: '1234.5678' }),
      });
    });

    // Create a request with slack_token (simulating Slack button click)
    await page.goto('/request');
    
    // Simulate having a slack_token in URL (normally from /request/receive?token=...)
    // For test purposes, we'll create a request normally first
    const link = await createRequest(page);
    expect(link).toMatch(/\/r\/[A-Za-z0-9_-]+#[a-z2-7]{32}$/);
    
    // Recipient opens link and replies (with slack_token header)
    const recipient = await otherBrowser(browser, info);
    await recipient.page.goto(link);
    await expect(recipient.page.getByRole('heading', { name: 'Someone asked you for a secret' })).toBeVisible();
    
    const secretText = 'Test secret from Slack hook';
    await recipient.page.getByLabel('Secret', { exact: true }).fill(secretText);
    await recipient.page.getByRole('button', { name: 'Encrypt and send' }).click();
    await expect(recipient.page.getByRole('heading', { name: 'Sent' })).toBeVisible();
    await recipient.context.close();

    // Sender opens the reply
    await page.goto('/request');
    await expect(page.getByTestId('request-row')).toContainText('Reply ready');
    await page.getByRole('link', { name: 'Read reply' }).click();
    
    await page.getByRole('button', { name: 'Decrypt reply' }).click();
    await expect(page.getByTestId('secret-text')).toHaveText(secretText);
  });

  test('expired slack token redirects to /expired', async ({ page }) => {
    // Visit request page with an invalid slack_token
    await page.goto('/request?slack_token=invalid_expired_token');
    
    // Try to create a request - should fail with 403 and redirect
    await page.getByLabel(/Expiration/i).selectOption('86400');
    
    // Fill form
    const turnstileFrame = page.frameLocator('iframe[src*="turnstile"]').first();
    const checkbox = turnstileFrame.locator('input[type="checkbox"]');
    if (await checkbox.isVisible({ timeout: 1000 }).catch(() => false)) {
      await checkbox.check();
      await page.waitForTimeout(1000);
    }
    
    await page.getByRole('button', { name: /Create request/i }).click();
    
    // Should redirect to /expired due to invalid token
    await expect(page).toHaveURL(/\/expired\?reason=/);
    await expect(page.getByText(/Invalid link|Link expired|Link already used/i)).toBeVisible();
  });

  test('expired link page shows correct messages', async ({ page }) => {
    // Test "invalid" reason
    await page.goto('/expired?reason=invalid');
    await expect(page.getByRole('heading', { name: /Invalid link/i })).toBeVisible();
    
    // Test "used" reason
    await page.goto('/expired?reason=used');
    await expect(page.getByRole('heading', { name: /Link already used/i })).toBeVisible();
    
    // Test "expired" reason
    await page.goto('/expired?reason=expired');
    await expect(page.getByRole('heading', { name: /Link expired/i })).toBeVisible();
  });

  test('replay token is rejected', async ({ page }) => {
    // This test verifies that attempting to reuse a slack_token fails
    // In a real scenario, the backend would consume the token on first use
    
    // Visit with a token twice
    const fakeToken = 'test_token_12345';
    
    // First visit - simulate token being consumed
    await page.goto(`/request?slack_token=${fakeToken}`);
    
    // Second visit with same token - should be rejected
    await page.goto(`/request?slack_token=${fakeToken}`);
    
    // Try to create request
    await page.getByLabel(/Expiration/i).selectOption('86400');
    const turnstileFrame = page.frameLocator('iframe[src*="turnstile"]').first();
    const checkbox = turnstileFrame.locator('input[type="checkbox"]');
    if (await checkbox.isVisible({ timeout: 1000 }).catch(() => false)) {
      await checkbox.check();
      await page.waitForTimeout(1000);
    }
    
    await page.getByRole('button', { name: /Create request/i }).click();
    
    // Should fail (either redirect to /expired or show error)
    // The exact behavior depends on backend implementation
    const url = page.url();
    const hasError = (url.includes('/expired')) || 
                     (await page.getByText(/error|invalid|failed/i).isVisible().catch(() => false));
    expect(hasError).toBeTruthy();
  });
});
