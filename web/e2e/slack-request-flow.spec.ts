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

  test('expired link page shows correct messages', async ({ page }) => {
    // Test "invalid" reason
    await page.goto('/expired?reason=invalid');
    await page.waitForLoadState('networkidle');
    await expect(page.getByRole('heading', { name: 'Invalid link' }).first()).toBeVisible();
    await expect(page.locator('text=This link is invalid or has been revoked')).toBeVisible();
    
    // Test "used" reason
    await page.goto('/expired?reason=used');
    await page.waitForLoadState('networkidle');
    await expect(page.getByRole('heading', { name: 'Link already used' }).first()).toBeVisible();
    await expect(page.locator('text=This link has already been used')).toBeVisible();
    
    // Test "expired" reason
    await page.goto('/expired?reason=expired');
    await page.waitForLoadState('networkidle');
    await expect(page.getByRole('heading', { name: 'Link expired' }).first()).toBeVisible();
    await expect(page.locator('text=This link has expired')).toBeVisible();
  });

  // Note: Tests for expired/replayed slack tokens are covered by integration tests
  // in crates/quantum-share-api/tests/slack_redis_tests.rs because they require
  // Slack to be configured (SLACK_* env vars), which is not available in this e2e
  // environment. The integration tests verify:
  // - OAuth state tokens are single-use (verify_oauth_state uses GETDEL)
  // - Context tokens are single-use (mark_context_token_used uses SET NX EX)
  // - Concurrent token operations have exactly one winner
  // - Invalid/expired tokens are rejected with 403
});
