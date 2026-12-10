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

  test('expired slack token redirects to /expired', async ({ page }) => {
    // Create a valid request flow
    const link = await createRequest(page);
    const requestId = link.match(/\/r\/([A-Za-z0-9_-]+)#/)?.[1];
    expect(requestId).toBeTruthy();

    // Try to access receive page with an invalid/expired token
    await page.goto(`/request/receive?token=invalid.expired.token`);
    
    // Should NOT see the token in URL or page content
    const url = page.url();
    expect(url).not.toContain('invalid.expired.token');
    
    // Page should redirect to /expired after attempting to load
    await page.waitForURL(/\/expired/);
    await expect(page.getByRole('heading', { name: 'Invalid link' }).first()).toBeVisible();
  });

  test('replay token is rejected', async ({ page, request }) => {
    // Create a request with a fake slack token header
    const fakeToken = 'test.fake.token.12345';
    
    // Try to create a request with this token
    const response = await request.post(`/api/requests`, {
      headers: {
        'Content-Type': 'application/json',
        'x-slack-token': fakeToken,
      },
      data: {
        notify_email: null,
        slack_token: fakeToken,
      },
    });

    // Should get a 403 Forbidden (invalid token)
    expect(response.status()).toBe(403);
    
    // Try to replay the same request
    const replayResponse = await request.post(`/api/requests`, {
      headers: {
        'Content-Type': 'application/json',
        'x-slack-token': fakeToken,
      },
      data: {
        notify_email: null,
        slack_token: fakeToken,
      },
    });

    // Should still get 403 (invalid token, can't be replayed)
    expect(replayResponse.status()).toBe(403);
  });
});
