import { test, expect } from '@playwright/test';
import { createHmac } from 'crypto';

const SLACK_SIGNING_SECRET = 'test_signing_secret_32chars_long';

function signSlackRequest(timestamp: string, body: string): string {
  const sigBasestring = `v0:${timestamp}:${body}`;
  const signature = createHmac('sha256', SLACK_SIGNING_SECRET)
    .update(sigBasestring)
    .digest('hex');
  return `v0=${signature}`;
}

/**
 * The slack_context token from the "Open Quantum Share" button of a bare /qshare reply. The button
 * must be there and open the page that encrypts a secret (/), on the web app's own origin.
 */
function shareLinkContext(result: any, apiBase: string): string {
  const url = (result.blocks ?? [])
    .flatMap((b: any) => [b.accessory, ...(b.elements ?? [])])
    .map((e: any) => e?.url)
    .find((u: unknown) => typeof u === 'string' && u.includes('slack_context='));
  expect(url, 'the reply has an "Open Quantum Share" button with a slack_context token').toBeTruthy();
  const parsed = new URL(url);
  expect(parsed.origin).toBe(new URL(apiBase).origin);
  expect(parsed.pathname).toBe('/');
  const token = parsed.searchParams.get('slack_context');
  expect(token).toBeTruthy();
  return token!;
}

// Helper to get API base from playwright config
function getApiBase(baseURL: string | undefined): string {
  return baseURL || 'http://127.0.0.1:4173';
}

test.describe('Create page Slack button order', () => {
  test.beforeEach(async ({}, testInfo) => {
    // No reset of the mock Slack: it would wipe DMs recorded for Slack tests running in parallel.
    // Seed workspace via OAuth
    const API_BASE = getApiBase(testInfo.project.use.baseURL as string | undefined);
    const installPage = await fetch(`${API_BASE}/slack/install`);
    const installHtml = await installPage.text();
    const oauthUrlMatch = installHtml.match(/href="([^"]+client_id=test_client_id[^"]+)"/);
    expect(oauthUrlMatch, 'the install page links to Slack OAuth').toBeTruthy();
    const oauthUrl = new URL(oauthUrlMatch![1].replace(/&amp;/g, '&'));
    const state = oauthUrl.searchParams.get('state');
    expect(state).toBeTruthy();
    const callback = await fetch(`${API_BASE}/slack/oauth/callback?code=test_code&state=${state}`);
    expect(callback.ok).toBe(true);
  });

  test('when no Slack context, shows normal create UI', async ({ page }) => {
    await page.goto('/');
    
    // Should see normal create form
    await expect(page.getByRole('heading', { name: 'Send a secret' })).toBeVisible();
    await expect(page.getByRole('button', { name: /Encrypt and create link/ })).toBeVisible();
  });

  test('when Slack context targets channel, Post to channel is primary', async ({ page, baseURL }) => {
    const API_BASE = getApiBase(baseURL);
    // Get a slack_context token for channel sharing
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const body = new URLSearchParams({
      team_id: 'T123TEST',
      user_id: 'U123USER',
      command: '/qshare',
      text: '',
      channel_id: 'C123CHANNEL',
      channel_name: 'general',
      team_domain: 'test',
      user_name: 'testuser',
      response_url: 'https://slack.com/response',
      trigger_id: 'trigger',
    }).toString();
    
    const signature = signSlackRequest(timestamp, body);
    const commandResponse = await fetch(`${API_BASE}/slack/commands`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Slack-Request-Timestamp': timestamp,
        'X-Slack-Signature': signature,
      },
      body,
    });
    
    expect(commandResponse.status).toBe(200);
    const result = await commandResponse.json();
    const contextToken = shareLinkContext(result, API_BASE);
    await page.goto(`/?slack_context=${contextToken}`);
    await page.getByLabel('Secret', { exact: true }).fill('test secret');
    await page.getByRole('button', { name: /Encrypt and create link/ }).click();
    
    await page.waitForSelector('text=Post to channel', { timeout: 5000 });
    
    // Primary: Post to channel button
    const postButton = page.getByRole('button', { name: 'Post to channel' });
    await expect(postButton).toBeVisible();
    await expect(postButton).toHaveClass(/btn-primary/);
  });

  test('when Slack context targets user (DM), request flow is primary', async ({ page, baseURL }) => {
    const API_BASE = getApiBase(baseURL);
    // This test verifies the fix for Task A
    // Get a slack_context token for DM sharing
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const body = new URLSearchParams({
      team_id: 'T123TEST',
      user_id: 'U123SENDER',
      command: '/qshare',
      text: '',
      channel_id: 'D123DM',  // DM channel starts with D
      channel_name: 'directmessage',
      team_domain: 'test',
      user_name: 'sender',
      response_url: 'https://slack.com/response',
      trigger_id: 'trigger',
    }).toString();
    
    const signature = signSlackRequest(timestamp, body);
    const commandResponse = await fetch(`${API_BASE}/slack/commands`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Slack-Request-Timestamp': timestamp,
        'X-Slack-Signature': signature,
      },
      body,
    });
    
    expect(commandResponse.status).toBe(200);
    const result = await commandResponse.json();
    const contextToken = shareLinkContext(result, API_BASE);
    await page.goto(`/?slack_context=${contextToken}`);
    await page.getByLabel('Secret', { exact: true }).fill('test');
    await page.getByRole('button', { name: /Encrypt and create link/ }).click();
    
    // Wait for result UI to load
    await page.waitForSelector('text=Send to a Slack user securely', { timeout: 5000 });
    
    // Primary: request flow alert (info box suggesting /qshare @user)
    // An info box, so role=status (only danger alerts are role=alert).
    const requestFlow = page.getByRole('status').filter({ hasText: 'Send to a Slack user securely' });
    await expect(requestFlow).toBeVisible();
    await expect(requestFlow).toContainText('/qshare @user');
    
    // Secondary: collapsed "Or share a link instead"
    const collapseButton = page.getByRole('button', { name: 'Or share a link instead' });
    await expect(collapseButton).toBeVisible();
    
    // Send DM button should not be visible until expanded
    await expect(page.getByRole('button', { name: 'Send DM' })).not.toBeVisible();
    
    // Expand and verify Send DM is there
    await collapseButton.click();
    await expect(page.getByRole('button', { name: 'Send DM' })).toBeVisible();
    
    // Verify Send DM is secondary (btn-secondary)
    const sendDmButton = page.getByRole('button', { name: 'Send DM' });
    await expect(sendDmButton).toHaveClass(/btn-secondary/);
  });
});
