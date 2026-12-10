import { test, expect } from '@playwright/test';
import { createHmac } from 'crypto';
import { otherBrowser } from './helpers';

const SLACK_SIGNING_SECRET = 'test_signing_secret_32chars_long';
const MOCK_SLACK_BASE = 'http://127.0.0.1:4011';

/** Sign a Slack request */
function signSlackRequest(timestamp: string, body: string): string {
  const sigBasestring = `v0:${timestamp}:${body}`;
  const signature = createHmac('sha256', SLACK_SIGNING_SECRET)
    .update(sigBasestring)
    .digest('hex');
  return `v0=${signature}`;
}

test.describe('Slack request flow full integration', () => {
  test.beforeEach(async () => {
    // Reset mock Slack state
    await fetch(`${MOCK_SLACK_BASE}/test/reset`, { method: 'POST' });
  });

  test('full slack /qshare @user flow with safety codes and human check', async ({ page, browser, baseURL }, info) => {
    const API_BASE = baseURL || 'http://127.0.0.1:4173';
    
    // Step 1: Seed workspace via OAuth callback
    // Get OAuth URL to extract state parameter
    const installPage = await fetch(`${API_BASE}/slack/install`);
    const installHtml = await installPage.text();
    const oauthUrlMatch = installHtml.match(/href="([^"]+client_id=test_client_id[^"]+)"/);
    expect(oauthUrlMatch).toBeTruthy();
    
    const oauthUrl = new URL(oauthUrlMatch![1].replace(/&amp;/g, '&'));
    const state = oauthUrl.searchParams.get('state');
    expect(state).toBeTruthy();
    
    // Complete OAuth against mock Slack
    const oauthResponse = await fetch(`${API_BASE}/slack/oauth/callback?code=test_code&state=${state}`);
    expect(oauthResponse.ok).toBe(true);
    const oauthHtml = await oauthResponse.text();
    expect(oauthHtml).toContain('Installation Complete');
    
    // Step 2: POST signed /qshare @user command
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const body = new URLSearchParams({
      team_id: 'T123TEST',
      team_domain: 'testworkspace',
      channel_id: 'C123',
      channel_name: 'general',
      user_id: 'U123SENDER',
      user_name: 'sender',
      command: '/qshare',
      text: '<@U123RECIPIENT|recipient>',
      response_url: 'https://slack.com/response',
      trigger_id: 'trigger123',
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
    const commandResult = await commandResponse.json();
    expect(commandResult.response_type).toBe('ephemeral');
    expect(commandResult.text).toContain('Request sent');
    
    // Step 3: Poll for the recipient DM from mock Slack (may take a moment to arrive)
    let recipientDm: any = null;
    await expect.poll(async () => {
      const messagesResponse = await fetch(`${MOCK_SLACK_BASE}/test/messages`);
      const messages = await messagesResponse.json();
      recipientDm = messages.find((m: any) => 
        m.channel && m.channel.includes('U123RECIPIENT') && 
        m.text && m.text.includes('wants to send you a secret')
      );
      return recipientDm !== undefined;
    }, {
      message: 'Recipient DM should arrive',
      timeout: 10000,
      intervals: [100, 250, 500, 1000],
    }).toBe(true);
    
    expect(recipientDm).toBeTruthy();
    
    // Extract receive URL from button
    const receiveButton = recipientDm.blocks?.find((b: any) => b.type === 'actions')
      ?.elements?.[0];
    expect(receiveButton).toBeTruthy();
    const receiveUrl = receiveButton.url;
    expect(receiveUrl).toMatch(/\/slack\/request\/receive\?token=/);
    
    // Step 4: Check the receive URL redirect manually first
    const redirectCheck = await fetch(receiveUrl, { redirect: 'manual' });
    console.log('Receive URL:', receiveUrl);
    console.log('Redirect status:', redirectCheck.status);
    console.log('Redirect Location:', redirectCheck.headers.get('Location'));
    expect([301, 302, 303, 307, 308]).toContain(redirectCheck.status);
    
    const recipient = await otherBrowser(browser, info);
    await recipient.page.goto(receiveUrl);
    
    // Log actual URL for debugging
    console.log('After goto, URL:', recipient.page.url());
    
    // Should redirect to /request with slack_token and slack_sender
    await recipient.page.waitForURL(/\/request\?/);
    const url = new URL(recipient.page.url());
    expect(url.searchParams.has('slack_token')).toBe(false); // Should be stripped
    expect(url.searchParams.has('slack_sender')).toBe(false);
    
    // Should show Slack-aware message with sender
    await expect(recipient.page.getByText(/@U123SENDER|sender/)).toBeVisible();
    
    // Generate encryption key
    await recipient.page.getByRole('button', { name: 'Generate encryption key' }).click();
    await recipient.page.waitForSelector('[data-testid="request-link"]', { timeout: 10000 });
    
    const link = await recipient.page.getByTestId('request-link').getAttribute('value');
    expect(link).toBeTruthy();
    expect(link).toMatch(/\/r\/[A-Za-z0-9_-]+#[a-z2-7]{32}$/);
    
    // Extract fingerprint and derive safety code
    const fingerprint = link!.split('#')[1];
    const safetyCode = fingerprint.slice(0, 8).toUpperCase();
    
    // Safety code should be displayed on receive page
    await expect(recipient.page.getByText(safetyCode)).toBeVisible();
    
    await recipient.context.close();
    
    // Step 5: Read the sender "ready" DM from mock Slack
    const updatedMessages = await (await fetch(`${MOCK_SLACK_BASE}/test/messages`)).json();
    const senderReadyDm = updatedMessages.find((m: any) => 
      m.channel.includes('U123SENDER') && m.text.includes('ready to receive')
    );
    expect(senderReadyDm).toBeTruthy();
    
    // Extract compose URL
    const composeButton = senderReadyDm.blocks?.find((b: any) => b.type === 'actions')
      ?.elements?.[0];
    const composeUrl = composeButton.url;
    expect(composeUrl).toMatch(/\/slack\/request\/compose\?token=/);
    
    // Step 6: Sender opens compose URL
    await page.goto(composeUrl);
    
    // Should redirect to /r/{id}#{fingerprint} with slack_token and slack_recipient
    await page.waitForURL(/\/r\//);
    const composePageUrl = new URL(page.url());
    expect(composePageUrl.hash).toBe(`#${fingerprint}`);
    expect(composePageUrl.searchParams.has('slack_token')).toBe(false); // Should be stripped
    expect(composePageUrl.searchParams.has('slack_recipient')).toBe(false);
    
    // Should show Slack-aware message with recipient
    await expect(page.getByText(/@U123RECIPIENT|recipient/)).toBeVisible();
    
    // Safety code should be shown
    await expect(page.getByText(safetyCode)).toBeVisible();
    
    // Compose and send
    const secretText = 'Test secret via Slack request flow';
    await page.getByLabel('Secret', { exact: true }).fill(secretText);
    await page.getByRole('button', { name: 'Encrypt and send' }).click();
    await expect(page.getByRole('heading', { name: 'Sent' })).toBeVisible();
    
    // Step 7: Read the recipient "secret ready" DM
    const finalMessages = await (await fetch(`${MOCK_SLACK_BASE}/test/messages`)).json();
    const secretReadyDm = finalMessages.find((m: any) => 
      m.channel.includes('U123RECIPIENT') && m.text.includes('sent you a secret')
    );
    expect(secretReadyDm).toBeTruthy();
    
    // Extract open URL
    const openButton = secretReadyDm.blocks?.find((b: any) => b.type === 'actions')
      ?.elements?.[0];
    const openUrl = openButton.url;
    expect(openUrl).toMatch(/\/slack\/request\/open\?token=/);
    
    // Step 8: Recipient opens the secret (with human check)
    const recipientFinal = await otherBrowser(browser, info);
    await recipientFinal.page.goto(openUrl);
    
    // Should redirect to /requests/{id}
    await recipientFinal.page.waitForURL(/\/requests\//);
    
    // Should show Slack-aware message
    await expect(recipientFinal.page.getByText(/@U123SENDER|sender/)).toBeVisible();
    
    // Should require human check (Turnstile + motorprint) when configured
    // Check if Turnstile is configured
    const configResponse = await fetch(`${API_BASE}/api/config`);
    const config = await configResponse.json();
    
    if (config.turnstile_site_key) {
      // Turnstile is configured - verify the iframe appears and completes
      // The always-pass test keys auto-succeed, so we just verify the widget loaded
      await recipientFinal.page.waitForSelector('iframe[src*="turnstile"]', { timeout: 5000 });
      // Wait a bit for auto-pass
      await recipientFinal.page.waitForTimeout(1000);
    }
    
    // Decrypt
    await recipientFinal.page.getByRole('button', { name: 'Decrypt reply' }).click();
    await expect(recipientFinal.page.getByTestId('secret-text')).toHaveText(secretText);
    
    // Step 8: Test token replay - revisit used URLs and expect reason=used
    // All tokens have been consumed, so revisiting should give /expired?reason=used
    
    // Try to revisit receive URL
    await recipientFinal.page.goto(receiveUrl);
    await recipientFinal.page.waitForURL(/\/expired/);
    expect(new URL(recipientFinal.page.url()).searchParams.get('reason')).toBe('used');
    
    // Try to revisit compose URL  
    await page.goto(composeUrl);
    await page.waitForURL(/\/expired/);
    expect(new URL(page.url()).searchParams.get('reason')).toBe('used');
    
    // Try to revisit open URL
    await recipientFinal.page.goto(openUrl);
    await recipientFinal.page.waitForURL(/\/expired/);
    expect(new URL(recipientFinal.page.url()).searchParams.get('reason')).toBe('used');
    
    await recipientFinal.context.close();
  });


  test('tampered token gives /expired?reason=invalid', async ({ page, baseURL }) => {
    const API_BASE = baseURL || 'http://127.0.0.1:4173';
    const tamperedUrl = `${API_BASE}/slack/request/receive?token=tampered.signature.invalid`;
    await page.goto(tamperedUrl);
    
    await page.waitForURL(/\/expired/);
    const url = new URL(page.url());
    expect(['invalid', 'expired']).toContain(url.searchParams.get('reason'));
  });
});
