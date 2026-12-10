import { test, expect } from '@playwright/test';
import { createHmac, randomBytes } from 'crypto';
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
  // No reset of the mock's recorded messages: desktop and mobile run in parallel against the
  // same mock, and a reset from one wipes the other's DMs. Each run uses its own Slack user IDs
  // and only looks at messages sent to them.

  test('full slack /qshare @user flow with safety codes and human check', async ({ page, browser, baseURL }, info) => {
    const API_BASE = baseURL || 'http://127.0.0.1:4173';
    const run = randomBytes(5).toString('hex').toUpperCase();
    const SENDER = `U${run}S`;
    const RECIPIENT = `U${run}R`;
    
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
      user_id: SENDER,
      user_name: 'sender',
      command: '/qshare',
      text: `<@${RECIPIENT}|recipient>`,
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
        m.channel && m.channel === RECIPIENT && 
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
    // The redirect goes to the web app's own origin (PUBLIC_URL), carrying the token for the page.
    const location = new URL(redirectCheck.headers.get('Location')!, receiveUrl);
    expect(location.origin).toBe(new URL(API_BASE).origin);
    expect(location.pathname).toBe('/request');
    expect(location.searchParams.get('slack_token')).toBeTruthy();
    expect(location.searchParams.get('slack_sender')).toBe(SENDER);
    
    const recipient = await otherBrowser(browser, info);
    await recipient.page.goto(receiveUrl);
    
    // Log actual URL for debugging
    console.log('After goto, URL:', recipient.page.url());
    
    // Lands on /request, and the page strips slack_token and slack_sender from the address bar
    // as soon as it loads, so the settled URL has no query string at all.
    await expect(recipient.page).toHaveURL(/\/request$/);
    const url = new URL(recipient.page.url());
    expect(url.searchParams.has('slack_token')).toBe(false); // Should be stripped
    expect(url.searchParams.has('slack_sender')).toBe(false);
    
    // Should show Slack-aware message with sender
    await expect(recipient.page.getByText(`@${SENDER}`)).toBeVisible();
    
    // Generate encryption key
    await recipient.page.getByRole('button', { name: 'Generate encryption key' }).click();
    await recipient.page.waitForSelector('[data-testid="request-link"]', { timeout: 10000 });
    
    // CopyField shows the link as text (see helpers.ts createRequest), not as an input value.
    const link = await recipient.page.getByTestId('request-link').innerText();
    expect(link).toBeTruthy();
    expect(link).toMatch(/\/r\/[A-Za-z0-9_-]+#[a-z2-7]{32}$/);
    
    // Extract fingerprint and derive safety code
    const fingerprint = link!.split('#')[1];
    const safetyCode = fingerprint.slice(0, 8).toUpperCase();
    
    // Safety code should be displayed on receive page
    await expect(recipient.page.getByText(safetyCode, { exact: true })).toBeVisible();
    
    // Keep the recipient's browser open: the private key that decrypts the secret lives only in
    // this browser, so the same browser has to open the secret at the end.
    
    // Step 5: Read the sender "ready" DM from mock Slack
    const updatedMessages = await (await fetch(`${MOCK_SLACK_BASE}/test/messages`)).json();
    const senderReadyDm = updatedMessages.find((m: any) => 
      m.channel === SENDER && m.text.includes('ready to receive')
    );
    expect(senderReadyDm).toBeTruthy();
    
    // Extract compose URL
    const composeButton = senderReadyDm.blocks?.find((b: any) => b.type === 'actions')
      ?.elements?.[0];
    const composeUrl = composeButton.url;
    expect(composeUrl).toMatch(/\/slack\/request\/compose\?token=/);
    
    // Step 6: The compose link redirects to /r/{id}?slack_token=…&slack_recipient=…#{fingerprint}:
    // the query before the fragment, so the page can read it, and the recipient's fingerprint
    // after #, so it never reaches a server. (Looking doesn't consume the compose token.)
    const composeRedirect = await fetch(composeUrl, { redirect: 'manual' });
    expect(composeRedirect.status).toBe(303);
    const composeLocation = new URL(composeRedirect.headers.get('Location')!, composeUrl);
    expect(composeLocation.origin).toBe(new URL(API_BASE).origin);
    expect(composeLocation.pathname).toMatch(/^\/r\/[A-Za-z0-9_-]+$/);
    expect(composeLocation.hash).toBe(`#${fingerprint}`);
    expect(composeLocation.searchParams.get('slack_token')).toBeTruthy();
    expect(composeLocation.searchParams.get('slack_recipient')).toBe(RECIPIENT);

    // Sender opens compose URL
    await page.goto(composeUrl);
    await page.waitForURL(/\/r\//);
    // The page checks the fingerprint against the key the server hands out...
    await expect(page.getByTestId('fingerprint-match')).toBeVisible();
    // ...and then takes the fingerprint and the Slack token out of the address bar.
    const composePageUrl = new URL(page.url());
    expect(composePageUrl.hash).toBe('');
    expect(composePageUrl.searchParams.has('slack_token')).toBe(false);
    expect(composePageUrl.searchParams.has('slack_recipient')).toBe(false);
    
    // Should show Slack-aware message with recipient
    await expect(page.getByText(`@${RECIPIENT}`)).toBeVisible();
    
    // Safety code should be shown
    await expect(page.getByText(safetyCode, { exact: true })).toBeVisible();
    
    // Compose and send
    const secretText = 'Test secret via Slack request flow';
    await page.getByLabel('Secret', { exact: true }).fill(secretText);
    await page.getByRole('button', { name: 'Encrypt and send' }).click();
    await expect(page.getByRole('heading', { name: 'Sent' })).toBeVisible();
    
    // Step 7: Read the recipient "secret ready" DM
    const finalMessages = await (await fetch(`${MOCK_SLACK_BASE}/test/messages`)).json();
    const secretReadyDm = finalMessages.find((m: any) => 
      m.channel === RECIPIENT && m.text.includes('sent you a secret')
    );
    expect(secretReadyDm).toBeTruthy();
    
    // Extract open URL
    const openButton = secretReadyDm.blocks?.find((b: any) => b.type === 'actions')
      ?.elements?.[0];
    const openUrl = openButton.url;
    expect(openUrl).toMatch(/\/slack\/request\/open\?token=/);
    
    // Step 8: Recipient opens the secret (with human check)
    const recipientFinal = recipient;
    await recipientFinal.page.goto(openUrl);
    
    // Should redirect to /requests/{id}
    await recipientFinal.page.waitForURL(/\/requests\//);
    
    // Should show Slack-aware message
    await expect(recipientFinal.page.getByText(`@${SENDER}`)).toBeVisible();
    
    // The reveal goes through the human check (Turnstile + motorprint), and the server fails closed
    // without it: a reply sent through Slack can't be collected unless Turnstile is configured.
    const configResponse = await fetch(`${API_BASE}/api/config`);
    const config = await configResponse.json();

    if (config.turnstile_site_key) {
      // Cloudflare's always-pass test keys: the widget loads (in interaction-only mode, inside
      // its own shadow root, so it isn't visible to selectors) and passes by itself. The collect
      // call must carry the Turnstile token.
      const collect = recipientFinal.page.waitForRequest(
        (r) => /\/api\/requests\/[^/]+\/collect$/.test(new URL(r.url()).pathname) && r.method() === 'POST',
      );
      await recipientFinal.page.getByRole('button', { name: 'Decrypt reply' }).click();
      expect((await collect).headers()['cf-turnstile-response']).toBeTruthy();
      await expect(recipientFinal.page.getByTestId('secret-text')).toHaveText(secretText);
    } else {
      // No Turnstile on this server: Decrypt is refused in place, nothing is revealed, and the
      // reply and the open link are left untouched.
      await recipientFinal.page.getByRole('button', { name: 'Decrypt reply' }).click();
      await expect(recipientFinal.page.getByRole('alert').filter({ hasText: 'needs a human check' })).toBeVisible();
      await expect(recipientFinal.page.getByTestId('secret-text')).toHaveCount(0);
      await expect(recipientFinal.page).toHaveURL(/\/requests\/[A-Za-z0-9_-]+$/);
    }

    // Step 9: Token replay. The receive and compose tokens were used, so revisiting them gives
    // /expired?reason=used.
    await recipientFinal.page.goto(receiveUrl);
    await recipientFinal.page.waitForURL(/\/expired/);
    expect(new URL(recipientFinal.page.url()).searchParams.get('reason')).toBe('used');

    await page.goto(composeUrl);
    await page.waitForURL(/\/expired/);
    expect(new URL(page.url()).searchParams.get('reason')).toBe('used');

    await recipientFinal.page.goto(openUrl);
    if (config.turnstile_site_key) {
      // Opened, so the open link is used up too.
      await recipientFinal.page.waitForURL(/\/expired/);
      expect(new URL(recipientFinal.page.url()).searchParams.get('reason')).toBe('used');
    } else {
      // The refused reveal didn't burn the open link: it still leads to the reply.
      await recipientFinal.page.waitForURL(/\/requests\//);
      await expect(recipientFinal.page.getByRole('button', { name: 'Decrypt reply' })).toBeVisible();
    }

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
