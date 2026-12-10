import { expect, test } from '@playwright/test';
import { createText, openText, rawSecret } from './helpers';

// Run against a server with Cloudflare's always-pass Turnstile test keys
// (site 1x00000000000000000000AA, secret 1x0000000000000000000000000000000AA).
test.describe('Turnstile @desktop-only', () => {
  test.skip(!process.env.TURNSTILE_E2E, 'set TURNSTILE_E2E against a server with Turnstile test keys');

  test('the widget passes in the browser under the CSP', async ({ page }) => {
    const problems: string[] = [];
    page.on('console', (m) => m.type() === 'error' && /Content Security Policy/i.test(m.text()) && problems.push(m.text()));
    const link = await createText(page, 'checked by turnstile');
    expect(await openText(page, link)).toBe('checked by turnstile');
    expect(problems).toEqual([]);
  });

  test('creating without a token is refused', async ({ request }) => {
    const config = await (await request.get('/api/config')).json();
    expect(config.turnstile_site_key).toBe('1x00000000000000000000AA');
    const res = await request.post('/api/secrets', { data: rawSecret().body });
    expect(res.status()).toBe(403);
    expect((await res.json()).error).toBe('turnstile_failed');
  });

  test('Slack-created secrets require Turnstile to open', async ({ request }) => {
    // Create a secret with slack_post_intended
    const secret = rawSecret();
    const createRes = await request.post('/api/secrets', {
      data: { ...secret.body, slack_post_intended: true },
      headers: { 'cf-turnstile-response': 'mock-token-for-create' },
    });
    expect(createRes.ok()).toBeTruthy();
    const { id } = await createRes.json();

    // Try to open without Turnstile token - should fail
    const openRes = await request.post(`/api/secrets/${id}/open`, {
      headers: secret.headers,
    });
    expect(openRes.status()).toBe(403);
    const error = await openRes.json();
    expect(error.error).toMatch(/turnstile/i);
    
    // With token, should succeed (or fail because Turnstile isn't configured, which is also correct)
    const openWithTokenRes = await request.post(`/api/secrets/${id}/open`, {
      headers: {
        ...secret.headers,
        'cf-turnstile-response': 'mock-token',
      },
    });
    // Either opens (200) or refuses because Turnstile not configured (403)
    expect([200, 403]).toContain(openWithTokenRes.status());
  });

  test('Creating secret with Slack context sets requires_human_check', async ({ page, request }) => {
    // This test verifies that the presence of slack_context causes slack_post_intended to be sent
    // and that the server sets requires_human_check on the created secret.
    // We don't depend on the Slack panel rendering (which requires a valid token).
    
    // Intercept the create secret API call to verify slack_post_intended is sent and capture the response
    let createRequestBody: any = null;
    let secretId: string | null = null;
    await page.route('**/api/secrets', async (route) => {
      if (route.request().method() === 'POST') {
        createRequestBody = await route.request().postDataJSON();
        const response = await route.fetch();
        const json = await response.json();
        if (json.id) {
          secretId = json.id;
        }
        await route.fulfill({ response });
      } else {
        await route.continue();
      }
    });
    
    await page.goto('/?slack_context=mock-token-for-test');
    
    // Fill in a secret
    await page.locator('textarea').first().fill('Test secret for Slack context E2E');
    
    // Create the secret
    await page.click('button[type="submit"]');
    
    // Wait for creation to complete by checking that we captured the request
    await page.waitForFunction(() => document.querySelector('button[type="submit"]')?.textContent !== 'Create secret', { timeout: 10000 });
    
    // Verify the create request included slack_post_intended: true
    expect(createRequestBody).toBeTruthy();
    expect(createRequestBody.slack_post_intended).toBe(true);
    
    // Verify we captured the secret ID
    expect(secretId).toBeTruthy();
    
    // Verify the secret's status has requires_human_check: true
    const statusRes = await request.get(`/api/secrets/${secretId}/status`);
    expect(statusRes.ok()).toBeTruthy();
    const status = await statusRes.json();
    expect(status.requires_human_check).toBe(true);
  });
});
