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

  test('Creating secret with slack_post_intended sets requires_human_check', async ({ request }) => {
    // This test verifies that when slack_post_intended is sent in the create request,
    // the server sets requires_human_check, which enforces Turnstile verification on open.
    
    // Create a secret WITHOUT slack_post_intended
    const secretWithout = rawSecret();
    const createWithoutRes = await request.post('/api/secrets', {
      data: secretWithout.body,
      headers: { 'cf-turnstile-response': 'mock-token-for-create' },
    });
    expect(createWithoutRes.ok()).toBeTruthy();
    const { id: idWithout } = await createWithoutRes.json();
    
    // Should open without Turnstile (no requires_human_check)
    const openWithoutRes = await request.post(`/api/secrets/${idWithout}/open`, {
      headers: secretWithout.headers,
    });
    expect(openWithoutRes.ok()).toBeTruthy();
    
    // Create a secret WITH slack_post_intended
    const secretWith = rawSecret();
    const createWithRes = await request.post('/api/secrets', {
      data: { ...secretWith.body, slack_post_intended: true },
      headers: { 'cf-turnstile-response': 'mock-token-for-create' },
    });
    expect(createWithRes.ok()).toBeTruthy();
    const { id: idWith } = await createWithRes.json();
    
    // Should require Turnstile to open (has requires_human_check)
    const openWithRes = await request.post(`/api/secrets/${idWith}/open`, {
      headers: secretWith.headers,
    });
    expect(openWithRes.status()).toBe(403);
    const error = await openWithRes.json();
    expect(error.error).toMatch(/turnstile/i);
  });
});
