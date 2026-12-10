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

  test('Slack-created secrets require Turnstile to open', async ({ page, request }) => {
    // Create a Slack-posted secret (requires_human_check: true)
    const secret = rawSecret();
    const res = await request.post('/api/secrets', {
      data: { ...secret.body, slack_post_intended: true },
      headers: { 'cf-turnstile-response': 'mock-token-for-create' },
    });
    expect(res.ok()).toBeTruthy();
    const { id } = await res.json();
    const link = `${await page.evaluate(() => window.location.origin)}/s/${id}#${secret.key}`;

    // Open the secret page
    await page.goto(link);
    await page.waitForLoadState('networkidle');

    // Turnstile widget should be present (invisible or managed mode)
    const turnstile = page.locator('[id^=cf-turnstile]');
    await expect(turnstile).toBeVisible({ timeout: 5000 });
    
    // Widget iframe should load
    const iframe = turnstile.locator('iframe');
    await expect(iframe).toBeVisible();
  });
});
