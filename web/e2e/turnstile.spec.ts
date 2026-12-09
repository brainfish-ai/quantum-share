import { expect, test } from '@playwright/test';
import { createText, openText } from './helpers';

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
    const res = await request.post('/api/secrets', {
      data: {
        encrypted_data: { mode: 'classic', ciphertext: 'Y3Q', nonce: 'bm9uY2U', algorithm: 'XChaCha20-Poly1305' },
        expiration: 3600,
      },
    });
    expect(res.status()).toBe(403);
    expect((await res.json()).error).toBe('turnstile_failed');
  });
});
