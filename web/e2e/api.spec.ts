import { expect, test } from '@playwright/test';
import { createText, openText } from './helpers';

const ciphertext = {
  mode: 'classic',
  ciphertext: 'Y3Q',
  nonce: 'bm9uY2U',
  algorithm: 'XChaCha20-Poly1305',
};

test.describe('API guarantees @desktop-only', () => {
  test('concurrent opens of a one-time secret: exactly one wins', async ({ request }) => {
    const created = await request.post('/api/secrets', { data: { encrypted_data: ciphertext, expiration: 3600 } });
    expect(created.status()).toBe(201);
    const { id } = await created.json();

    const results = await Promise.all(
      Array.from({ length: 20 }, () => request.post(`/api/secrets/${id}/open`).then((r) => r.status())),
    );
    expect(results.filter((s) => s === 200)).toHaveLength(1);
    expect(results.filter((s) => s === 404)).toHaveLength(19);
  });

  test('a large secret round-trips and burns', async ({ page }) => {
    // Larger than the 64 KiB the Worker keeps inline, so it goes through R2 there.
    const text = 'quantum '.repeat(16_000);
    const link = await createText(page, text);
    expect(await openText(page, link)).toBe(text);
    await page.goto(link);
    await expect(page.getByRole('heading', { name: 'This secret is no longer here' })).toBeVisible();
  });

  test('API responses are never cached', async ({ request }) => {
    const res = await request.get('/api/config');
    expect(res.headers()['cache-control']).toBe('no-store');
  });
});
