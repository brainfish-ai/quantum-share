import { expect, test } from '@playwright/test';
import { auth, createText, openText, rawSecret } from './helpers';

test.describe('API guarantees @desktop-only', () => {
  test('concurrent opens of a one-time secret: exactly one wins', async ({ request }) => {
    const { id, body, headers } = rawSecret();
    const created = await request.post('/api/secrets', { data: body });
    expect(created.status()).toBe(201);
    expect((await created.json()).id).toBe(id);

    const results = await Promise.all(
      Array.from({ length: 20 }, () => request.post(`/api/secrets/${id}/open`, { headers }).then((r) => r.status())),
    );
    expect(results.filter((s) => s === 200)).toHaveLength(1);
    expect(results.filter((s) => s === 404)).toHaveLength(19);
  });

  test('a secret only answers the holder of its link', async ({ request }) => {
    const { id, body, headers } = rawSecret({ one_time: false });
    expect((await request.post('/api/secrets', { data: body })).status()).toBe(201);
    const stranger = auth(`http://x/s/${id}#${'A'.repeat(43)}`);
    for (const h of [undefined, stranger, { authorization: 'Bearer nonsense' }]) {
      expect((await request.get(`/api/secrets/${id}`, { headers: h })).status()).toBe(404);
      expect((await request.post(`/api/secrets/${id}/open`, { headers: h })).status()).toBe(404);
    }
    const opened = await request.post(`/api/secrets/${id}/open`, { headers });
    expect(opened.status()).toBe(200);
    // The stored hash stays on the server.
    expect(JSON.stringify(await opened.json())).not.toContain(body.retrieval_token_hash);

    // An id can't be taken twice.
    expect((await request.post('/api/secrets', { data: body })).status()).toBe(409);
  });

  test('uploads in the old format are refused', async ({ request }) => {
    const { body } = rawSecret();
    const res = await request.post('/api/secrets', {
      data: { ...body, encrypted_data: { ...body.encrypted_data, v: 1 } },
    });
    expect(res.status()).toBe(400);
    expect((await res.json()).error).toBe('outdated_client');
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
