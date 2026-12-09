import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { createRequest, otherBrowser, replyToken } from './helpers';

test('PQC request: reply from another browser, read once', async ({ page, browser }, info) => {
  const link = await createRequest(page);
  expect(link).toMatch(/\/r\/[A-Za-z0-9_-]+#[a-z2-7]{32}$/);
  await expect(page.getByTestId('request-row')).toHaveCount(1);
  await expect(page.getByTestId('request-row')).toContainText('Waiting for reply');

  const sender = await otherBrowser(browser, info);
  await sender.page.goto(link);
  await expect(sender.page.getByRole('heading', { name: 'Someone asked you for a secret' })).toBeVisible();
  await expect(sender.page.getByTestId('fingerprint-match')).toBeVisible();
  await sender.page.getByLabel('Secret', { exact: true }).fill('the vault code is 4471');
  await sender.page.getByLabel('Also require a passphrase').check();
  await sender.page.getByLabel('Passphrase', { exact: true }).fill('tuesday');
  await sender.page.getByRole('button', { name: 'Encrypt and send' }).click();
  await expect(sender.page.getByRole('heading', { name: 'Sent' })).toBeVisible();

  // One reply per link.
  await sender.page.goto(link);
  await expect(sender.page.getByRole('heading', { name: 'This request link no longer works' })).toBeVisible();
  await sender.context.close();

  await page.goto('/request');
  await expect(page.getByTestId('request-row')).toContainText('Reply ready');
  await page.getByRole('link', { name: 'Read reply' }).click();
  await expect(page.getByRole('heading', { name: 'Someone replied to your request' })).toBeVisible();

  await page.getByLabel('Passphrase', { exact: true }).fill('wrong');
  await page.getByRole('button', { name: 'Decrypt reply' }).click();
  await expect(page.getByText('That passphrase is wrong.')).toBeVisible();

  // The collected reply is kept locally, so a reload doesn't lose it after a wrong passphrase.
  await page.reload();
  await page.getByLabel('Passphrase', { exact: true }).fill('tuesday');
  await page.getByRole('button', { name: 'Decrypt reply' }).click();
  await expect(page.getByTestId('secret-text')).toHaveText('the vault code is 4471');

  await page.goto('/request');
  await expect(page.getByTestId('request-row')).toContainText('Read');
});

test('PQC request: reply with a file', async ({ page }, info) => {
  const link = await createRequest(page);
  const bytes = Buffer.from('%PDF-1.7 pretend contract\n'.repeat(500));
  await page.goto(link);
  await page.getByRole('button', { name: 'File' }).click();
  await page.getByLabel('Drop a file here or choose one').setInputFiles({
    name: 'contract.pdf',
    mimeType: 'application/pdf',
    buffer: bytes,
  });
  await page.getByRole('button', { name: 'Encrypt and send' }).click();
  await expect(page.getByRole('heading', { name: 'Sent' })).toBeVisible();

  await page.goto('/request');
  await page.getByRole('link', { name: 'Read reply' }).click();
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Decrypt reply' }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe('contract.pdf');
  const saved = info.outputPath('contract.pdf');
  await download.saveAs(saved);
  expect(Buffer.compare(await readFile(saved), bytes)).toBe(0);
});

test('a server that swaps the key is caught before anything is sent', async ({ page, browser }, info) => {
  const link = await createRequest(page);
  const other = await createRequest(page);
  const sender = await otherBrowser(browser, info);
  const otherKey = await (async () => {
    const res = await sender.page.request.get(`/api/requests/${new URL(other).pathname.split('/').pop()}`, {
      headers: { authorization: `Bearer ${replyToken(other)}` },
    });
    return (await res.json()).public_key as string;
  })();
  await sender.page.route('**/api/requests/*', async (route) => {
    const res = await route.fetch();
    await route.fulfill({ response: res, json: { ...(await res.json()), public_key: otherKey } });
  });
  await sender.page.goto(link);
  await expect(sender.page.getByTestId('fingerprint-mismatch')).toBeVisible();
  await expect(sender.page.getByRole('button', { name: 'Encrypt and send' })).toBeDisabled();
  await sender.context.close();
});

test('request links with a missing, changed or old fingerprint', async ({ page }) => {
  const link = await createRequest(page);
  await page.goto(link.replace(/#.*$/, ''));
  await expect(page.getByRole('heading', { name: 'This request link is incomplete' })).toBeVisible();

  // The fingerprint is also what lets a browser see the request, so a changed one finds nothing.
  await page.goto(link.replace(/#.*$/, '#' + 'a'.repeat(32)));
  await expect(page.getByRole('heading', { name: 'This request link no longer works' })).toBeVisible();

  await page.goto(link.replace(/#.*$/, '#not-a-fingerprint'));
  await expect(page.getByRole('heading', { name: 'This request link is damaged' })).toBeVisible();

  await page.goto(link.replace(/#.*$/, '#0123456789abcdef'));
  await expect(page.getByRole('heading', { name: 'This request link is from an older version' })).toBeVisible();
});

test('removing a request revokes the link', async ({ page }) => {
  const link = await createRequest(page);
  page.once('dialog', (d) => d.accept());
  await page.getByRole('button', { name: 'Remove from this browser' }).click();
  await expect(page.getByTestId('request-row')).toHaveCount(0);
  await page.goto(link);
  await expect(page.getByRole('heading', { name: 'This request link no longer works' })).toBeVisible();
});

test('unknown request link', async ({ page }) => {
  await page.goto('/r/AAAAAAAAAAAAAAAAAAAAAA#' + 'a'.repeat(32));
  await expect(page.getByRole('heading', { name: 'This request link no longer works' })).toBeVisible();
});

test('private keys are sealed in storage and deleted once the reply is read', async ({ page }) => {
  const link = await createRequest(page);
  const stored = () => page.evaluate(() => localStorage.getItem('quantum-share.requests.v2') ?? '');
  const raw = await stored();
  const [entry] = JSON.parse(raw);
  expect(entry.sealed.data).toBeTruthy();
  for (const field of ['seed', 'token', 'ml_kem_seed', 'x25519_secret']) expect(entry).not.toHaveProperty(field);

  await page.goto(link);
  await page.getByLabel('Secret', { exact: true }).fill('sealed at rest');
  await page.getByRole('button', { name: 'Encrypt and send' }).click();
  await expect(page.getByRole('heading', { name: 'Sent' })).toBeVisible();
  await page.goto('/request');
  await page.getByRole('link', { name: 'Read reply' }).click();
  await page.getByRole('button', { name: 'Decrypt reply' }).click();
  await expect(page.getByTestId('secret-text')).toHaveText('sealed at rest');
  const [after] = JSON.parse(await stored());
  expect(after.collected).toBe(true);
  expect(after).not.toHaveProperty('sealed');
});

test('requests saved in plaintext by an older version are sealed and the plaintext removed', async ({ page }) => {
  await page.goto('/');
  await page.evaluate(() =>
    localStorage.setItem(
      'quantum-share.requests',
      JSON.stringify([
        {
          server: location.origin,
          id: 'legacy-request',
          token: 'dG9rZW4',
          public_key: 'cGs',
          ml_kem_seed: 'c2VlZA',
          x25519_secret: 'eA',
          expires_at: 1,
          created_at: 1,
        },
      ]),
    ),
  );
  await page.goto('/request');
  await expect(page.getByTestId('request-row')).toContainText('Expired');
  const after = await page.evaluate(() => ({
    legacy: localStorage.getItem('quantum-share.requests'),
    sealed: localStorage.getItem('quantum-share.requests.v2') ?? '',
  }));
  expect(after.legacy).toBeNull();
  expect(after.sealed).not.toContain('c2VlZA');
  expect(JSON.parse(after.sealed)[0].sealed.data).toBeTruthy();
});
