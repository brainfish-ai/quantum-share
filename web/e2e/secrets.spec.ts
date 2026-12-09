import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { asksForKey, auth, createText, gone, openText, secretId } from './helpers';

test('text secret opens once, then is gone', async ({ page, request }) => {
  const secret = `db password: ${crypto.randomUUID()}`;
  const link = await createText(page, secret);
  expect(link).toMatch(/\/s\/[A-Za-z0-9_-]+#[A-Za-z0-9_-]+$/);
  await expect(page.getByText("Opens once, so don't open it yourself")).toBeVisible();

  expect(await openText(page, link)).toBe(secret);
  await expect(page.getByText('Deleted from the server')).toBeVisible();
  // The key is taken out of the address bar and history as soon as the page reads it.
  expect(new URL(page.url()).hash).toBe('');

  // A reload has no key left to use.
  await page.reload();
  await asksForKey(page);
  await page.goto(link);
  await gone(page);
  expect((await request.get(`/api/secrets/${secretId(link)}`, { headers: auth(link) })).status()).toBe(404);
});

test('no CSP violations or page errors during a full flow', async ({ page }) => {
  const problems: string[] = [];
  page.on('pageerror', (e) => problems.push(`pageerror: ${e.message}`));
  page.on('console', (m) => m.type() === 'error' && problems.push(`console: ${m.text()}`));
  await page.addInitScript(() =>
    document.addEventListener('securitypolicyviolation', (e) =>
      console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`),
    ),
  );
  const response = await page.goto('/');
  const csp = response?.headers()['content-security-policy'];
  test.skip(!csp, 'the dev server sends no CSP; run against vite preview or nginx');
  expect(csp).toContain("script-src 'self' 'wasm-unsafe-eval'");

  const link = await createText(page, 'under CSP', { passphrase: 'pw' });
  expect(await openText(page, link, 'pw')).toBe('under CSP');
  expect(problems).toEqual([]);
});

test('copy button puts the full link on the clipboard', async ({ page, context, browserName }) => {
  test.skip(browserName !== 'chromium');
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const link = await createText(page, 'clipboard check');
  await page.getByRole('button', { name: 'Copy link' }).click();
  await expect(page.getByRole('button', { name: 'Copy link' })).toContainText('Copied');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(link);
});

test('link and key sent separately; a wrong key can be retried', async ({ page }) => {
  await createText(page, 'split delivery');
  await page.getByRole('button', { name: 'Send link and key separately' }).click();
  const short = await page.getByTestId('short-link').innerText();
  const key = await page.getByTestId('decryption-key').innerText();
  expect(short).not.toContain('#');

  await page.goto(short);
  const keyField = page.getByLabel('Decryption key');
  await keyField.fill('not a key');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText("That isn't a decryption key.")).toBeVisible();

  // A wrong key derives a token the server doesn't know, so the secret is still there after.
  await keyField.fill(key.slice(0, -4) + 'AAAA');
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByText('Nothing matches this link and key.')).toBeVisible();
  await expect(keyField).toHaveAttribute('aria-invalid', 'true');

  await keyField.fill(key);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('button', { name: 'Show secret' }).click();
  await expect(page.getByTestId('secret-text')).toHaveText('split delivery');
});

test('passphrase is required and checked', async ({ page }) => {
  const link = await createText(page, 'behind a passphrase', { passphrase: 'correct horse' });
  await expect(page.getByText('Passphrase required')).toBeVisible();
  await expect(page.getByText('Send the passphrase separately')).toBeVisible();

  await page.goto(link);
  await page.getByRole('button', { name: 'Show secret' }).click();
  await expect(page.getByText('Enter the passphrase you were given.')).toBeVisible();

  await page.getByLabel('Passphrase', { exact: true }).fill('wrong horse');
  await page.getByRole('button', { name: 'Show secret' }).click();
  await expect(page.getByText('That passphrase is wrong.')).toBeVisible();

  await page.getByLabel('Passphrase', { exact: true }).fill('correct horse');
  await page.getByRole('button', { name: 'Show secret' }).click();
  await expect(page.getByTestId('secret-text')).toHaveText('behind a passphrase');
});

test('multi-view secret with 1 week expiry', async ({ page, request }) => {
  const link = await createText(page, 'read me twice', { keep: true, expiry: '1 week' });
  await expect(page.getByText('Can be opened until then')).toBeVisible();

  const status = await (await request.get(`/api/secrets/${secretId(link)}`, { headers: auth(link) })).json();
  const ttl = status.expires_at - Date.now() / 1000;
  expect(ttl).toBeGreaterThan(604_800 - 120);
  expect(ttl).toBeLessThanOrEqual(604_800 + 5);
  expect(status.one_time).toBe(false);

  expect(await openText(page, link)).toBe('read me twice');
  await expect(page.getByText('This secret can be opened again until')).toBeVisible();
  expect(await openText(page, link)).toBe('read me twice');
});

test('expiry choice reaches the server', async ({ page, request }) => {
  for (const [label, seconds] of [
    ['1 hour', 3600],
    ['1 day', 86_400],
  ] as const) {
    const link = await createText(page, `expires in ${label}`, { expiry: label });
    const status = await (await request.get(`/api/secrets/${secretId(link)}`, { headers: auth(link) })).json();
    expect(Math.round((status.expires_at - Date.now() / 1000) / 60)).toBe(seconds / 60);
  }
});

test('file upload with drag-free picker, download on open', async ({ page }, info) => {
  const bytes = Buffer.from(Array.from({ length: 70_000 }, (_, i) => (i * 31) % 256));
  await page.goto('/upload');
  await expect(page.getByRole('heading', { name: 'Send a file' })).toBeVisible();
  await page.getByLabel('Drop a file here or choose one').setInputFiles({
    name: 'quarterly report.bin',
    mimeType: 'application/octet-stream',
    buffer: bytes,
  });
  await expect(page.getByTestId('selected-file')).toHaveText('quarterly report.bin');
  await page.getByRole('button', { name: 'Encrypt file and create link' }).click();
  await expect(page.getByRole('heading', { name: 'Your file is encrypted' })).toBeVisible();
  const link = await page.getByTestId('secret-link').innerText();

  await page.goto(link);
  await expect(page.getByRole('heading', { name: 'Someone sent you a file' })).toBeVisible();
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Decrypt and download' }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe('quarterly report.bin');
  const saved = info.outputPath('download.bin');
  await download.saveAs(saved);
  expect(Buffer.compare(await readFile(saved), bytes)).toBe(0);
  await expect(page.getByTestId('file-name')).toHaveText('quarterly report.bin');

  await page.goto(link);
  await gone(page);
});

test('drag and drop a file onto the drop zone', async ({ page }) => {
  await page.goto('/upload');
  const dataTransfer = await page.evaluateHandle(() => {
    const dt = new DataTransfer();
    dt.items.add(new File(['dropped contents'], 'dropped.txt', { type: 'text/plain' }));
    return dt;
  });
  const zone = page.locator('label', { hasText: 'Drop a file here or choose one' });
  await zone.dispatchEvent('dragover', { dataTransfer });
  await zone.dispatchEvent('drop', { dataTransfer });
  await expect(page.getByTestId('selected-file')).toHaveText('dropped.txt');
});

test('files over 10 MB are refused before upload', async ({ page }) => {
  await page.goto('/upload');
  await page.getByLabel('Drop a file here or choose one').setInputFiles({
    name: 'big.bin',
    mimeType: 'application/octet-stream',
    buffer: Buffer.alloc(10 * 1024 * 1024 + 1),
  });
  await expect(page.getByText('Files can be up to 10 MB.')).toBeVisible();
});

test('form validation', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('button', { name: 'Encrypt and create link' }).click();
  await expect(page.getByText('Enter the text you want to share.')).toBeVisible();
  await expect(page.getByLabel('Secret', { exact: true })).toHaveAttribute('aria-invalid', 'true');

  await page.getByLabel('Secret', { exact: true }).fill('x');
  await page.getByLabel('Require a passphrase').check();
  await page.getByRole('button', { name: 'Encrypt and create link' }).click();
  await expect(page.getByText('Enter a passphrase, or untick the option above.')).toBeVisible();
});

test('Ctrl+Enter encrypts from the textarea', async ({ page }) => {
  await page.goto('/');
  await page.getByLabel('Secret', { exact: true }).fill('keyboard only');
  await page.getByLabel('Secret', { exact: true }).press('Control+Enter');
  await expect(page.getByRole('heading', { name: 'Your secret is encrypted' })).toBeVisible();
});

test('error states: unknown secret, unknown page, server unreachable', async ({ page }) => {
  await page.goto('/s/AAAAAAAAAAAAAAAAAAAAAA#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA');
  await gone(page);
  await expect(page.getByText('It was already opened.')).toBeVisible();

  await page.goto('/no/such/page');
  await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible();

  await page.route('**/api/secrets', (route) => route.abort());
  await page.goto('/');
  await page.getByLabel('Secret', { exact: true }).fill('offline');
  await page.getByRole('button', { name: 'Encrypt and create link' }).click();
  await expect(page.getByRole('alert')).toContainText('Could not reach the server');
});
