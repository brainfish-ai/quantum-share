import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { createRequest, otherBrowser } from './helpers';

test('PQC request: reply from another browser, read once', async ({ page, browser }, info) => {
  const link = await createRequest(page);
  expect(link).toMatch(/\/r\/[A-Za-z0-9_-]+#[0-9a-f]{16}$/);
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

test('a changed fingerprint blocks sending', async ({ page }) => {
  const link = await createRequest(page);
  await page.goto(link.replace(/#.*$/, '#0000000000000000'));
  await expect(page.getByTestId('fingerprint-mismatch')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Encrypt and send' })).toBeDisabled();

  await page.goto(link.replace(/#.*$/, ''));
  await expect(page.getByTestId('fingerprint-missing')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Encrypt and send' })).toBeEnabled();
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
  await page.goto('/r/doesnotexist#0123456789abcdef');
  await expect(page.getByRole('heading', { name: 'This request link no longer works' })).toBeVisible();
});
