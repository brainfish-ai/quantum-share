import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { createText, openText } from './helpers';

test.describe('revealed secret auto-clear', () => {
  test('shows a countdown and Clear now wipes a text secret', async ({ page }) => {
    await page.clock.install();
    const secret = `clear-me-${crypto.randomUUID()}`;
    const link = await createText(page, secret);
    expect(await openText(page, link)).toBe(secret);

    const countdown = page.getByTestId('clear-countdown');
    await expect(countdown).toHaveText('Clears in 10:00');
    await expect(page.getByTestId('clear-now')).toBeVisible();

    await page.clock.fastForward(60_000);
    await expect(countdown).toHaveText('Clears in 9:00');

    await page.getByTestId('clear-now').click();
    await expect(page.getByRole('heading', { name: 'Cleared from this tab' })).toBeVisible();
    await expect(page.getByTestId('cleared-message')).toBeVisible();
    await expect(page.getByText("It's already deleted from the server")).toBeVisible();
    await expect(page.getByTestId('secret-text')).toHaveCount(0);
    expect(new URL(page.url()).hash).toBe('');
  });

  test('auto-clears a text secret after 10 minutes', async ({ page }) => {
    await page.clock.install();
    const link = await createText(page, 'auto clear text');
    expect(await openText(page, link)).toBe('auto clear text');
    await expect(page.getByTestId('secret-text')).toHaveText('auto clear text');
    await expect(page.getByTestId('clear-countdown')).toHaveText('Clears in 10:00');

    await page.clock.fastForward(10 * 60 * 1000);
    await expect(page.getByRole('heading', { name: 'Cleared from this tab' })).toBeVisible();
    await expect(page.getByTestId('secret-text')).toHaveCount(0);
    expect(new URL(page.url()).hash).toBe('');
  });

  test('auto-clears when a backgrounded tab becomes visible after the deadline', async ({ page }) => {
    await page.clock.install();
    const link = await createText(page, 'visibility clear');
    expect(await openText(page, link)).toBe('visibility clear');

    await page.evaluate(() => {
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
      document.dispatchEvent(new Event('visibilitychange'));
    });

    await page.clock.fastForward(10 * 60 * 1000);
    // Interval ticks may be throttled while "hidden"; becoming visible must clear immediately.
    await page.evaluate(() => {
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
      document.dispatchEvent(new Event('visibilitychange'));
    });

    await expect(page.getByRole('heading', { name: 'Cleared from this tab' })).toBeVisible();
    await expect(page.getByTestId('secret-text')).toHaveCount(0);
  });

  test('shows countdown and Clear now for a file secret', async ({ page }, info) => {
    await page.clock.install();
    const bytes = Buffer.from('file-clear-contents');
    await page.goto('/upload');
    await page.getByLabel('Drop a file here or choose one').setInputFiles({
      name: 'notes.txt',
      mimeType: 'text/plain',
      buffer: bytes,
    });
    await page.getByRole('button', { name: 'Encrypt file and create link' }).click();
    await expect(page.getByRole('heading', { name: 'Your file is encrypted' })).toBeVisible();
    const link = await page.getByTestId('secret-link').innerText();

    await page.goto(link);
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Decrypt and download' }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toBe('notes.txt');
    const saved = info.outputPath('notes.txt');
    await download.saveAs(saved);
    expect(Buffer.compare(await readFile(saved), bytes)).toBe(0);

    await expect(page.getByTestId('file-name')).toHaveText('notes.txt');
    await expect(page.getByTestId('clear-countdown')).toHaveText('Clears in 10:00');

    await page.getByTestId('clear-now').click();
    await expect(page.getByRole('heading', { name: 'Cleared from this tab' })).toBeVisible();
    await expect(page.getByTestId('file-name')).toHaveCount(0);
  });

  test('auto-clears a file secret after 10 minutes', async ({ page }) => {
    await page.clock.install();
    await page.goto('/upload');
    await page.getByLabel('Drop a file here or choose one').setInputFiles({
      name: 'later.bin',
      mimeType: 'application/octet-stream',
      buffer: Buffer.from([1, 2, 3, 4]),
    });
    await page.getByRole('button', { name: 'Encrypt file and create link' }).click();
    const link = await page.getByTestId('secret-link').innerText();

    await page.goto(link);
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Decrypt and download' }).click();
    await downloadPromise;
    await expect(page.getByTestId('file-name')).toHaveText('later.bin');

    await page.clock.fastForward(10 * 60 * 1000);
    await expect(page.getByRole('heading', { name: 'Cleared from this tab' })).toBeVisible();
    await expect(page.getByTestId('file-name')).toHaveCount(0);
  });

  test('multi-view secret clear omits the one-time server reminder', async ({ page }) => {
    await page.clock.install();
    const link = await createText(page, 'keep available', { keep: true });
    expect(await openText(page, link)).toBe('keep available');
    await page.getByTestId('clear-now').click();
    await expect(page.getByRole('heading', { name: 'Cleared from this tab' })).toBeVisible();
    await expect(page.getByText("It's already deleted from the server")).toHaveCount(0);
    await expect(page.getByTestId('cleared-message')).toBeVisible();
  });
});
