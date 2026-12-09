import path from 'node:path';
import { expect, test, type Page } from '@playwright/test';
import { createRequest, createText } from './helpers';

// Captures every screen for review. Run with SCREENSHOTS_DIR=/some/dir.
const dir = process.env.SCREENSHOTS_DIR;
test.skip(!dir, 'set SCREENSHOTS_DIR to capture screenshots');

function shooter(page: Page, project: string) {
  return async (name: string) => {
    await page.evaluate(() => document.fonts.ready);
    // Let the scene finish so the shot shows its final frame. Spinners loop forever, so skip those.
    await page.evaluate(() =>
      Promise.all(
        document
          .getAnimations()
          .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
          .map((a) => a.finished.catch(() => undefined)),
      ),
    );
    await page.screenshot({ path: path.join(dir!, `${project}-${name}.png`), fullPage: true });
  };
}

test('send flow screens', async ({ page }, info) => {
  const shot = shooter(page, info.project.name);
  await page.goto('/');
  await shot('01-create');

  await page.getByRole('button', { name: 'Encrypt and create link' }).click();
  await shot('02-create-validation');

  await page.getByLabel('Secret', { exact: true }).fill('postgres://app:Gx7#pQ2v@db.internal:5432/prod');
  await page.getByLabel('Require a passphrase').check();
  await page.getByLabel('Passphrase', { exact: true }).fill('correct horse');
  await shot('03-create-filled');

  await page.getByRole('button', { name: 'Encrypt and create link' }).click();
  await expect(page.getByRole('heading', { name: 'Your secret is encrypted' })).toBeVisible();
  const link = await page.getByTestId('secret-link').innerText();
  await shot('04-result');
  await page.getByRole('button', { name: 'Send link and key separately' }).click();
  await shot('05-result-separate');

  await page.goto(link);
  await expect(page.getByRole('heading', { name: 'Someone sent you a secret' })).toBeVisible();
  await shot('06-reveal');
  await page.getByLabel('Passphrase', { exact: true }).fill('wrong');
  await page.getByRole('button', { name: 'Show secret' }).click();
  await expect(page.getByText('That passphrase or key is wrong.')).toBeVisible();
  await shot('07-reveal-wrong-passphrase');
  await page.getByLabel('Passphrase', { exact: true }).fill('correct horse');
  await page.getByRole('button', { name: 'Show secret' }).click();
  await expect(page.getByTestId('secret-text')).toBeVisible();
  await shot('08-secret');

  await page.reload();
  await expect(page.getByRole('heading', { name: 'This secret is no longer here' })).toBeVisible();
  await shot('09-gone');

  await createText(page, 'separate key');
  await page.getByRole('button', { name: 'Send link and key separately' }).click();
  await page.goto(await page.getByTestId('short-link').innerText());
  await shot('10-enter-key');
});

test('upload screens', async ({ page }, info) => {
  const shot = shooter(page, info.project.name);
  await page.goto('/upload');
  await shot('11-upload');
  await page.getByLabel('Drop a file here or choose one').setInputFiles({
    name: 'service-account.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({ type: 'service_account', key: 'x'.repeat(2400) })),
  });
  await shot('12-upload-selected');
  await page.getByRole('button', { name: 'Encrypt file and create link' }).click();
  await expect(page.getByRole('heading', { name: 'Your file is encrypted' })).toBeVisible();
  await shot('13-upload-result');
  await page.goto(await page.getByTestId('secret-link').innerText());
  await shot('14-file-reveal');
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Decrypt and download' }).click();
  await download;
  await shot('15-file-opened');
});

test('request screens', async ({ page, browser }, info) => {
  const shot = shooter(page, info.project.name);
  await page.goto('/request');
  await shot('16-request');
  await page.getByText('How is this different from sending a link?').click();
  await shot('17-request-explained');
  const link = await createRequest(page);
  await shot('18-request-created');

  const sender = await browser.newContext({ ...info.project.use, baseURL: info.project.use.baseURL } as never);
  const sp = await sender.newPage();
  const senderShot = shooter(sp, info.project.name);
  await sp.goto(link);
  await expect(sp.getByTestId('fingerprint-match')).toBeVisible();
  await senderShot('19-reply');
  await sp.goto(link.replace(/#.*$/, '#0000000000000000'));
  await expect(sp.getByTestId('fingerprint-mismatch')).toBeVisible();
  await senderShot('20-reply-tampered');
  await sp.goto(link);
  await sp.getByLabel('Secret', { exact: true }).fill('AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY');
  await sp.getByRole('button', { name: 'Encrypt and send' }).click();
  await expect(sp.getByRole('heading', { name: 'Sent' })).toBeVisible();
  await senderShot('21-reply-sent');
  await sp.goto(link);
  await expect(sp.getByRole('heading', { name: 'This request link no longer works' })).toBeVisible();
  await senderShot('22-request-gone');
  await sender.close();

  await page.getByRole('button', { name: 'Create another request' }).click();
  await page.reload();
  await expect(page.getByTestId('request-row').first()).toContainText('Reply ready');
  await shot('23-requests-list');
  await page.getByRole('link', { name: 'Read reply' }).click();
  await shot('24-read-reply');
  await page.getByRole('button', { name: 'Decrypt reply' }).click();
  await expect(page.getByTestId('secret-text')).toBeVisible();
  await shot('25-reply-decrypted');
});

test('static screens', async ({ page }, info) => {
  const shot = shooter(page, info.project.name);
  await page.goto('/how-it-works');
  await shot('26-how-it-works');
  await page.goto('/nothing-here');
  await shot('27-not-found');
});
