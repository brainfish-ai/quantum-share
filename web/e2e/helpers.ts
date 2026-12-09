import { expect, type Browser, type Page, type TestInfo } from '@playwright/test';

export type Expiry = '1 hour' | '1 day' | '1 week';

export async function createText(
  page: Page,
  text: string,
  opts: { passphrase?: string; keep?: boolean; expiry?: Expiry } = {},
): Promise<string> {
  await page.goto('/');
  await page.getByLabel('Secret', { exact: true }).fill(text);
  await chooseOptions(page, opts);
  await page.getByRole('button', { name: 'Encrypt and create link' }).click();
  await expect(page.getByRole('heading', { name: 'Your secret is encrypted' })).toBeVisible();
  return page.getByTestId('secret-link').inputValue();
}

export async function chooseOptions(page: Page, opts: { passphrase?: string; keep?: boolean; expiry?: Expiry }) {
  if (opts.expiry) await page.locator('label', { hasText: opts.expiry }).click();
  if (opts.keep) await page.getByLabel("Delete after it's opened once").uncheck();
  if (opts.passphrase) {
    await page.getByLabel('Require a passphrase').check();
    await page.getByLabel('Passphrase', { exact: true }).fill(opts.passphrase);
  }
}

export async function openText(page: Page, link: string, passphrase?: string): Promise<string> {
  await page.goto(link);
  await expect(page.getByRole('heading', { name: 'Someone sent you a secret' })).toBeVisible();
  if (passphrase) await page.getByLabel('Passphrase', { exact: true }).fill(passphrase);
  await page.getByRole('button', { name: 'Show secret' }).click();
  await expect(page.getByRole('heading', { name: 'Your secret' })).toBeVisible();
  return (await page.getByTestId('secret-text').textContent()) ?? '';
}

export async function createRequest(page: Page): Promise<string> {
  await page.goto('/request');
  await page.getByRole('button', { name: 'Create request link' }).click();
  await expect(page.getByRole('heading', { name: 'Your request link is ready' })).toBeVisible();
  return page.getByTestId('request-link').inputValue();
}

/** A second, separate browser profile with the same device settings as the current project. */
export async function otherBrowser(browser: Browser, info: TestInfo) {
  const { viewport, userAgent, deviceScaleFactor, isMobile, hasTouch, baseURL } = info.project.use;
  const context = await browser.newContext({ viewport, userAgent, deviceScaleFactor, isMobile, hasTouch, baseURL });
  return { context, page: await context.newPage() };
}

export function secretId(link: string): string {
  return new URL(link).pathname.split('/').pop()!;
}

export const gone = (page: Page) => expect(page.getByRole('heading', { name: 'This secret is no longer here' })).toBeVisible();
