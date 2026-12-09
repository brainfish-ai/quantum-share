import { createHash, hkdfSync, randomBytes } from 'node:crypto';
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
  return page.getByTestId('secret-link').innerText();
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
  return page.getByTestId('request-link').innerText();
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

/** Asks for the key, as a link without one does. */
export const asksForKey = (page: Page) => expect(page.getByLabel('Decryption key')).toBeVisible();

const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');

/** The retrieval token for a link, derived as the app does: HKDF-SHA3-256 over the link key. */
export function tokenFor(link: string): string {
  const key = Buffer.from(new URL(link).hash.slice(1), 'base64url');
  return b64u(new Uint8Array(hkdfSync('sha3-256', key, Buffer.alloc(0), 'quantum-share/v2/retrieval-token', 32)));
}

export function tokenHash(token: string): string {
  return b64u(createHash('sha3-256').update('quantum-share/v2/token-hash').update(Buffer.from(token, 'base64url')).digest());
}

export const auth = (link: string) => ({ authorization: `Bearer ${tokenFor(link)}` });

/** A v2 upload with junk ciphertext, for API tests: the server never decrypts. */
export function rawSecret(extra: Record<string, unknown> = {}) {
  const id = b64u(randomBytes(16));
  const link = `http://x/s/${id}#${b64u(randomBytes(32))}`;
  const body = {
    id,
    retrieval_token_hash: tokenHash(tokenFor(link)),
    encrypted_data: { mode: 'classic', v: 2, ciphertext: 'Y3Q', nonce: 'bm9uY2U', algorithm: 'xchacha20-poly1305' },
    expiration: 3600,
    one_time: true,
    is_file: false,
    ...extra,
  };
  return { id, link, body, headers: auth(link) };
}

/** The reply token for a request link: HKDF-SHA3-256 over the fingerprint's 20 raw bytes. */
export function replyToken(link: string): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let bits = 0;
  let value = 0;
  const raw: number[] = [];
  for (const c of new URL(link).hash.slice(1)) {
    value = ((value << 5) | alphabet.indexOf(c)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      raw.push((value >> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return b64u(new Uint8Array(hkdfSync('sha3-256', Buffer.from(raw), Buffer.alloc(0), 'quantum-share/v2/reply-token', 32)));
}
