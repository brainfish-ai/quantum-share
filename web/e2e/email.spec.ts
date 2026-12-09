import { randomUUID } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';
import { auth, createText, openText, otherBrowser } from './helpers';

// Set when the server under test sends email to e2e/mock-resend.mjs.
const mock = process.env.MOCK_RESEND_URL;

interface Sent {
  from: string;
  to: string[];
  subject: string;
  html: string;
  text: string;
}

async function inbox(address: string, count = 1): Promise<Sent[]> {
  let found: Sent[] = [];
  await expect
    .poll(async () => {
      const all: Sent[] = await (await fetch(mock!)).json();
      found = all.filter((m) => m.to.includes(address));
      return found.length;
    })
    .toBe(count);
  return found;
}

const address = () => `qs-${randomUUID().slice(0, 8)}@example.com`;
const linkIn = (text: string) => text.match(/https?:\/\/\S+\/s\/\S+/)?.[0] ?? '';

async function emailForm(page: Page) {
  await page.getByRole('button', { name: 'Email the link' }).click();
  return page.locator('#email-link');
}

test.describe('email @desktop-only', () => {
  test.skip(!mock, 'set MOCK_RESEND_URL to the mock Resend server');

  test('the emailed link has no key, and the key opens it', async ({ page, browser }, info) => {
    const fullLink = await createText(page, 'emailed without its key');
    const key = fullLink.split('#')[1];
    const to = address();

    const form = await emailForm(page);
    await expect(form.getByLabel('Put the key in the email too')).not.toBeChecked();
    await form.getByLabel("Recipient's email").fill(to);
    await form.getByRole('button', { name: 'Send email' }).click();
    await expect(form.getByText(`Sent to ${to}`)).toBeVisible();
    await expect(form.getByText('Now send them the key.')).toBeVisible();
    await expect(form.getByTestId('email-key')).toHaveText(key);
    await expect(page.getByTestId('scene')).toHaveAttribute('data-state', 'emailed');

    const [mail] = await inbox(to);
    expect(mail.from).toBe('Quantum Share <noreply@share.brainfish.ai>');
    expect(mail.subject).toBe('Someone sent you a secret');
    expect(mail.text).toContain("This link has no key, so it can't open the secret by itself.");
    expect(mail.text).not.toContain(key);
    expect(mail.html).not.toContain(key);
    const emailed = linkIn(mail.text);
    expect(emailed).toBe(fullLink.split('#')[0]);

    const recipient = await otherBrowser(browser, info);
    await recipient.page.goto(emailed);
    await recipient.page.getByLabel('Decryption key').fill(key);
    await recipient.page.getByRole('button', { name: 'Continue' }).click();
    await recipient.page.getByRole('button', { name: 'Show secret' }).click();
    await expect(recipient.page.getByTestId('secret-text')).toHaveText('emailed without its key');
    await recipient.context.close();
  });

  test('putting the key in the email needs an explicit choice and shows a warning', async ({ page, browser }, info) => {
    const fullLink = await createText(page, 'emailed with its key');
    const to = address();

    const form = await emailForm(page);
    await expect(form.getByText('Anyone who can read this email can open the secret')).toHaveCount(0);
    await form.getByLabel('Put the key in the email too').check();
    await expect(form.getByText('Anyone who can read this email can open the secret')).toBeVisible();
    await form.getByLabel("Recipient's email").fill(to);
    await form.getByRole('button', { name: 'Send email' }).click();
    await expect(form.getByText("The email has the full link. We don't keep the address.")).toBeVisible();

    const [mail] = await inbox(to);
    expect(mail.text).not.toContain('This link has no key');
    expect(linkIn(mail.text)).toBe(fullLink);

    const recipient = await otherBrowser(browser, info);
    expect(await openText(recipient.page, linkIn(mail.text))).toBe('emailed with its key');
    await recipient.context.close();
  });

  test('bad addresses are refused, and a secret can be emailed 3 times', async ({ page, request }) => {
    const link = await createText(page, 'limited', { keep: true });
    const id = new URL(link).pathname.split('/').pop();

    const form = await emailForm(page);
    await form.getByLabel("Recipient's email").fill('a@example.com, b@example.com');
    await form.getByRole('button', { name: 'Send email' }).click();
    await expect(form.getByText('Enter one email address')).toBeVisible();

    const headers = auth(link);
    const bad = await request.post(`/api/secrets/${id}/email`, { data: { to: 'Name <a@example.com>' }, headers });
    expect(bad.status()).toBe(400);
    const to = address();
    // Only someone holding the link can have it emailed.
    expect((await request.post(`/api/secrets/${id}/email`, { data: { to } })).status()).toBe(404);
    for (let i = 0; i < 3; i++) {
      expect((await request.post(`/api/secrets/${id}/email`, { data: { to }, headers })).status()).toBe(202);
    }
    const fourth = await request.post(`/api/secrets/${id}/email`, { data: { to }, headers });
    expect(fourth.status()).toBe(429);
    await inbox(to, 3);
  });

  test('a request emails the requester when the reply arrives, without the reply', async ({ page, browser }, info) => {
    const to = address();
    await page.goto('/request');
    await page.getByLabel('Email me when someone replies').check();
    await page.getByLabel('Your email').fill(to);
    await page.getByRole('button', { name: 'Create request link' }).click();
    const link = await page.getByTestId('request-link').innerText();

    const sender = await otherBrowser(browser, info);
    await sender.page.goto(link);
    await sender.page.getByLabel('Secret', { exact: true }).fill('reply that stays out of email');
    await sender.page.getByRole('button', { name: 'Encrypt and send' }).click();
    await expect(sender.page.getByRole('heading', { name: 'Sent' })).toBeVisible();
    await sender.context.close();

    const [mail] = await inbox(to);
    expect(mail.subject).toBe('Someone replied to your request');
    expect(mail.text).toMatch(/\/request\b/);
    expect(mail.text).not.toContain('reply that stays out of email');

    await page.goto('/request');
    await page.getByRole('link', { name: 'Read reply' }).click();
    await page.getByRole('button', { name: 'Decrypt reply' }).click();
    await expect(page.getByTestId('secret-text')).toHaveText('reply that stays out of email');
  });
});
