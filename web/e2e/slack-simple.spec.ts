import { expect, test, type APIRequestContext } from '@playwright/test';
import { createHmac, randomBytes } from 'crypto';

// The bare /qshare reply, posting the link back where the command ran, and the messages the
// share page shows when a post fails. Runs against a server with the mock Slack (web/e2e/mock-slack.mjs).
const SIGNING_SECRET = 'test_signing_secret_32chars_long';
const MOCK = 'http://127.0.0.1:4011';

function sign(body: string) {
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const signature = `v0=${createHmac('sha256', SIGNING_SECRET).update(`v0:${timestamp}:${body}`).digest('hex')}`;
  return { 'X-Slack-Request-Timestamp': timestamp, 'X-Slack-Signature': signature };
}

/** Installs a workspace of this test's own through our OAuth (the mock takes code=team:<id>). */
async function install(request: APIRequestContext, team: string) {
  const html = await (await request.get('/slack/install')).text();
  const href = html.match(/href="([^"]+client_id=test_client_id[^"]+)"/)![1].replace(/&amp;/g, '&');
  const state = new URL(href).searchParams.get('state')!;
  const res = await request.get(`/slack/oauth/callback?code=team:${team}&state=${state}`);
  expect(res.ok()).toBe(true);
}

async function qshare(request: APIRequestContext, team: string, channel: string, text = '', path = '/slack/commands', responseId = '') {
  const body = new URLSearchParams({
    team_id: team,
    team_domain: 'test',
    channel_id: channel,
    channel_name: 'somewhere',
    user_id: `U${team}`,
    user_name: 'ajain',
    command: '/qshare',
    text,
    response_url: `${MOCK}/response/${responseId || team}`,
    trigger_id: 't',
  }).toString();
  const res = await request.post(path, { data: body, headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...sign(body) } });
  expect(res.status()).toBe(200);
  return res.json();
}

function openUrl(reply: any): string {
  const buttons = reply.blocks.filter((b: any) => b.type === 'actions').flatMap((b: any) => b.elements);
  expect(buttons).toHaveLength(1);
  return buttons[0].url;
}

async function createSecret(page: import('@playwright/test').Page, url: string, secret: string) {
  const u = new URL(url);
  await page.goto(`${u.pathname}${u.search}`);
  await page.getByLabel('Secret', { exact: true }).fill(secret);
  await page.getByRole('button', { name: /Encrypt and create link/ }).click();
}

const newTeam = () => `T${randomBytes(5).toString('hex').toUpperCase()}`;

test.describe('Simple /qshare', () => {
  test('bare /qshare is one line and one button, on /slack/commands and the old /slack/command', async ({ request }) => {
    const team = newTeam();
    await install(request, team);
    for (const path of ['/slack/commands', '/slack/command']) {
      const reply = await qshare(request, team, 'C1GENERAL', '', path);
      expect(reply.response_type).toBe('ephemeral');
      expect(reply.text).toBe('Share a secret securely');
      expect(reply.blocks.map((b: any) => b.type)).toEqual(['section', 'actions', 'context']);
      const [button] = reply.blocks[1].elements;
      expect(button.text.text).toBe('Open Quantum Share');
      expect(button.style).toBe('primary');
      expect(new URL(button.url).pathname).toBe('/');
      expect(new URL(button.url).searchParams.get('slack_context')).toBeTruthy();
      expect(reply.blocks[2].elements[0].text).toBe('Tip: `/qshare @user` to request a secret from someone.');
      const all = JSON.stringify(reply).toLowerCase();
      for (const gone of ['transit', 'warning', 'how would you like', 'share a link', 'hooks', '/response/']) expect(all).not.toContain(gone);
    }
  });

  test('help keeps the details', async ({ request }) => {
    const team = newTeam();
    await install(request, team);
    const reply = await qshare(request, team, 'C1', 'help');
    expect(reply.text).toContain('`/qshare @user`');
    expect(reply.text).toContain('passes through Slack and our server');
  });

  test('a workspace added without our install is told how to fix it', async ({ request }) => {
    const reply = await qshare(request, newTeam(), 'C1');
    expect(reply.text).toMatch(/^Quantum Share isn't connected to this workspace yet\. Ask an admin to add it from https?:\/\/[^ ]+\/slack\/install\.$/);
    expect(reply.blocks).toBeUndefined();
  });

  test('Send DM from a DM posts back into that DM through the command, not the bot', async ({ page, request }) => {
    const team = newTeam();
    await install(request, team);
    const reply = await qshare(request, team, `D${team}`);
    await createSecret(page, openUrl(reply), 'from a dm');
    await page.getByRole('button', { name: 'Or share a link instead' }).click();
    await page.getByRole('button', { name: 'Send DM' }).click();
    await expect(page.getByText('Posted to Slack')).toBeVisible({ timeout: 10_000 });
    await expect
      .poll(async () => ((await (await fetch(`${MOCK}/test/messages`)).json()) as any[]).filter((m) => m.channel === `response:${team}`))
      .toHaveLength(1);
    const [posted] = ((await (await fetch(`${MOCK}/test/messages`)).json()) as any[]).filter((m) => m.channel === `response:${team}`);
    expect(posted.response_type).toBe('in_channel');
    expect(posted.unfurl_links).toBe(false);
    expect(posted.text).toMatch(/\/s\/[^#]+#.+/);
  });

  test('Send via Slack on the Request page posts the request link', async ({ page, request }) => {
    const team = newTeam();
    await install(request, team);
    const reply = await qshare(request, team, `D${team}`);
    const u = new URL(openUrl(reply));
    await page.goto(`/request?${u.searchParams}`);
    await page.getByRole('button', { name: 'Create request link' }).click();
    await expect(page.getByRole('heading', { name: 'Your request link is ready' })).toBeVisible();
    await page.getByRole('button', { name: 'Send via Slack' }).click();
    await expect(page.getByText('Sent via Slack')).toBeVisible({ timeout: 10_000 });
    await expect
      .poll(async () => ((await (await fetch(`${MOCK}/test/messages`)).json()) as any[]).filter((m) => m.channel === `response:${team}`))
      .toHaveLength(1);
    const [posted] = ((await (await fetch(`${MOCK}/test/messages`)).json()) as any[]).filter((m) => m.channel === `response:${team}`);
    expect(posted.text).toMatch(/\/r\/[A-Za-z0-9_-]+#[a-z2-7]{32}$/);
  });

  test('not installed: the share page says how to fix it', async ({ page, request }) => {
    const team = newTeam();
    await install(request, team);
    const reply = await qshare(request, team, 'C1CHANNEL');
    // The workspace removes the app after the button was handed out.
    const event = JSON.stringify({ type: 'event_callback', team_id: team, event: { type: 'app_uninstalled' } });
    expect((await request.post('/slack/events', { data: event, headers: { 'Content-Type': 'application/json', ...sign(event) } })).ok()).toBe(true);
    await createSecret(page, openUrl(reply), 'not installed');
    await page.getByRole('button', { name: 'Post to channel' }).click();
    const alert = page.getByRole('alert').filter({ hasText: "Couldn't post to Slack" });
    await expect(alert).toContainText(
      "Quantum Share isn't connected to this workspace yet. Ask an admin to add it from share.brainfish.ai/slack/install.",
    );
  });

  test("Slack's own error is explained", async ({ page, request }) => {
    const team = newTeam();
    await install(request, team);
    // /qshare #channel names another channel, so the post goes through the bot, which isn't in it.
    const reply = await qshare(request, team, 'C1HERE', '<#CNOTIN1|secret-room>');
    await createSecret(page, openUrl(reply), 'not in channel');
    await page.getByRole('button', { name: 'Post to channel' }).click();
    await expect(page.getByRole('alert').filter({ hasText: "Couldn't post to Slack" })).toContainText(
      "Quantum Share can't post in this conversation. Invite @Quantum Share to it, or copy the link and paste it yourself. (Slack: not_in_channel)",
    );
  });
});
