import { expect, test, type APIRequestContext } from '@playwright/test';
import { createHmac, randomBytes } from 'crypto';

// The bare /qshare reply: one line and one button that only opens Quantum Share. A secret link is
// never posted to Slack. Runs against a server with the mock Slack (web/e2e/mock-slack.mjs).
const SIGNING_SECRET = 'test_signing_secret_32chars_long';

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

async function qshare(request: APIRequestContext, team: string, channel: string, text = '', path = '/slack/commands') {
  const body = new URLSearchParams({
    team_id: team,
    team_domain: 'test',
    channel_id: channel,
    channel_name: 'somewhere',
    user_id: `U${team}`,
    user_name: 'ajain',
    command: '/qshare',
    text,
    response_url: `https://hooks.slack.com/commands/${team}/1/x`,
    trigger_id: 't',
  }).toString();
  const res = await request.post(path, { data: body, headers: { 'Content-Type': 'application/x-www-form-urlencoded', ...sign(body) } });
  expect(res.status()).toBe(200);
  return res.json();
}

const newTeam = () => `T${randomBytes(5).toString('hex').toUpperCase()}`;

test.describe('Simple /qshare', () => {
  test('bare /qshare is one line and one button that only opens Quantum Share, on /slack/commands and the old /slack/command', async ({ request, baseURL }) => {
    const team = newTeam();
    await install(request, team);
    for (const path of ['/slack/commands', '/slack/command']) {
      const reply = await qshare(request, team, 'C1GENERAL', '', path);
      expect(reply.response_type).toBe('ephemeral');
      expect(reply.text).toBe('Share a secret securely');
      expect(reply.blocks.map((b: any) => b.type)).toEqual(['section', 'actions', 'context']);
      expect(reply.blocks[1].elements).toHaveLength(1);
      const [button] = reply.blocks[1].elements;
      expect(button.text.text).toBe('Open Quantum Share');
      expect(button.style).toBe('primary');
      // The site's address and nothing else: no token, no query, nothing from the conversation.
      const url = new URL(button.url);
      expect(url.origin).toBe(new URL(baseURL!).origin);
      expect(url.pathname).toBe('/');
      expect(url.search).toBe('');
      expect(url.hash).toBe('');
      expect(reply.blocks[2].elements[0].text).toBe('Tip: `/qshare @user` to request a secret from someone.');
      const all = JSON.stringify(reply).toLowerCase();
      for (const gone of ['transit', 'warning', 'how would you like', 'share a link', 'hooks', 'slack_context', team.toLowerCase(), 'c1general']) {
        expect(all).not.toContain(gone);
      }
    }
  });

  test('#channel and secret-like text get the same token-free button', async ({ request }) => {
    const team = newTeam();
    await install(request, team);
    const bare = await qshare(request, team, 'C1');
    expect(await qshare(request, team, 'C1', '<#C2|general>')).toEqual(bare);
    const warned = await qshare(request, team, 'C1', 'my password is hunter2');
    expect(warned.text).toContain("Don't paste secrets");
    expect(warned.blocks[1].elements[0].url).toBe(bare.blocks[1].elements[0].url);
  });

  test('help says a secret link is never posted to Slack', async ({ request }) => {
    const team = newTeam();
    await install(request, team);
    const reply = await qshare(request, team, 'C1', 'help');
    expect(reply.text).toContain('`/qshare @user`');
    expect(reply.text).toContain('never posts a secret link to Slack');
    expect(reply.text).not.toContain('passes through Slack and our server');
  });

  test('a workspace added without our install is told how to fix it', async ({ request }) => {
    const reply = await qshare(request, newTeam(), 'C1');
    expect(reply.text).toMatch(/^Quantum Share isn't connected to this workspace yet\. Ask an admin to add it from https?:\/\/[^ ]+\/slack\/install\.$/);
    expect(reply.blocks).toBeUndefined();
  });

  test('there is no endpoint that posts a link to Slack', async ({ request }) => {
    for (const path of ['/slack/post', '/slack/verify']) {
      const res = await request.post(path, { data: { token: 'x', link: 'https://example.com/s/abc#key' } });
      expect([404, 405], path).toContain(res.status());
    }
  });

  test('the share page has no Slack buttons, even when opened the old way', async ({ page }) => {
    await page.goto('/?slack_context=anything');
    await page.getByLabel('Secret', { exact: true }).fill('keep this out of slack');
    await page.getByRole('button', { name: /Encrypt and create link/ }).click();
    await expect(page.getByTestId('secret-link')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Copy link' })).toBeVisible();
    for (const name of [/Post to channel/, /Send DM/, /Post to Slack/, /Send via Slack/]) {
      await expect(page.getByRole('button', { name })).toHaveCount(0);
    }
    await expect(page.getByText(/From Slack/)).toHaveCount(0);
  });
});
