import { readdir, readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { createRequest, createText, openText } from './helpers';
import { McpClient, type Protocol } from './mcp-client';

const bin = process.env.QSHARE_BIN;

test.describe('MCP server @desktop-only', () => {
  test.skip(!bin, 'set QSHARE_BIN to the qshare binary');

  const clients: McpClient[] = [];
  const start = async (baseURL: string, dataDir: string, protocol?: Protocol) => {
    const client = await McpClient.start(bin!, baseURL, dataDir, protocol);
    clients.push(client);
    return client;
  };
  test.afterEach(async () => {
    for (const c of clients.splice(0)) expect(await c.close()).toBe(0);
  });

  for (const protocol of ['2026-07-28', '2025-11-25'] as const) {
    test(`share_secret then open_secret, which burns the link (${protocol})`, async ({ baseURL }, info) => {
      const mcp = await start(baseURL!, info.outputPath('data'), protocol);
      const tools = await mcp.tools();
      expect(tools.map((t) => t.name).sort()).toEqual([
        'collect_reply',
        'create_request',
        'list_requests',
        'open_secret',
        'reply_to_request',
        'share_secret',
      ]);

      const shared = await mcp.ok('share_secret', { text: `prod db password (${protocol})`, expiry: '1d' });
      expect(shared.link).toMatch(new RegExp(`^${baseURL}/s/[\\w-]{22}#[\\w-]{43}$`));
      expect(shared.expires_in).toBe('1 day');

      const opened = await mcp.ok('open_secret', { link: shared.link });
      expect(opened.text).toBe(`prod db password (${protocol})`);
      expect(opened.burned).toBe(true);
      expect(opened.warning).toContain('burned');

      const again = await mcp.call('open_secret', { link: shared.link });
      expect(again.isError).toBe(true);
      expect(again.text).toContain('opened already');
      expect(mcp.stderr).not.toContain('prod db password');
    });
  }

  test('a link from the agent opens in the browser, and one from the browser opens in the agent', async ({ page, baseURL }, info) => {
    const mcp = await start(baseURL!, info.outputPath('data'));
    const { link } = await mcp.ok('share_secret', { text: 'from an agent' });
    expect(await openText(page, link)).toBe('from an agent');

    const fromBrowser = await createText(page, 'from a browser', { passphrase: 'correct horse' });
    const missing = await mcp.call('open_secret', { link: fromBrowser });
    expect(missing.isError).toBe(true);
    expect(missing.text).toContain('needs a passphrase. Nothing was opened');
    const opened = await mcp.ok('open_secret', { link: fromBrowser, passphrase: 'correct horse' });
    expect(opened.text).toBe('from a browser');
    expect(mcp.stderr).not.toMatch(/from an agent|from a browser|correct horse/);
  });

  test('create_request, reply_to_request and collect_reply between two agents', async ({ baseURL }, info) => {
    const alice = await start(baseURL!, info.outputPath('alice'));
    const bob = await start(baseURL!, info.outputPath('bob'));

    const request = await alice.ok('create_request', {});
    expect(request.link).toMatch(new RegExp(`^${baseURL}/r/[\\w-]{22}#[a-z2-7]{32}$`));
    expect(request.fingerprint).toMatch(/^([a-z2-7]{4} ){7}[a-z2-7]{4}$/);
    expect(request.fingerprint.replaceAll(' ', '')).toBe(request.link.split('#')[1]);
    expect(await readdir(info.outputPath('alice', 'requests'))).toEqual([`${request.request_id}.json`]);

    const listed = await alice.ok('list_requests');
    expect(listed.requests).toEqual([
      expect.objectContaining({ request_id: request.request_id, state: 'waiting', link: request.link }),
    ]);
    const early = await alice.ok('collect_reply', { request: request.request_id });
    expect(early.state).toBe('waiting');

    const sent = await bob.ok('reply_to_request', { link: request.link, text: 'AKIA-from-bob', passphrase: 'pw' });
    expect(sent.request_id).toBe(request.request_id);
    const twice = await bob.call('reply_to_request', { link: request.link, text: 'again' });
    expect(twice.isError).toBe(true);
    expect(twice.text).toContain('already has a reply');

    expect((await alice.ok('list_requests')).requests[0].state).toBe('replied');
    const noPassphrase = await alice.call('collect_reply', { request: request.request_id });
    expect(noPassphrase.text).toContain('needs a passphrase. Nothing was collected');

    const collected = await alice.ok('collect_reply', { request: request.link, passphrase: 'pw' });
    expect(collected.state).toBe('collected');
    expect(collected.text).toBe('AKIA-from-bob');
    expect(await readdir(info.outputPath('alice', 'requests'))).toEqual([]);
    expect((await alice.ok('list_requests')).requests).toEqual([]);
    const gone = await alice.call('collect_reply', { request: request.request_id });
    expect(gone.isError).toBe(true);

    for (const c of [alice, bob]) expect(c.stderr).not.toMatch(/AKIA-from-bob|"pw"/);
  });

  test('the browser answers an agent request with a file, which is saved rather than returned', async ({ page, baseURL }, info) => {
    const mcp = await start(baseURL!, info.outputPath('data'));
    const request = await mcp.ok('create_request', { expiry: '1h' });
    await page.goto(request.link);
    await expect(page.getByTestId('fingerprint-match')).toBeVisible();
    await expect(page.getByText(request.fingerprint)).toBeVisible();

    const bytes = Buffer.from(Array.from({ length: 2048 }, (_, i) => (i * 7) % 256));
    await page.getByRole('button', { name: 'File' }).click();
    await page.getByLabel('Drop a file here or choose one').setInputFiles({ name: 'id_ed25519', mimeType: '', buffer: bytes });
    await page.getByRole('button', { name: 'Encrypt and send' }).click();
    await expect(page.getByRole('heading', { name: 'Sent' })).toBeVisible();

    const collected = await mcp.ok('collect_reply', { request: request.request_id });
    expect(collected.text).toBeUndefined();
    expect(collected.saved_file).toMatchObject({ name: 'id_ed25519', bytes: 2048 });
    expect(collected.saved_file.path).toBe(info.outputPath('data', 'received', 'id_ed25519'));
    expect(Buffer.compare(await readFile(collected.saved_file.path), bytes)).toBe(0);
  });

  test('an agent answers a browser request', async ({ page, baseURL }, info) => {
    const mcp = await start(baseURL!, info.outputPath('data'));
    const link = await createRequest(page);
    await mcp.ok('reply_to_request', { link, text: 'sent by an agent' });
    await page.goto('/request');
    await page.getByRole('link', { name: 'Read reply' }).click();
    await page.getByRole('button', { name: 'Decrypt reply' }).click();
    await expect(page.getByTestId('secret-text')).toHaveText('sent by an agent');
  });
});
