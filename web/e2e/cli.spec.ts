import { execFileSync, spawnSync } from 'node:child_process';
import { readFile, writeFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';
import { createRequest, createText, openText } from './helpers';

const bin = process.env.QSHARE_BIN;

test.describe('CLI and browser interoperate @desktop-only', () => {
  test.skip(!bin, 'set QSHARE_BIN to the qshare binary');

  const qshare = (baseURL: string, args: string[], input?: string) =>
    execFileSync(bin!, ['--server', baseURL, ...args], { input, encoding: 'utf8' }).trim();

  test('CLI creates, browser opens', async ({ page, baseURL }) => {
    const link = qshare(baseURL!, ['create', 'from the terminal']);
    expect(await openText(page, link)).toBe('from the terminal');
  });

  test('browser creates, CLI opens', async ({ page, baseURL }) => {
    const link = await createText(page, 'from the browser', { passphrase: 'pw' });
    expect(qshare(baseURL!, ['get', link, '-p', 'pw'])).toBe('from the browser');
  });

  test('secrets stay off the command line: stdin, environment, and a warning otherwise', async ({ page, baseURL }) => {
    const run = (args: string[], input: string, env: Record<string, string> = {}) =>
      spawnSync(bin!, ['--server', baseURL!, ...args], { input, encoding: 'utf8', env: { ...process.env, ...env } });

    const created = run(['create'], 'piped in', { QSHARE_PASSPHRASE: 'from env' });
    expect(created.status).toBe(0);
    expect(created.stderr).not.toContain('Warning');
    const link = created.stdout.trim();
    expect(await openText(page, link, 'from env')).toBe('piped in');

    const again = run(['create', '--keep'], 'twice', { QSHARE_PASSPHRASE: 'pw' }).stdout.trim();
    const quiet = run(['get'], again, { QSHARE_PASSPHRASE: 'pw' });
    expect(quiet.stdout.trim()).toBe('twice');
    expect(quiet.stderr).not.toContain('Warning');

    const loud = run(['get', again, '-p', 'pw'], '');
    expect(loud.stdout.trim()).toBe('twice');
    expect(loud.stderr).toContain('a link with its key on the command line');
    expect(loud.stderr).toContain('a passphrase on the command line');
  });

  test('CLI request, browser reply with a file, CLI collect', async ({ page, baseURL }, info) => {
    const keys = info.outputPath('keys.json');
    const link = qshare(baseURL!, ['request', '--keys', keys]);
    const bytes = Buffer.from(Array.from({ length: 4096 }, (_, i) => i % 251));

    await page.goto(link);
    await expect(page.getByTestId('fingerprint-match')).toBeVisible();
    await page.getByRole('button', { name: 'File' }).click();
    await page.getByLabel('Drop a file here or choose one').setInputFiles({
      name: 'id_ed25519',
      mimeType: '',
      buffer: bytes,
    });
    await page.getByRole('button', { name: 'Encrypt and send' }).click();
    await expect(page.getByRole('heading', { name: 'Sent' })).toBeVisible();

    const out = info.outputPath('collected.bin');
    qshare(baseURL!, ['collect', '--keys', keys, '-o', out]);
    expect(Buffer.compare(await readFile(out), bytes)).toBe(0);
  });

  test('browser request, CLI reply, browser read', async ({ page, baseURL }) => {
    const link = await createRequest(page);
    qshare(baseURL!, ['reply', link, 'sent with qshare']);
    await page.goto('/request');
    await page.getByRole('link', { name: 'Read reply' }).click();
    await page.getByRole('button', { name: 'Decrypt reply' }).click();
    await expect(page.getByTestId('secret-text')).toHaveText('sent with qshare');
  });

  test('key file downloaded from the browser works with qshare collect', async ({ page, baseURL }, info) => {
    const link = await createRequest(page);
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download the key file' }).click();
    const keys = info.outputPath('browser-keys.json');
    await (await downloadPromise).saveAs(keys);

    qshare(baseURL!, ['reply', link, 'collected by the CLI']);
    expect(qshare(baseURL!, ['collect', '--keys', keys])).toBe('collected by the CLI');
  });

  test('key file from qshare request can be imported into the browser', async ({ page, baseURL }, info) => {
    const keys = info.outputPath('cli-keys.json');
    const link = qshare(baseURL!, ['request', '--keys', keys]);
    qshare(baseURL!, ['reply', link, 'imported key works']);

    await page.goto('/request');
    await page.getByLabel('Import key file').setInputFiles(keys);
    await expect(page.getByTestId('request-row')).toContainText('Reply ready');
    await page.getByRole('link', { name: 'Read reply' }).click();
    await page.getByRole('button', { name: 'Decrypt reply' }).click();
    await expect(page.getByTestId('secret-text')).toHaveText('imported key works');

    await writeFile(info.outputPath('not-a-key.json'), '{"hello": 1}');
    await page.goto('/request');
    await page.getByLabel('Import key file').setInputFiles(info.outputPath('not-a-key.json'));
    await expect(page.getByText("not-a-key.json isn't a Quantum Share key file.")).toBeVisible();
  });
});
