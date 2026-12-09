import { expect, test } from '@playwright/test';

test.describe('command line code blocks', () => {
  test.beforeEach(async ({ context, page }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.goto('/how-it-works');
  });

  test('render as highlighted terminal blocks with prompts that are not part of the text', async ({ page }) => {
    const blocks = page.getByRole('figure');
    await expect(blocks).toHaveCount(5);
    await expect(page.getByRole('figure', { name: 'bash — install from GitHub Releases' })).toBeVisible();
    await expect(page.getByRole('figure', { name: 'bash — build from source' })).toBeVisible();
    const usage = page.getByRole('figure', { name: 'bash — usage' });

    for (const kind of ['command', 'flag', 'string', 'comment', 'variable', 'operator']) {
      expect(await page.locator(`figure .sh-${kind}`).count(), kind).toBeGreaterThan(0);
    }
    await expect(usage.locator('.sh-command', { hasText: 'qshare' }).first()).toBeVisible();

    const prompt = usage.locator('pre [aria-hidden]', { hasText: '$' }).first();
    await expect(prompt).toBeVisible();
    expect(await prompt.evaluate((el) => getComputedStyle(el).userSelect)).toBe('none');
    // Comment and continuation lines get no prompt: 10 lines, 8 commands, 2 blank.
    await expect(usage.locator('pre [aria-hidden]')).toHaveCount(8);
    await expect(page.getByRole('figure', { name: /install/ }).locator('pre [aria-hidden]')).toHaveCount(7);
  });

  test('copy puts only the commands on the clipboard, from the keyboard, without moving', async ({ page }) => {
    const origin = new URL(page.url()).origin;
    const usage = page.getByRole('figure', { name: 'bash — usage' });
    const button = usage.getByRole('button', { name: 'Copy the usage examples' });
    // The server's PUBLIC_URL, which the test servers set to the address they're served on.
    await expect(usage.locator('pre')).toContainText(`qshare get "${origin}/s/…#…"`);
    const before = await button.boundingBox();

    await button.focus();
    await page.keyboard.press('Enter');
    await expect(usage.getByRole('button', { name: 'Copied the usage examples' })).toBeVisible();
    await expect(usage.getByRole('status')).toHaveText('Copied to the clipboard');
    const after = await usage.getByRole('button').boundingBox();
    expect(after?.width).toBe(before?.width);
    expect(after?.height).toBe(before?.height);

    const copied = await page.evaluate(() => navigator.clipboard.readText());
    expect(copied).not.toMatch(/^\$/m);
    expect(copied).toContain(`qshare reply "${origin}/r/…#…" "the secret"`);
    expect(copied.split('\n')[0]).toMatch(/QSHARE_SERVER|qshare uses https:\/\/share\.brainfish\.ai/);
    await expect(usage.getByRole('button', { name: 'Copy the usage examples' })).toBeVisible({ timeout: 5000 });

    const install = page.getByRole('figure', { name: /install/ });
    await install.getByRole('button', { name: 'Copy the install commands' }).click();
    const script = await page.evaluate(() => navigator.clipboard.readText());
    expect(script).toContain('SHA256SUMS | sha256sum --check \\\n  && tar -xzf');
    expect(script).toContain('https://github.com/brainfish-ai/quantum-share/releases/download/v$VERSION');
  });

  test('the MCP config is JSON with no prompts, and copies as valid JSON for this server', async ({ page }) => {
    const origin = new URL(page.url()).origin;
    const claude = page.getByRole('figure', { name: 'bash — add to Claude Code' });
    await expect(claude.locator('pre [aria-hidden]')).toHaveCount(1);
    await expect(claude.locator('pre')).toContainText(
      `claude mcp add --env QSHARE_SERVER=${origin} \\\n  --transport stdio --scope user quantum-share -- qshare mcp`,
    );

    const config = page.getByRole('figure', { name: 'json — .cursor/mcp.json' });
    await expect(config.locator('pre [aria-hidden]')).toHaveCount(0);
    await expect(config.locator('.sh-variable', { hasText: '"mcpServers"' })).toBeVisible();
    await expect(config.locator('.sh-string', { hasText: '"qshare"' })).toBeVisible();
    await config.getByRole('button', { name: 'Copy the MCP config' }).click();
    const copied = JSON.parse(await page.evaluate(() => navigator.clipboard.readText()));
    expect(copied).toEqual({
      mcpServers: { 'quantum-share': { command: 'qshare', args: ['mcp'], env: { QSHARE_SERVER: origin } } },
    });
  });

  test('the code scrolls from the keyboard', async ({ page }) => {
    const pre = page.getByRole('figure', { name: /install/ }).locator('pre');
    await pre.focus();
    await expect(pre).toBeFocused();
  });
});
