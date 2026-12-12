import { expect, test, type APIRequestContext, type Page } from '@playwright/test';
import { createRequest, createText, secretId } from './helpers';
import { quantumMark, smallMark } from '../scripts/brand/marks';

const SITE = 'https://share.brainfish.ai';
const NOINDEX = 'noindex, nofollow';

const metaContent = (page: Page, selector: string) => page.locator(`head ${selector}`).getAttribute('content');

/** Width and height from a PNG's IHDR chunk. */
function pngSize(buf: Buffer) {
  expect(buf.subarray(1, 4).toString()).toBe('PNG');
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

async function png(request: APIRequestContext, path: string) {
  const res = await request.get(path);
  expect(res.status(), path).toBe(200);
  return pngSize(await res.body());
}

type LdNode = { '@type': string; mainEntity?: { name: string; acceptedAnswer: { text: string } }[] };

test.describe('home page head @desktop-only', () => {
  test('title, description, canonical, social cards and structured data', async ({ page }) => {
    const res = await page.goto('/');
    expect(res!.headers()['x-robots-tag']).toBeUndefined();
    await expect(page).toHaveTitle('Quantum Share by Brainfish · Quantum-safe links that open once');
    expect(await page.locator('html').getAttribute('lang')).toBe('en');
    await expect(page.locator('h1')).toHaveCount(1);
    expect(await metaContent(page, 'meta[name="description"]')).toMatch(/opens once/);
    expect(await page.locator('link[rel="canonical"]').getAttribute('href')).toBe(`${SITE}/`);
    await expect(page.locator('meta[name="robots"]')).toHaveCount(0);
    expect(await metaContent(page, 'meta[name="theme-color"]')).toBe('#fcfff7');
    expect(await metaContent(page, 'meta[name="referrer"]')).toBe('no-referrer');

    expect(await metaContent(page, 'meta[property="og:url"]')).toBe(`${SITE}/`);
    expect(await metaContent(page, 'meta[property="og:type"]')).toBe('website');
    expect(await metaContent(page, 'meta[property="og:site_name"]')).toBe('Quantum Share by Brainfish');
    expect(await metaContent(page, 'meta[property="og:title"]')).toBeTruthy();
    expect(await metaContent(page, 'meta[property="og:description"]')).toBeTruthy();
    expect(await metaContent(page, 'meta[property="og:image"]')).toBe(`${SITE}/og-image.png`);
    expect(await metaContent(page, 'meta[property="og:image:width"]')).toBe('1200');
    expect(await metaContent(page, 'meta[property="og:image:height"]')).toBe('630');
    expect(await metaContent(page, 'meta[property="og:image:alt"]')).toBeTruthy();
    expect(await metaContent(page, 'meta[name="twitter:card"]')).toBe('summary_large_image');
    expect(await metaContent(page, 'meta[name="twitter:site"]')).toBe('@brainfishai');
    for (const name of ['title', 'description', 'image', 'image:alt']) {
      expect(await metaContent(page, `meta[name="twitter:${name}"]`), name).toBe(await metaContent(page, `meta[property="og:${name}"]`));
    }
  });

  test('JSON-LD is in the raw HTML, and its FAQ matches the visible one', async ({ page, request }) => {
    const html = await (await request.get('/')).text();
    const blocks = [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)].map((m) => JSON.parse(m[1]) as LdNode);
    expect(blocks.map((b) => b['@type'])).toEqual(['Organization', 'SoftwareApplication', 'FAQPage']);
    for (const b of blocks) expect((b as { '@context'?: string })['@context']).toBe('https://schema.org');
    const faq = blocks.find((b) => b['@type'] === 'FAQPage')!.mainEntity!;
    expect(faq.length).toBe(5);

    await page.goto('/');
    const items = page.getByTestId('faq-item');
    await expect(items).toHaveCount(faq.length);
    for (const [i, { name, acceptedAnswer }] of faq.entries()) {
      const item = items.nth(i);
      await item.locator('summary').click();
      await expect(item.getByRole('heading', { level: 3 })).toHaveText(name);
      await expect(item.locator('p')).toHaveText(acceptedAnswer.text);
    }
  });

  test('each indexed page has its own title, description and canonical', async ({ page }) => {
    const seen = new Set<string>();
    for (const path of ['/', '/upload', '/request', '/how-it-works', '/security']) {
      await page.goto(path);
      await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', SITE + path);
      await expect(page.locator('meta[name="robots"]')).toHaveCount(0);
      const head = `${await page.title()}|${await metaContent(page, 'meta[name="description"]')}`;
      expect(seen.has(head), path).toBe(false);
      seen.add(head);
      await expect(page.getByTestId('faq-item').first()).toBeVisible();
    }
  });
});

test.describe('private pages @desktop-only', () => {
  test('a secret page is noindex and its head never names the secret', async ({ page, request }) => {
    const link = await createText(page, 'not for search engines');
    const id = secretId(link);
    const key = new URL(link).hash.slice(1);

    const res = await page.goto(link);
    expect(res!.headers()['x-robots-tag']).toBe(NOINDEX);
    await expect(page.getByRole('heading', { name: 'Someone sent you a secret' })).toBeVisible();
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', NOINDEX);
    await expect(page.locator('link[rel="canonical"]')).toHaveCount(0);
    await expect(page.getByTestId('faq-item')).toHaveCount(0);

    const head = await page.evaluate(() => [document.title, ...[...document.head.querySelectorAll('meta, link')].map((e) => e.outerHTML)].join('\n'));
    expect(head).not.toContain(id);
    expect(head).not.toContain(key);

    await page.getByRole('button', { name: 'Show secret' }).click();
    await expect(page.getByTestId('secret-text')).toBeVisible();
    expect(await page.title()).not.toContain(id);
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', NOINDEX);

    for (const path of [`/r/${id}`, `/requests/${id}`, '/api/config', `/api/secrets/${id}`, '/health']) {
      expect((await request.get(path)).headers()['x-robots-tag'], path).toBe(NOINDEX);
    }
  });

  test('request pages are noindex', async ({ page }) => {
    const link = await createRequest(page);
    const res = await page.goto(link);
    expect(res!.headers()['x-robots-tag']).toBe(NOINDEX);
    await expect(page.getByRole('heading', { name: 'Someone asked you for a secret' })).toBeVisible();
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', NOINDEX);
    expect(await page.title()).not.toContain(new URL(link).pathname.split('/').pop()!);
  });

  test('unknown pages are noindex', async ({ page }) => {
    await page.goto('/nothing-here');
    await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible();
    await expect(page.locator('meta[name="robots"]')).toHaveAttribute('content', NOINDEX);
  });
});

test.describe('site files @desktop-only', () => {
  test('robots.txt, sitemap.xml and llms.txt', async ({ request }) => {
    const robots = await (await request.get('/robots.txt')).text();
    for (const line of ['User-agent: *', 'Allow: /', 'Disallow: /s/', 'Disallow: /r/', 'Disallow: /requests/', 'Disallow: /api/', `Sitemap: ${SITE}/sitemap.xml`]) {
      expect(robots).toContain(line);
    }
    const sitemap = await (await request.get('/sitemap.xml')).text();
    expect([...sitemap.matchAll(/<loc>(.*?)<\/loc>/g)].map((m) => m[1])).toEqual([`${SITE}/`, `${SITE}/how-it-works`, `${SITE}/security`]);
    const llms = await (await request.get('/llms.txt')).text();
    expect(llms).toMatch(/^# Quantum Share by Brainfish\n\n> /);
    for (const term of ['XChaCha20-Poly1305', 'X-Wing', 'X25519 + ML-KEM-768', 'Argon2id', 'HKDF-SHA3-256', 'https://github.com/brainfish-ai/quantum-share', `${SITE}/security`]) {
      expect(llms).toContain(term);
    }
  });

  test('the quantum mark is the logo, and the SVGs are the ones marks.ts draws', async ({ page, request }) => {
    await page.goto('/');
    const home = page.getByRole('link', { name: 'Quantum Share by Brainfish' });
    await expect(home.locator('img')).toHaveAttribute('src', '/quantum-mark.svg');
    const footer = page.getByRole('contentinfo');
    await expect(footer).toContainText('Made by Brainfish');
    await expect(footer.getByRole('link', { name: 'Brainfish', exact: true })).toHaveAttribute('href', 'https://brainfish.ai');
    await expect(footer.locator('img')).toHaveCount(0);

    expect(await (await request.get('/quantum-mark.svg')).text(), 'run npm run brand').toBe(quantumMark());
    expect(await (await request.get('/favicon.svg')).text(), 'run npm run brand').toBe(smallMark());
    expect((await request.get('/brainfish-logo.svg')).headers()['content-type'] ?? '').not.toContain('svg');
  });

  test('favicons, web app manifest and share image', async ({ request }) => {
    const manifest = await (await request.get('/site.webmanifest')).json();
    expect(manifest.name).toBe('Quantum Share by Brainfish');
    expect(manifest.theme_color).toBe('#fcfff7');
    for (const icon of manifest.icons as { src: string; sizes: string }[]) {
      const { width, height } = await png(request, icon.src);
      expect(`${width}x${height}`, icon.src).toBe(icon.sizes);
    }
    expect((manifest.icons as { purpose?: string }[]).some((i) => i.purpose === 'maskable')).toBe(true);
    expect(await png(request, '/apple-touch-icon.png')).toEqual({ width: 180, height: 180 });
    expect(await png(request, '/og-image.png')).toEqual({ width: 1200, height: 630 });

    const ico = await (await request.get('/favicon.ico')).body();
    expect(ico.readUInt16LE(2)).toBe(1);
    const sizes = Array.from({ length: ico.readUInt16LE(4) }, (_, i) => ico.readUInt8(6 + 16 * i));
    expect(sizes).toEqual([16, 32, 48]);
    expect((await request.get('/favicon.svg')).headers()['content-type']).toContain('image/svg+xml');
  });
});

const REPO = 'https://github.com/brainfish-ai/quantum-share';

test.describe('GitHub repository link', () => {
  test('header and footer link to the repo with the GitHub icon', async ({ page }) => {
    await page.goto('/');

    const header = page.locator('header').getByRole('link', { name: 'GitHub' });
    await expect(header).toBeVisible();
    await expect(header).toHaveAttribute('href', REPO);
    await expect(header).toHaveAttribute('target', '_blank');
    await expect(header).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(header.locator('svg')).toBeVisible();

    const footer = page.getByRole('contentinfo').getByRole('link', { name: 'Source code' });
    await expect(footer).toBeVisible();
    await expect(footer).toHaveAttribute('href', REPO);
    await expect(footer).toHaveAttribute('target', '_blank');
    await expect(footer).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(footer.locator('svg')).toBeVisible();
  });

  test('mobile header keeps nav labels on one line without horizontal overflow', async ({ page }, info) => {
    test.skip(info.project.name !== 'mobile', 'narrow mobile layout only');
    await page.goto('/');
    await expect(page.locator('header').getByRole('link', { name: 'GitHub' })).toBeVisible();

    const layout = await page.locator('header').evaluate((header) => {
      const nav = header.querySelector('nav[aria-label="Main"]');
      if (!nav) return { overflow: true, links: [] as { text: string; lines: number }[] };
      const links = [...nav.querySelectorAll('a')]
        .filter((a) => getComputedStyle(a).display !== 'none')
        .map((a) => {
          // Text that wraps yields more than one client rect for the text node.
          const range = document.createRange();
          range.selectNodeContents(a);
          return { text: (a.textContent ?? '').trim(), lines: range.getClientRects().length };
        });
      return {
        overflow: header.scrollWidth > header.clientWidth + 1 || document.documentElement.scrollWidth > window.innerWidth + 1,
        links,
      };
    });

    expect(layout.overflow, 'header must not overflow the viewport').toBe(false);
    expect(layout.links.map((l) => l.text)).toEqual(['Send', 'Request', 'How it works', 'Security']);
    for (const link of layout.links) {
      expect(link.lines, `"${link.text}" must stay on one line`).toBe(1);
    }
  });
});
