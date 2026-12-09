import { expect, test, type Locator, type Page } from '@playwright/test';

const SITE = 'https://share.brainfish.ai';
const PRIMITIVES: Record<string, string[]> = {
  'XChaCha20-Poly1305': ['RFC 8439', 'XChaCha draft'],
  'ML-KEM-768': ['FIPS 203'],
  X25519: ['RFC 7748'],
  'X-Wing': ['X-Wing draft', 'ePrint 2024/039'],
  'HKDF-SHA3-256': ['RFC 5869', 'FIPS 202'],
  Argon2id: ['RFC 9106'],
};

const flows = (page: Page) => page.getByTestId('flow');

/** CSS animations running in a diagram, with when each one ends. */
const animations = (flow: Locator) =>
  flow.evaluate((el) =>
    el.getAnimations({ subtree: true }).map((a) => ({
      name: (a as CSSAnimation).animationName,
      state: a.playState,
      time: Number(a.currentTime ?? 0),
      end: Number(a.effect?.getComputedTiming().endTime ?? 0),
    })),
  );

const style = (flow: Locator, selector: string, prop: 'opacity' | 'transform') =>
  flow.evaluate((el, [sel, p]) => getComputedStyle(el.querySelector(sel)!)[p as 'opacity'], [selector, prop]);

test('the article is linked from the header, the footer and How it works', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Security' }).click();
  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('How Quantum Share keeps a secret');
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Security' })).toHaveAttribute('aria-current', 'page');

  await page.goto('/how-it-works');
  await page.getByRole('link', { name: 'how Quantum Share keeps a secret' }).click();
  await expect(page).toHaveURL(/\/security$/);
  await page.goto('/how-it-works');
  await page.getByRole('contentinfo').getByRole('link', { name: 'Security' }).click();
  await expect(page).toHaveURL(/\/security$/);
});

test.describe('head and structured data @desktop-only', () => {
  test('the served HTML names the article, its share card and a TechArticle', async ({ request }) => {
    const res = await request.get('/security');
    expect(res.status()).toBe(200);
    expect(res.headers()['x-robots-tag']).toBeUndefined();
    const html = await res.text();
    const attr = (re: RegExp) => re.exec(html)?.[1];
    expect(attr(/<link rel="canonical" href="([^"]+)"/)).toBe(`${SITE}/security`);
    expect(attr(/<meta property="og:type" content="([^"]+)"/)).toBe('article');
    expect(attr(/<meta property="og:url" content="([^"]+)"/)).toBe(`${SITE}/security`);
    expect(attr(/<meta property="og:image" content="([^"]+)"/)).toBe(`${SITE}/og-security.png`);
    expect(attr(/<meta name="twitter:image" content="([^"]+)"/)).toBe(`${SITE}/og-security.png`);
    expect(attr(/<title>([^<]+)<\/title>/)).toMatch(/^How Quantum Share keeps a secret: post-quantum, zero-knowledge, burn after reading/);

    const ld = [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)].map((m) => JSON.parse(m[1]));
    const article = ld.find((b) => b['@type'] === 'TechArticle');
    expect(article.url).toBe(`${SITE}/security`);
    expect(article.image).toBe(`${SITE}/og-security.png`);
    expect(article.datePublished).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(article.author['@id']).toBe(ld.find((b) => b['@type'] === 'Organization')['@id']);
    expect(article.citation.length).toBeGreaterThanOrEqual(15);

    const png = await (await request.get('/og-security.png')).body();
    expect([png.readUInt32BE(16), png.readUInt32BE(20)]).toEqual([1200, 630]);
  });

  test('the page head matches once the app has loaded, and the references match the JSON-LD', async ({ page, request }) => {
    await page.goto('/security');
    await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', `${SITE}/security`);
    await expect(page.locator('meta[name="robots"]')).toHaveCount(0);
    await expect(page).toHaveTitle(/^How Quantum Share keeps a secret/);

    const html = await (await request.get('/security')).text();
    const article = [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)]
      .map((m) => JSON.parse(m[1]))
      .find((b) => b['@type'] === 'TechArticle');
    const listed = await page.locator('section[aria-labelledby="references"] li a').evaluateAll((as) => as.map((a) => (a as HTMLAnchorElement).href));
    expect(listed).toEqual(article.citation.map((c: { url: string }) => c.url));
    for (const url of listed) expect(url).toMatch(/^https:\/\//);
  });
});

test('primitives, the threat model, and no promise that it can’t be compromised', async ({ page }) => {
  await page.goto('/security');
  const table = page.locator('section[aria-labelledby="primitives"]').locator(':visible').filter({ hasText: 'XChaCha20-Poly1305' }).first();
  for (const [name, refs] of Object.entries(PRIMITIVES)) {
    await expect(table).toContainText(name);
    for (const ref of refs) await expect(table.getByRole('link', { name: ref, exact: true }).first()).toBeVisible();
  }
  for (const heading of ['Sending a link', 'Asking for a secret', 'Why X-Wing', 'What the server sees', 'The threat model, and its limits', 'References']) {
    await expect(page.getByRole('heading', { level: 2, name: heading })).toBeVisible();
  }
  const text = await page.locator('article').innerText();
  expect(text).toContain('None of this makes Quantum Share impossible to compromise');
  expect(text).not.toMatch(/unbreakable|unhackable|can(?:no|’)t be (?:hacked|broken|compromised)|100% secure|military-grade/i);
  const words = text.split(/\s+/).filter(Boolean).length;
  expect(words).toBeGreaterThan(1200);
});

test.describe('diagrams', () => {
  test('wait until they are on screen, play once within six seconds, and replay', async ({ page }) => {
    await page.goto('/security');
    await expect(flows(page)).toHaveCount(4);
    const last = flows(page).last();
    await expect(last).not.toHaveAttribute('data-play');
    for (const a of await animations(last)) expect(a.state, a.name).toBe('paused');
    expect(await last.locator('svg').getAttribute('aria-hidden')).toBe('true');

    await last.scrollIntoViewIfNeeded();
    await expect(last).toHaveAttribute('data-play', '');
    const running = await animations(last);
    expect(running.length).toBeGreaterThan(0);
    for (const a of running) expect(a.end, a.name).toBeLessThanOrEqual(6000);
    await expect.poll(async () => (await animations(last)).every((a) => a.state === 'finished'), { timeout: 8000 }).toBe(true);

    const figure = last.locator('xpath=..');
    await figure.getByRole('button', { name: /Replay/ }).click();
    const again = await animations(flows(page).last());
    expect(again.some((a) => a.state === 'running' && a.time < 2000)).toBe(true);

    for (const f of await flows(page).all()) {
      const caption = f.locator('xpath=..').locator('figcaption');
      expect((await caption.locator('li').count()) >= 2).toBe(true);
    }
  });
});

test.describe('reduced motion', () => {
  test.use({ reducedMotion: 'reduce' });

  test('the diagrams show their last frame, with no animation and no replay button', async ({ page }) => {
    await page.goto('/security');
    for (const f of await flows(page).all()) {
      await f.scrollIntoViewIfNeeded();
      expect(await animations(f)).toEqual([]);
      await expect(f.locator('xpath=..').getByRole('button', { name: /Replay/ })).toBeHidden();
    }
    const link = flows(page).first();
    expect(await style(link, '.fl1-key', 'transform')).toBe('matrix(1, 0, 0, 1, 430, 8)');
    expect(await style(link, '.fl1-packet', 'opacity')).toBe('0');
    expect(await style(link, '.fl1-reveal', 'opacity')).toBe('1');
    const request = flows(page).nth(1);
    expect(await style(request, '.fl2-seed', 'opacity')).toBe('0');
    expect(await style(request, '.fl2-check', 'opacity')).toBe('1');
  });
});
