// Renders the PNG brand assets in public/ from the SVG marks and the React scene:
// favicon-32.png, apple-touch-icon.png and og-image.png. Run with `npm run brand`
// after changing public/favicon.svg, public/quantum-mark.svg or components/IsoScene.tsx.
import { createServer } from 'vite';
import { chromium } from '@playwright/test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const server = await createServer({ root, server: { port: 0 }, logLevel: 'error' });
await server.listen();
const base = server.resolvedUrls.local[0].replace(/\/$/, '');
const browser = await chromium.launch();

const shots = [
  { view: 'icon', file: 'favicon-32.png', width: 32, height: 32, transparent: true },
  { view: 'apple', file: 'apple-touch-icon.png', width: 180, height: 180 },
  { view: 'og', file: 'og-image.png', width: 1200, height: 630 },
];

try {
  for (const s of shots) {
    // Reduced motion shows the scene's still frame. Chromium paints an opaque background when it's
    // emulated, so it's left off for the transparent favicon, which has no animation anyway.
    const motion = s.transparent ? {} : { reducedMotion: 'reduce' };
    const page = await browser.newPage({ viewport: { width: s.width, height: s.height }, ...motion });
    await page.goto(`${base}/scripts/brand/index.html?view=${s.view}`);
    await page.evaluate(() => document.fonts.ready);
    await page.waitForFunction(() => [...document.images].every((i) => i.complete && i.naturalWidth > 0));
    if (s.transparent) await page.addStyleTag({ content: 'html, body { background: transparent !important; }' });
    await page.screenshot({ path: `${root}/public/${s.file}`, omitBackground: !!s.transparent });
    await page.close();
    console.log(`public/${s.file}`);
  }
} finally {
  await browser.close();
  await server.close();
}
