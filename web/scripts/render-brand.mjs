// Writes the SVG marks in public/ and docs/assets/ from scripts/brand/marks.ts, then renders the PNG and ICO brand
// assets from them and the React scene. Run with `npm run brand` after changing marks.ts or
// components/IsoScene.tsx, and commit the results.
import { createServer } from 'vite';
import { chromium } from '@playwright/test';
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const server = await createServer({ root, server: { port: 0 }, logLevel: 'error' });
await server.listen();
const base = server.resolvedUrls.local[0].replace(/\/$/, '');
const browser = await chromium.launch();

async function render({ view, size, width = size, height = size, transparent = false }) {
  // Reduced motion shows the scene's still frame. Chromium paints an opaque background when it's
  // emulated, so it's left off for transparent icons, which don't animate anyway.
  const motion = transparent ? {} : { reducedMotion: 'reduce' };
  const page = await browser.newPage({ viewport: { width, height }, ...motion });
  try {
    await page.goto(`${base}/scripts/brand/index.html?view=${view}&size=${size}`);
    await page.evaluate(() => document.fonts.ready);
    await page.waitForFunction(() => [...document.images].every((i) => i.complete && i.naturalWidth > 0));
    if (transparent) await page.addStyleTag({ content: 'html, body { background: transparent !important; }' });
    return await page.screenshot({ omitBackground: transparent });
  } finally {
    await page.close();
  }
}

/** An ICO file holding PNG images, which every current browser reads. */
function ico(images) {
  const header = Buffer.alloc(6 + 16 * images.length);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);
  let offset = header.length;
  images.forEach(({ size, png }, i) => {
    const e = 6 + 16 * i;
    header.writeUInt8(size >= 256 ? 0 : size, e);
    header.writeUInt8(size >= 256 ? 0 : size, e + 1);
    header.writeUInt16LE(1, e + 4);
    header.writeUInt16LE(32, e + 6);
    header.writeUInt32LE(png.length, e + 8);
    header.writeUInt32LE(offset, e + 12);
    offset += png.length;
  });
  return Buffer.concat([header, ...images.map((i) => i.png)]);
}

function save(file, data, dir = 'public') {
  writeFileSync(`${root}/${dir}/${file}`, data);
  console.log(`${dir}/${file}`);
}

try {
  const marks = await server.ssrLoadModule('/scripts/brand/marks.ts');
  save('quantum-mark.svg', marks.quantumMark());
  save('favicon.svg', marks.smallMark());
  save('logo.svg', marks.quantumMark(), '../docs/assets');
  save('logo-dark.svg', marks.quantumMarkDark(), '../docs/assets');

  const icoImages = [];
  for (const size of [16, 32, 48]) icoImages.push({ size, png: await render({ view: 'icon', size, transparent: true }) });
  save('favicon.ico', ico(icoImages));
  save('icon-192.png', await render({ view: 'icon', size: 192, transparent: true }));
  save('icon-512.png', await render({ view: 'icon', size: 512, transparent: true }));
  save('icon-maskable-512.png', await render({ view: 'maskable', size: 512 }));
  save('apple-touch-icon.png', await render({ view: 'apple', size: 180 }));
  save('og-image.png', await render({ view: 'og', width: 1200, height: 630 }));
  save('og-security.png', await render({ view: 'og-security', width: 1200, height: 630 }));
} finally {
  await browser.close();
  await server.close();
}
