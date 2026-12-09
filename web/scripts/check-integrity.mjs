// Fails unless every integrity attribute in the built HTML matches the file it names.
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

const root = process.argv[2] ?? 'dist';
const pages = (await readdir(root, { recursive: true })).filter((f) => f.endsWith('.html'));
let checked = 0;
let failed = false;
for (const page of pages) {
  const html = await readFile(join(root, page), 'utf8');
  for (const tag of html.match(/<(script|link)\b[^>]*>/g) ?? []) {
    const isAsset = /\bsrc="\/assets\//.test(tag) || /\brel="(stylesheet|modulepreload)"[^>]*href="\/assets\//.test(tag);
    const sri = /\bintegrity="sha384-([^"]+)"/.exec(tag)?.[1];
    if (!isAsset) continue;
    const url = /\b(?:src|href)="\/([^"]+)"/.exec(tag)[1];
    const actual = createHash('sha384').update(await readFile(join(root, url))).digest('base64');
    if (sri !== actual) {
      console.error(`${page}: ${url} ${sri ? 'has the wrong integrity hash' : 'has no integrity attribute'}`);
      failed = true;
    }
    checked++;
  }
}
if (!checked) {
  console.error('no assets found to check');
  failed = true;
}
console.log(`${checked} asset references checked in ${pages.length} page(s)`);
process.exit(failed ? 1 : 0);
