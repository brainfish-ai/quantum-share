// Checks that a live deployment serves exactly the files of a release build.
//   node scripts/verify-deployment.mjs https://share.brainfish.ai web-SHA256SUMS
// Get web-SHA256SUMS from the GitHub release and check its provenance first:
//   gh attestation verify web-SHA256SUMS --repo brainfish-ai/quantum-share
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const [origin, manifest = 'web-SHA256SUMS'] = process.argv.slice(2);
if (!origin) {
  console.error('usage: verify-deployment.mjs <origin> [web-SHA256SUMS]');
  process.exit(2);
}

const expected = (await readFile(manifest, 'utf8'))
  .split('\n')
  .filter(Boolean)
  .map((line) => ({ hash: line.slice(0, 64), path: line.slice(66) }));

let bad = 0;
for (const { hash, path } of expected) {
  const page = path === 'index.html' ? '/' : path.endsWith('.html') ? `/${path.slice(0, -5)}` : `/${path}`;
  const url = new URL(page, origin);
  const res = await fetch(url, { headers: { 'cache-control': 'no-cache' } });
  const actual = res.ok ? createHash('sha256').update(Buffer.from(await res.arrayBuffer())).digest('hex') : null;
  if (actual !== hash) {
    bad++;
    console.error(`MISMATCH ${path} (${res.status})`);
  }
}
console.log(`${expected.length - bad}/${expected.length} files match`);
process.exit(bad ? 1 : 0);
