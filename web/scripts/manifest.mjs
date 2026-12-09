// Prints a SHA-256 manifest of a build in `sha256sum` format, sorted by path, so two builds of
// the same commit can be compared and a deployment checked against a release.
//   node scripts/manifest.mjs [dist] > web-SHA256SUMS
import { createHash } from 'node:crypto';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';

const root = process.argv[2] ?? 'dist';

async function* files(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* files(path);
    else yield path;
  }
}

const lines = [];
for await (const path of files(root)) {
  const hash = createHash('sha256').update(await readFile(path)).digest('hex');
  lines.push(`${hash}  ${relative(root, path).split(sep).join('/')}`);
}
lines.sort((a, b) => (a.slice(66) < b.slice(66) ? -1 : 1));
process.stdout.write(lines.join('\n') + '\n');
