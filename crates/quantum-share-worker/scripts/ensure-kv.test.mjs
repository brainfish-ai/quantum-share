// Run with: node --test scripts/*.test.mjs
import assert from 'node:assert/strict';
import { copyFile, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { unstable_readConfig } from 'wrangler';
import { client, ensure, leftovers, main, marker, substitute, title } from './ensure-kv.mjs';

// A fake of the KV endpoints that keeps its namespaces between calls.
function fakeCloudflare(initial = []) {
  const namespaces = [...initial];
  const calls = [];
  const fetchFn = async (url, init) => {
    const u = new URL(url);
    calls.push(`${init.method} ${u.pathname.split('/namespaces')[1] || '/'}`);
    assert.equal(init.headers.authorization, 'Bearer fake-token');
    if (init.method === 'POST') {
      const made = { id: `id-${namespaces.length + 1}`, title: JSON.parse(init.body).title };
      namespaces.push(made);
      return Response.json({ success: true, result: made });
    }
    const page = Number(u.searchParams.get('page'));
    const slice = namespaces.slice((page - 1) * 2, page * 2);
    return Response.json({ success: true, result: slice, result_info: { total_pages: Math.ceil(namespaces.length / 2) } });
  };
  return { namespaces, calls, api: client({ token: 'fake-token', account: 'acct', fetchFn }) };
}

const quiet = () => {};

test('creates missing namespaces and reuses existing ones', async () => {
  const cf = fakeCloudflare([
    { id: 'a', title: 'other' },
    { id: 'b', title: 'other-2' },
    { id: 'existing', title: title('staging', 'SLACK_NONCES') },
  ]);
  assert.equal(await ensure(cf.api, title('staging', 'SLACK_NONCES'), quiet), 'existing');
  const id = await ensure(cf.api, title('staging', 'SLACK_WORKSPACES'), quiet);
  assert.equal(cf.namespaces.find((n) => n.id === id).title, 'quantum-share-staging-SLACK_WORKSPACES');
  // Idempotent: a second run finds it instead of making another.
  assert.equal(await ensure(cf.api, title('staging', 'SLACK_WORKSPACES'), quiet), id);
  assert.equal(cf.namespaces.length, 4);
});

test('refuses to guess between duplicate namespaces', async () => {
  const cf = fakeCloudflare([
    { id: 'a', title: 'dup' },
    { id: 'b', title: 'dup' },
  ]);
  await assert.rejects(ensure(cf.api, 'dup', quiet), /2 KV namespaces called dup/);
});

test('substitute fails when a marker is missing', () => {
  assert.throws(() => substitute('{}', 'production', { SLACK_WORKSPACES: 'x', SLACK_NONCES: 'y' }), /no "REPLACE_WITH_PROD_WORKSPACES_ID"/);
});

for (const env of ['staging', 'production']) {
  test(`${env}: real wrangler.jsonc ends with no placeholders, valid JSONC, other env untouched`, async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ensure-kv-'));
    try {
      const file = join(dir, 'wrangler.jsonc');
      await copyFile('wrangler.jsonc', file);
      const cf = fakeCloudflare();
      const readConfig = (f, e) => unstable_readConfig({ config: f, env: e });
      // Before: the target still has markers.
      assert.ok(leftovers(readConfig(file, env)).includes(marker(env, 'SLACK_NONCES')));
      await main(env, { file, readConfig, api: cf.api, log: quiet });
      assert.deepEqual(leftovers(readConfig(file, env)), []);
      const text = await readFile(file, 'utf8');
      const other = env === 'staging' ? 'production' : 'staging';
      assert.ok(text.includes(marker(other, 'SLACK_NONCES')), 'only the target is rewritten');
      // A rerun on a fresh checkout reuses the namespaces.
      await copyFile('wrangler.jsonc', file);
      await main(env, { file, readConfig, api: cf.api, log: quiet });
      assert.equal(cf.namespaces.length, 2);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
}

test('an API failure explains the token permission and leaks no token', async () => {
  const api = client({
    token: 'fake-token',
    account: 'acct',
    fetchFn: async () => Response.json({ success: false, errors: [{ code: 10000, message: 'Authentication error' }] }, { status: 403 }),
  });
  await assert.rejects(api.list(), (err) => /Workers KV Storage > Edit/.test(err.message) && !err.message.includes('fake-token'));
});
