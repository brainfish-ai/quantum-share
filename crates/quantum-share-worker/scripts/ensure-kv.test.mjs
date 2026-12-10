// Run with: node --test scripts/*.test.mjs
import assert from 'node:assert/strict';
import { copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { unstable_readConfig } from 'wrangler';
import { BINDINGS, client, ensure, leftovers, main, marker, substitute, title } from './ensure-kv.mjs';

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

const readConfig = (f, e) => unstable_readConfig({ config: f, env: e });

// The committed wrangler.jsonc with the target's real IDs swapped back to markers.
async function withMarkers(file, env, bindings = Object.keys(BINDINGS)) {
  const config = readConfig('wrangler.jsonc', env);
  let text = await readFile('wrangler.jsonc', 'utf8');
  for (const { binding, id } of config.kv_namespaces) {
    if (bindings.includes(binding)) text = text.replace(`"${id}"`, `"${marker(env, binding)}"`);
  }
  await writeFile(file, text);
}

async function inTemp(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'ensure-kv-'));
  try {
    return await fn(join(dir, 'wrangler.jsonc'));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const noApi = () => assert.fail('no Cloudflare API call when the IDs are committed');

for (const env of ['staging', 'production']) {
  test(`${env}: committed IDs are real, and the check makes no API call and changes nothing`, async () => {
    const config = readConfig('wrangler.jsonc', env);
    assert.deepEqual(leftovers(config), []);
    for (const binding of Object.keys(BINDINGS)) {
      assert.match(config.kv_namespaces.find((k) => k.binding === binding)?.id ?? '', /^[0-9a-f]{32}$/);
    }
    await inTemp(async (file) => {
      await copyFile('wrangler.jsonc', file);
      await main(env, { file, readConfig, api: noApi, log: quiet });
      assert.equal(await readFile(file, 'utf8'), await readFile('wrangler.jsonc', 'utf8'));
    });
  });

  test(`${env}: markers are filled in, valid JSONC, other env untouched, reruns reuse`, async () => {
    await inTemp(async (file) => {
      await withMarkers(file, env);
      const cf = fakeCloudflare();
      assert.ok(leftovers(readConfig(file, env)).includes(marker(env, 'SLACK_NONCES')));
      await main(env, { file, readConfig, api: () => cf.api, log: quiet });
      assert.deepEqual(leftovers(readConfig(file, env)), []);
      const other = env === 'staging' ? 'production' : 'staging';
      assert.deepEqual(readConfig(file, other).kv_namespaces, readConfig('wrangler.jsonc', other).kv_namespaces);
      await withMarkers(file, env);
      await main(env, { file, readConfig, api: () => cf.api, log: quiet });
      assert.equal(cf.namespaces.length, 2);
    });
  });
}

test('only the bindings with a marker are looked up', async () => {
  await inTemp(async (file) => {
    await withMarkers(file, 'production', ['SLACK_NONCES']);
    const cf = fakeCloudflare();
    await main('production', { file, readConfig, api: () => cf.api, log: quiet });
    assert.deepEqual(cf.namespaces.map((n) => n.title), ['quantum-share-production-SLACK_NONCES']);
  });
});

test('a leftover placeholder the script does not own fails loudly', async () => {
  await inTemp(async (file) => {
    const text = await readFile('wrangler.jsonc', 'utf8');
    const id = readConfig('wrangler.jsonc', 'staging').kv_namespaces[0].id;
    await writeFile(file, text.replace(`"${id}"`, '"REPLACE_WITH_SOMETHING_ELSE"'));
    await assert.rejects(main('staging', { file, readConfig, api: noApi, log: quiet }), /still has placeholders for staging: REPLACE_WITH_SOMETHING_ELSE/);
  });
});

test('an API failure explains the token permission and leaks no token', async () => {
  const api = client({
    token: 'fake-token',
    account: 'acct',
    fetchFn: async () => Response.json({ success: false, errors: [{ code: 10000, message: 'Authentication error' }] }, { status: 403 }),
  });
  await assert.rejects(api.list(), (err) => /Workers KV Storage > Edit/.test(err.message) && !err.message.includes('fake-token'));
});
