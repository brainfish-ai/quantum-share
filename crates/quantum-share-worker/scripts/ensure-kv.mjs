// Makes sure the Slack KV namespaces exist for a deploy target, then writes their IDs into
// wrangler.jsonc in the CI workspace. The deploy workflow runs it before `wrangler deploy`:
//   node scripts/ensure-kv.mjs production
//
// The repository keeps marker IDs (REPLACE_WITH_STAGING_*_ID, REPLACE_WITH_PROD_*_ID) so that
// nothing account-specific is committed. This script looks the namespaces up by title, creates
// them only when they are missing (so reruns reuse them), swaps the markers for the real IDs and
// fails if any marker is left in the resolved config for that target. It uses
// CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID, and never prints either.
import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

// Binding name -> the marker's middle part. A marker reads REPLACE_WITH_<PREFIX>_<part>_ID.
export const BINDINGS = { SLACK_WORKSPACES: 'WORKSPACES', SLACK_NONCES: 'NONCES' };
export const PREFIX = { staging: 'STAGING', production: 'PROD' };

// `wrangler kv namespace create SLACK_NONCES --env staging` titles it <worker>-<binding>, and the
// worker is quantum-share-<env>. Using the same title means hand-made namespaces are reused.
export const title = (env, binding) => `quantum-share-${env}-${binding}`;
export const marker = (env, binding) => `REPLACE_WITH_${PREFIX[env]}_${BINDINGS[binding]}_ID`;

export function client({ token, account, base = 'https://api.cloudflare.com/client/v4', fetchFn = fetch }) {
  const call = async (method, path, body) => {
    const res = await fetchFn(`${base}/accounts/${account}/storage/kv/namespaces${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok || json.success === false) {
      const why = (json.errors ?? []).map((e) => `${e.message} [code: ${e.code}]`).join('; ') || res.statusText;
      const hint = res.status === 401 || res.status === 403
        ? ' The API token needs Account > Workers KV Storage > Edit (docs/deploy-cloudflare.md).'
        : '';
      throw new Error(`Cloudflare KV API ${method} ${path || '/'} failed (${res.status}): ${why}.${hint}`);
    }
    return json;
  };
  return {
    async list() {
      const all = [];
      for (let page = 1; ; page++) {
        const json = await call('GET', `?per_page=100&page=${page}`);
        all.push(...json.result);
        if (page >= (json.result_info?.total_pages ?? 1)) return all;
      }
    },
    create: (name) => call('POST', '', { title: name }).then((j) => j.result),
  };
}

// Returns the ID of the namespace called `name`, creating it if there is none.
export async function ensure(api, name, log = console.log) {
  const find = async () => (await api.list()).filter((n) => n.title === name);
  let found = await find();
  if (found.length === 0) {
    try {
      const made = await api.create(name);
      log(`Created KV namespace ${name}`);
      return made.id;
    } catch (err) {
      // Lost a race with another run: use what it made. Anything else is a real failure.
      found = await find();
      if (found.length === 0) throw err;
    }
  }
  if (found.length > 1) {
    throw new Error(`There are ${found.length} KV namespaces called ${name}. Delete the extras, so the deploy knows which to use.`);
  }
  log(`Using existing KV namespace ${name}`);
  return found[0].id;
}

// Swaps each marker for its ID. Throws if a marker is missing, which means wrangler.jsonc changed
// shape and this script needs to follow.
export function substitute(text, env, ids) {
  let out = text;
  for (const binding of Object.keys(BINDINGS)) {
    const m = marker(env, binding);
    if (!out.includes(`"${m}"`)) throw new Error(`wrangler.jsonc has no "${m}" for ${binding}`);
    out = out.replaceAll(`"${m}"`, JSON.stringify(ids[binding]));
  }
  return out;
}

// What is left to fix in a resolved config: any marker or local placeholder, anywhere in it.
export function leftovers(config) {
  return [...JSON.stringify(config).matchAll(/REPLACE_WITH_[A-Z_]+|placeholder_local_[a-z_]+/g)].map((m) => m[0]);
}

export async function main(env, { file = 'wrangler.jsonc', readConfig, api, log = console.log } = {}) {
  if (!PREFIX[env]) throw new Error(`usage: node scripts/ensure-kv.mjs ${Object.keys(PREFIX).join('|')}`);
  const ids = {};
  for (const binding of Object.keys(BINDINGS)) ids[binding] = await ensure(api, title(env, binding), log);
  await writeFile(file, substitute(await readFile(file, 'utf8'), env, ids));

  // Read it back the way wrangler will, which also proves the file is still valid JSONC.
  const config = readConfig(file, env);
  const bound = Object.fromEntries((config.kv_namespaces ?? []).map((k) => [k.binding, k.id]));
  for (const binding of Object.keys(BINDINGS)) {
    if (bound[binding] !== ids[binding]) throw new Error(`${binding} resolves to the wrong KV namespace for ${env}`);
  }
  const left = leftovers(config);
  if (left.length) throw new Error(`wrangler.jsonc still has placeholders for ${env}: ${[...new Set(left)].join(', ')}`);
  log(`KV namespaces are set for ${env}: ${Object.keys(BINDINGS).join(', ')}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { CLOUDFLARE_API_TOKEN: token, CLOUDFLARE_ACCOUNT_ID: account } = process.env;
  if (!token || !account) {
    console.error('::error::CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID must be set');
    process.exit(1);
  }
  const { unstable_readConfig } = await import('wrangler');
  main(process.argv[2], {
    api: client({ token, account }),
    readConfig: (file, env) => unstable_readConfig({ config: file, env }),
  }).catch((err) => {
    console.error(`::error::${err.message}`);
    process.exit(1);
  });
}
