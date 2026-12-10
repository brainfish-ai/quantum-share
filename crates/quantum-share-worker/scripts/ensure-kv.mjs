// Checks the Slack KV namespace IDs for a deploy target before `wrangler deploy`:
//   node scripts/ensure-kv.mjs production
//
// wrangler.jsonc has the real IDs committed, and then this only checks that no placeholder is left,
// with no Cloudflare API call (so the deploy token needs no KV permission). If a binding has a
// marker ID instead (REPLACE_WITH_STAGING_*_ID, REPLACE_WITH_PROD_*_ID), it looks the namespace up
// by title, creates it only when it's missing (so reruns reuse it) and writes its ID into
// wrangler.jsonc in the CI workspace. That path uses CLOUDFLARE_API_TOKEN and
// CLOUDFLARE_ACCOUNT_ID, never prints either, and needs Workers KV Storage: Edit.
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

// The bindings whose ID is still a marker for this target.
export function pending(text, env) {
  return Object.keys(BINDINGS).filter((binding) => text.includes(`"${marker(env, binding)}"`));
}

// Swaps the marker of each binding in `ids` for its ID. Throws if a marker is missing.
export function substitute(text, env, ids) {
  let out = text;
  for (const [binding, id] of Object.entries(ids)) {
    const m = marker(env, binding);
    if (!out.includes(`"${m}"`)) throw new Error(`wrangler.jsonc has no "${m}" for ${binding}`);
    out = out.replaceAll(`"${m}"`, JSON.stringify(id));
  }
  return out;
}

// What is left to fix in a resolved config: any marker or local placeholder, anywhere in it.
export function leftovers(config) {
  return [...JSON.stringify(config).matchAll(/REPLACE_WITH_[A-Z_]+|placeholder_local_[a-z_]+/g)].map((m) => m[0]);
}

// `api` is a function that returns the KV client, so it's only made (and the token only needed)
// when there is a namespace to look up.
export async function main(env, { file = 'wrangler.jsonc', readConfig, api, log = console.log } = {}) {
  if (!PREFIX[env]) throw new Error(`usage: node scripts/ensure-kv.mjs ${Object.keys(PREFIX).join('|')}`);
  const text = await readFile(file, 'utf8');
  const todo = pending(text, env);
  const ids = {};
  if (todo.length) {
    const kv = api();
    for (const binding of todo) ids[binding] = await ensure(kv, title(env, binding), log);
    await writeFile(file, substitute(text, env, ids));
  }

  // Read it back the way wrangler will, which also proves the file is still valid JSONC.
  const config = readConfig(file, env);
  const bound = Object.fromEntries((config.kv_namespaces ?? []).map((k) => [k.binding, k.id]));
  for (const binding of Object.keys(BINDINGS)) {
    if (!bound[binding]) throw new Error(`${binding} has no KV namespace for ${env}`);
    if (ids[binding] && bound[binding] !== ids[binding]) throw new Error(`${binding} resolves to the wrong KV namespace for ${env}`);
  }
  const left = leftovers(config);
  if (left.length) throw new Error(`wrangler.jsonc still has placeholders for ${env}: ${[...new Set(left)].join(', ')}`);
  log(todo.length
    ? `KV namespaces are set for ${env}: ${Object.keys(BINDINGS).join(', ')}`
    : `KV namespaces for ${env} are in wrangler.jsonc already, nothing to set up`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { CLOUDFLARE_API_TOKEN: token, CLOUDFLARE_ACCOUNT_ID: account } = process.env;
  const api = () => {
    if (!token || !account) throw new Error('CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID must be set to set up KV namespaces');
    return client({ token, account });
  };
  const { unstable_readConfig } = await import('wrangler');
  main(process.argv[2], {
    api,
    readConfig: (file, env) => unstable_readConfig({ config: file, env }),
  }).catch((err) => {
    console.error(`::error::${err.message}`);
    process.exit(1);
  });
}
