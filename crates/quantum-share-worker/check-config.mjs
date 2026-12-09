// Fails unless wrangler.jsonc resolves to the expected public URL and routes for an environment.
// Run by CI after the dry-run deploys, and by the deploy workflow before a real one.
//   node check-config.mjs production
import { unstable_readConfig } from 'wrangler';

const expected = {
  staging: {
    url: 'https://quantum-share-staging.brainfish-pty-ltd.workers.dev',
    workersDev: true,
    routes: [],
  },
  production: {
    url: 'https://share.brainfish.ai',
    workersDev: false,
    routes: [{ pattern: 'share.brainfish.ai/*', zone_name: 'brainfi.sh' }],
  },
};

const env = process.argv[2];
const want = expected[env];
if (!want) {
  console.error(`usage: node check-config.mjs ${Object.keys(expected).join('|')}`);
  process.exit(2);
}

const config = unstable_readConfig({ config: 'wrangler.jsonc', env });
const got = {
  url: config.vars?.PUBLIC_URL,
  workersDev: config.workers_dev,
  routes: (config.routes ?? []).map((r) => (typeof r === 'string' ? { pattern: r } : r)),
};
console.log(`${env}: ${JSON.stringify(got)}`);
if (JSON.stringify(got) !== JSON.stringify(want)) {
  console.error(`::error::wrangler.jsonc ${env} should resolve to ${JSON.stringify(want)}`);
  process.exit(1);
}
