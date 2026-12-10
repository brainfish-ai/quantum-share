# Deploying to Cloudflare

Quantum Share runs on Cloudflare Workers at https://share.brainfish.ai. The self-hosted stack (axum, Redis
and nginx, in `docker-compose.yml`) still works and serves the same API; this page covers Cloudflare only.

## How it fits together

One Worker, `crates/quantum-share-worker`, written in Rust with [workers-rs](https://github.com/cloudflare/workers-rs):

- `/api/*` and `/health` go to the same axum router as the self-hosted server (`crates/quantum-share-server`),
  so the web app and the `qshare` CLI work against either.
- Everything else is the web app, served from Workers static assets. The Worker adds the CSP, HSTS and other
  security headers to every response, and `X-Robots-Tag: noindex, nofollow` to secret, request and reply pages
  (`/s/*`, `/r/*`, `/requests/*`) and the API.
- Each secret and each request has its own Durable Object (`SecretObject`, `RequestObject`). It holds the
  metadata, expiry and counters, and makes every state change. A one-time open reads and deletes in a single
  storage turn, and a Durable Object handles one event at a time, so two people opening the link at once can't
  both get it. An alarm at the expiry time deletes everything.
- Ciphertexts up to 64 KiB stay in the Durable Object. Larger ones (files, mostly) go to the R2 bucket
  `quantum-share-secrets`, and are deleted when the secret is opened, revoked or expires. A lifecycle rule on
  the bucket deletes anything older than 8 days in case a delete is ever missed.
- Email goes through Resend's HTTP API.

The browser encrypts everything before upload, so R2, the Durable Objects and the logs only ever hold
ciphertext. Keys travel in the URL fragment, which browsers don't send to servers.

Request bodies are capped at 15 MiB, which fits a 10 MB file after base64 and JSON. Cloudflare accepts request
bodies up to 100 MB on every plan, so uploads go straight through the Worker; presigned or multipart uploads
aren't needed.

## What to create in Cloudflare

Do these once, in the Cloudflare account that will own the Worker.

### 1. R2 buckets

```bash
cd crates/quantum-share-worker && npm ci
npx wrangler r2 bucket create quantum-share-secrets
npx wrangler r2 bucket create quantum-share-secrets-staging
# Secrets live at most 7 days, so anything older than 8 days was missed and can go.
npx wrangler r2 bucket lifecycle add quantum-share-secrets expire-missed-ciphertext --expire-days 8 -y
npx wrangler r2 bucket lifecycle add quantum-share-secrets-staging expire-missed-ciphertext --expire-days 8 -y
```

Leave public access and custom domains off for both buckets. Only the Worker reads them.

You don't need to create anything else by hand. The first deploy creates the Workers (`quantum-share-staging`
and `quantum-share-production`), their Durable Object classes (migration `v1`) and the rate limits
(`ratelimits` in `wrangler.jsonc`).

### 2. The SaaS zone and the custom hostname

brainfish.ai's DNS is on Vercel, so share.brainfish.ai is served as a
[Cloudflare for SaaS](https://developers.cloudflare.com/cloudflare-for-platforms/cloudflare-for-saas/) custom
hostname on a zone that is already on Cloudflare: `brainfi.sh`, the SaaS zone below. Any zone in the account would
work, and the Free plan includes 100 custom hostnames. If you move to another zone, change `zone_name` in
`wrangler.jsonc` and the expected route in `crates/quantum-share-worker/check-config.mjs`.

The other ways to get a Cloudflare-served subdomain without moving brainfish.ai's DNS need a bigger plan: a
subdomain zone needs Enterprise, and a partial (CNAME) setup of brainfish.ai needs Business. Cloudflare for SaaS
is the option that works on Free and Pro.

In the SaaS zone:

1. Turn on Cloudflare for SaaS: **SSL/TLS** > **Custom Hostnames** > **Enable**.
2. Add the fallback origin record. It has no real origin; the Worker answers every request:

   | Type | Name | Content | Proxy |
   | --- | --- | --- | --- |
   | AAAA | `qs-origin` | `100::` | Proxied |

3. On the **Custom Hostnames** page, set the fallback origin to `qs-origin.<saas-zone>` and wait until it shows
   **Active**.
4. Select **Add Custom Hostname**:
   - Hostname: `share.brainfish.ai`
   - Minimum TLS version: 1.2
   - Certificate validation method: **TXT**

   Or with the API:

   ```bash
   curl -X POST "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/custom_hostnames" \
     -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"hostname":"share.brainfish.ai","ssl":{"method":"txt","type":"dv","settings":{"min_tls_version":"1.2"}}}'
   # The first response can leave out the TXT values; fetch them again after a few seconds:
   curl "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/custom_hostnames?hostname=share.brainfish.ai" \
     -H "Authorization: Bearer $TOKEN"
   ```

5. Copy the TXT values it gives you: one for hostname ownership (`ownership_verification`) and one or two for the
   certificate (`ssl.validation_records`). They go in Vercel; see [DNS records](#dns-records-in-vercel).

The production deploy adds the Worker route `share.brainfish.ai/*` on zone `brainfi.sh` (the `routes` entry in
`wrangler.jsonc`), so there's no route to create by hand. Until that first deploy, share.brainfish.ai answers
522, because Cloudflare has nowhere to send it: the fallback origin `100::` is a placeholder. CI and the deploy
workflow both run `node check-config.mjs production`, which fails if the production route, `workers_dev` or
`PUBLIC_URL` drift.

#### Certificate authority

brainfish.ai has CAA records that allow only `pki.goog` (Google Trust Services), `letsencrypt.org` and
`sectigo.com`. Cloudflare issues custom hostname certificates from Google Trust Services, Let's Encrypt or
SSL.com, so the certificate must come from one of the first two.

Only Enterprise plans can pick the CA for a custom hostname. On other plans, Cloudflare uses its default CA
choice, which checks CAA records first and only requests from a CA they allow. With brainfish.ai's CAA records,
that means Google Trust Services or Let's Encrypt; SSL.com is never used.

One thing can change that: CAA lookups follow CNAMEs, so if the SaaS zone has CAA records on `qs-origin`, they
apply to share.brainfish.ai instead of brainfish.ai's. Keep the SaaS zone free of CAA records, or make sure any
it has allow only `pki.goog` and `letsencrypt.org`.

Once the certificate is active, check who issued it:

```bash
openssl s_client -connect share.brainfish.ai:443 -servername share.brainfish.ai </dev/null 2>/dev/null \
  | openssl x509 -noout -issuer
# issuer=C=US, O=Google Trust Services, CN=WE1   (or O=Let's Encrypt)
```

### 3. API token for deploys

Create a token at **My Profile** > **API Tokens** > **Create Custom Token**:

| Scope | Permission |
| --- | --- |
| Account > Workers Scripts | Edit |
| Account > Workers R2 Storage | Edit |
| Account > Workers KV Storage | Edit, only if a Slack KV ID in `wrangler.jsonc` is a `REPLACE_WITH_*` marker |
| Account > Account Settings | Read |
| Zone > Workers Routes | Edit, for the SaaS zone only |
| Zone > Zone | Read, for the SaaS zone only |

Durable Objects and rate limits are covered by Workers Scripts.

### 4. Turnstile (optional)

To put a human check on creating secrets, emailing links and creating requests, add a Turnstile widget for
`share.brainfish.ai` in **Turnstile** > **Add widget** (mode: Managed). You get a site key and a secret key.

With Turnstile on, the API refuses those requests without a token, so the `qshare` CLI can still open secrets
and reply to requests but can't create secrets or requests on that server. Leave it off unless abuse makes it
necessary.

## GitHub secrets and variables

In the repository's **Settings** > **Secrets and variables** > **Actions**:

| Name | Kind | Needed for | Value |
| --- | --- | --- | --- |
| `CLOUDFLARE_API_TOKEN` | Secret | Both | The token from step 3 |
| `CLOUDFLARE_ACCOUNT_ID` | Secret | Both | The account ID, from the dashboard sidebar |
| `RESEND_API_KEY` | Secret | Email | A Resend API key with sending access for `share.brainfish.ai` |
| `TURNSTILE_SECRET_KEY` | Secret | Turnstile | The widget's secret key |
| `SLACK_CLIENT_ID` | Secret | Slack | Slack app > **Basic Information** > **App Credentials** > **Client ID** |
| `SLACK_CLIENT_SECRET` | Secret | Slack | The same section, **Client Secret** |
| `SLACK_SIGNING_SECRET` | Secret | Slack | The same section, **Signing Secret** |
| `STAGING_PUBLIC_URL` | Variable | Optional | Overrides staging's `PUBLIC_URL`, which `wrangler.jsonc` sets to https://quantum-share-staging.brainfish-pty-ltd.workers.dev |
| `TURNSTILE_SITE_KEY` | Variable | Turnstile | The widget's site key |

The deploy workflow uses GitHub environments named `staging` and `production`. Create `production` yourself
before the first release, with required reviewers, as [docs/releasing.md](releasing.md#one-time-setup)
describes; otherwise GitHub creates it on the first run with no protection.

Email needs both `RESEND_API_KEY` and a `PUBLIC_URL`, because links in emails are built from `PUBLIC_URL` and
never from the request's Host header. Without either, the web app hides the email options, the API answers
`503 email_unavailable`, and the Worker logs a warning when a key is set without a URL. After each deploy the
workflow fails if `RESEND_API_KEY` is set but `/api/config` reports email off. Without both Turnstile values,
Turnstile is off.

## DNS records in Vercel

Add these in Vercel under brainfish.ai's DNS records. Nothing else in brainfish.ai changes, and the existing
Resend records (`send.share` MX and TXT, `resend._domainkey.share` TXT) stay as they are.

| Name | Type | Value | Purpose |
| --- | --- | --- | --- |
| `share` | CNAME | `qs-origin.<saas-zone>` | Sends traffic for share.brainfish.ai to Cloudflare |
| `_cf-custom-hostname.share` | TXT | `ownership_verification.value` from step 2 | Proves the hostname is ours |
| `_acme-challenge.share` | TXT | each `ssl.validation_records[].txt_value` from step 2 | Lets the CA issue the certificate |

Google Trust Services and Let's Encrypt can each give a validation token, so `_acme-challenge.share` may need two
TXT records with the same name. Add every value Cloudflare lists.

When **Custom Hostnames** shows both the hostname and its certificate as **Active**, you can delete the two TXT
records. Cloudflare renews the certificate over the CNAME. Keep them if you'd rather renewals not depend on it.

## Deploying

`.github/workflows/deploy.yml` builds the web app and the Worker and runs `wrangler deploy`:

- **Staging**: every push to `main`. Served at https://quantum-share-staging.brainfish-pty-ltd.workers.dev.
- **Production**: each release, after a reviewer approves the `production` environment
  ([docs/releasing.md](releasing.md)). **Actions** > **Deploy** > **Run workflow** > `production` also works, with
  a tag in **ref**. Served at https://share.brainfish.ai.

Secrets are uploaded with each deploy, from the GitHub secrets, through a file only the deploy step can read.

Slack needs nothing else by hand ([docs/slack.md](slack.md)). Each deploy also:

- Checks the Slack KV namespaces (`scripts/ensure-kv.mjs`). Their IDs (`quantum-share-<env>-SLACK_WORKSPACES` and
  `-SLACK_NONCES`) are committed in `wrangler.jsonc`, so normally this makes no Cloudflare API call. For a new
  account, put back a `REPLACE_WITH_STAGING_*_ID` or `REPLACE_WITH_PROD_*_ID` marker: the step then finds or
  creates the namespace and fills in its ID in the runner's checkout, which needs the token's Workers KV Storage:
  Edit permission. Either way the step fails if a placeholder is left.
- Makes `SLACK_TOKEN_ENCRYPTION_KEY` (32 random bytes, hex) the first time all three Slack secrets are set, and
  never replaces it, because a new key couldn't decrypt the bot tokens already stored. If the key is lost on
  purpose, delete it with `wrangler secret delete`, deploy, and have each workspace reinstall the app.
- Leaves Slack off if the three GitHub secrets aren't all set. The rest of the site deploys and works, and
  `/slack/*` answers `503 {"error":"slack_not_configured"}`.

After a deploy the workflow compares the live site with the build. New files can take a minute to reach every
Cloudflare location, so a mismatch is retried for two minutes before the deploy is marked failed.
After deploying, the workflow checks `/health` and `/api/config` on the public URL, so the first production run
fails until the DNS records are in and the certificate is active.

The first time, in this order:

1. Create the R2 buckets, the token and the GitHub secrets.
2. Push to `main` (or run the workflow for `staging`) and check that staging works, including email.
3. Set up the SaaS zone and custom hostname, add the DNS records in Vercel, and wait for both to be **Active**.
4. Create the `production` environment and cut the first release.

To roll back: `npx wrangler rollback --env production` from `crates/quantum-share-worker`, or pick an earlier
version under **Workers & Pages** > **quantum-share-production** > **Deployments**.

## Runtime settings

Set in `wrangler.jsonc` (`vars`) or by the deploy workflow:

| Name | Kind | Default | Meaning |
| --- | --- | --- | --- |
| `PUBLIC_URL` | Var | `https://share.brainfish.ai` in production | Base of links in emails. Links never come from the request's Host header. |
| `EMAIL_FROM` | Var | `Quantum Share <noreply@share.brainfish.ai>` | Sender address. The Resend domain `share.brainfish.ai` is verified. |
| `RESEND_API_KEY` | Secret | none | Turns on email |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | Var, Secret | none | Turn on Turnstile; both are needed |
| `CLIENT_IP_HEADER` | Var | `cf-connecting-ip` | Header with the client address, for rate limits |

Rate limits are in `wrangler.jsonc`: 30 creates (secrets, requests and replies) and 5 emails per minute per IP,
counted per Cloudflare location. Each secret can be emailed 3 times.

## What is stored and logged

| Where | What | How long |
| --- | --- | --- |
| Durable Object | Secret metadata (mode, expiry, opens once, has passphrase, is a file), ciphertext up to 64 KiB, email count | Until opened (if one-time), revoked or expired |
| Durable Object | Request public key, collection token, reply ciphertext up to 64 KiB | Until collected, revoked or expired |
| Durable Object | The requester's email address, if they asked to be notified | Until the notice is sent, or the request ends |
| R2 | Ciphertexts over 64 KiB | Until opened (if one-time), revoked or expired; at most 8 days |
| Workers Logs | Request method, path (which contains the secret ID), status, timing | Cloudflare's log retention |

Email addresses for "Email the link" are used for one send and never stored. Request bodies aren't logged, and
the Worker logs no addresses, keys or ciphertext.

## Local development

```bash
cd web && npm ci && npm run wasm && npm run build && cd ..
cargo install worker-build --locked
cd crates/quantum-share-worker && npm ci
npx wrangler dev        # http://localhost:8787, with local R2 and Durable Objects
```

To try email locally, run the mock Resend server and point the Worker at it:

```bash
node web/e2e/mock-resend.mjs &
npx wrangler dev --var PUBLIC_URL:http://127.0.0.1:8787 --var RESEND_API_KEY:test \
  --var RESEND_API_URL:http://127.0.0.1:4010/emails --ip 127.0.0.1
```

The e2e suite runs against it with `QS_WEB_URL=http://127.0.0.1:8787 MOCK_RESEND_URL=http://127.0.0.1:4010/emails
npx playwright test` from `web/`. CI does this on every push, as well as against the self-hosted stack.
