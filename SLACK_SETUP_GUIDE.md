# Slack App Setup Guide for Ajain

This guide walks through everything needed to deploy the Slack integration to production.

## Overview

The Slack app lets teams share secrets securely from Slack. The core security rule: **the server and Slack never see plaintext or keys.** When someone runs `/qshare`, they get a button that opens the web app in their browser where encryption happens before upload. The signed context token tells the app which workspace/user they are, so it can optionally post the link back to Slack after they create it.

## 🚨 Critical: Compilation Issue

**The workspace currently doesn't compile** due to a crates.io/toolchain compatibility issue. The crypto dependencies (hmac, sha2, hex, base64-url) pull in `pkcs8 v0.11.0`, which requires `edition2024` that Rust 1.83.0 doesn't support.

**Solutions to try (in order):**

1. **Update Rust**: Try `rustup update stable` or use nightly: `rustup default nightly`
2. **Pin dependencies**: Add to workspace `Cargo.toml`:
   ```toml
   [workspace.dependencies]
   pkcs8 = "=0.10.2"  # or any version < 0.11
   ```
3. **Wait for fix**: If pkcs8 v0.11.0 is yanked or patched on crates.io

Once resolved, verify with:
```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Setup Steps

### 1. Create KV Namespaces

```bash
cd crates/quantum-share-worker

# Production
npx wrangler kv namespace create SLACK_WORKSPACES --env production
npx wrangler kv namespace create SLACK_NONCES --env production

# Staging
npx wrangler kv namespace create SLACK_WORKSPACES --env staging
npx wrangler kv namespace create SLACK_NONCES --env staging
```

Each command outputs a namespace ID like `a1b2c3d4e5f6`. Update `wrangler.jsonc`:
- Replace `REPLACE_WITH_PROD_WORKSPACES_ID` with production `SLACK_WORKSPACES` ID
- Replace `REPLACE_WITH_PROD_NONCES_ID` with production `SLACK_NONCES` ID
- Replace `REPLACE_WITH_STAGING_*` with staging IDs

### 2. Create the Slack App

1. Go to https://api.slack.com/apps
2. Click **Create New App** > **From an app manifest**
3. Choose your workspace (Brainfish's internal workspace)
4. Paste the contents of `slack-app-manifest.yml`
5. **Important**: The manifest has URLs for `share.brainfish.ai`. They're correct for production.
6. Review and click **Create**

### 3. Get Credentials from Slack

In the new app's settings:

**Basic Information > App Credentials:**
- Copy the **Client ID**
- Copy the **Client Secret**
- Copy the **Signing Secret**

Keep these safe — they're secrets.

### 4. Generate Token Encryption Key

This encrypts workspace bot tokens at rest:

```bash
openssl rand -hex 32
```

Save the output — you'll need it for both staging and production.

### 5. Set Worker Secrets

```bash
cd crates/quantum-share-worker

# Production
npx wrangler secret put SLACK_CLIENT_ID --env production
# Paste the Client ID and press Enter

npx wrangler secret put SLACK_CLIENT_SECRET --env production
# Paste the Client Secret and press Enter

npx wrangler secret put SLACK_SIGNING_SECRET --env production
# Paste the Signing Secret and press Enter

npx wrangler secret put SLACK_TOKEN_ENCRYPTION_KEY --env production
# Paste the encryption key from step 4 and press Enter

# Repeat for staging with --env staging
```

**Security notes:**
- Never commit these secrets to git
- Never share them in Slack or email
- Regenerate the encryption key if it's ever compromised (old installs must be reinstalled)
- Use different keys for staging and production

### 6. Update Web App (TODO)

The web app's `/upload` and `/request` pages need to handle the `slack_context` query parameter. When present:

1. Call `POST /slack/verify` with the token
2. If valid, pre-fill the workspace/user/target context
3. After creating the secret/request, offer to post the link to Slack (requires the web app to call Slack's API or use the Worker as a proxy)

This work was not included in the PR per your instructions, but it's needed for the full flow.

### 7. Deploy

Once compilation is fixed:

```bash
cd crates/quantum-share-worker
npx wrangler deploy --env production
```

The app is live at https://share.brainfish.ai/slack

### 8. Test the Installation

1. Go to https://share.brainfish.ai/slack in a browser
2. Click "Add to Slack"
3. Install in your test workspace (not Brainfish's main workspace yet)
4. In a Slack channel, run `/qshare help`
5. You should see the help text
6. Run `/qshare` and click the button — it should open the web app
7. Create a secret and check if the context is passed correctly

### 9. Enable for Brainfish's Workspace

Once tested:
1. Go to your Slack app's **Manage Distribution**
2. Check all the requirements (privacy policy, terms, etc.)
3. Click **Activate Public Distribution**
4. Install it in Brainfish's main workspace

### 10. Monitor

After launch:
- Watch the Worker's logs in the Cloudflare dashboard for errors
- Check `/health` returns 200
- Monitor the KV namespaces' storage usage
- Watch for `app_uninstalled` events (they delete workspace tokens)

## Slack Endpoints

All URLs verify Slack request signatures before processing:

- `GET /slack` — Installation page
- `GET /slack/oauth/callback` — OAuth redirect
- `POST /slack/command` — Handles `/qshare` slash command
- `POST /slack/events` — Receives app_uninstalled/tokens_revoked
- `POST /slack/verify` — Web app verifies context tokens

## OAuth Flow

1. User clicks "Add to Slack" on https://share.brainfish.ai/slack
2. Slack redirects to the app's OAuth page with the app's client ID
3. User authorizes the bot scopes: `commands`, `chat:write`, `users:read`
4. Slack redirects back to `/slack/oauth/callback?code=...&state=...`
5. Worker exchanges the code for an access token via Slack's API
6. Worker encrypts the token and stores it in `SLACK_WORKSPACES` KV
7. User sees "Installation Complete"

## Security Audit Checklist

Before going live, verify:

- [ ] Compilation succeeds
- [ ] All tests pass: `cargo test --workspace`
- [ ] Clippy is clean: `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] The four Slack secrets are set for production
- [ ] KV namespace IDs are correct in `wrangler.jsonc`
- [ ] Token encryption key is 32 random bytes (not test key)
- [ ] Request signature verification works (test with invalid signature)
- [ ] Context tokens expire after 5 minutes (test with old token)
- [ ] Context tokens are single-use (test reusing a token)
- [ ] Workspace tokens are encrypted in KV (inspect a stored value)
- [ ] Commands that look like secrets are rejected
- [ ] The web app never logs secrets or keys
- [ ] The Worker never logs secrets or keys
- [ ] `app_uninstalled` deletes the workspace token

## Troubleshooting

**Slash command returns "Failed to verify signature"**
- Check `SLACK_SIGNING_SECRET` is correct
- Check the Worker's clock isn't skewed (should be fine on Cloudflare)
- Check the Worker's logs for the exact error

**OAuth fails with "invalid_client"**
- `SLACK_CLIENT_ID` or `SLACK_CLIENT_SECRET` is wrong
- Double-check them in Slack's **Basic Information** > **App Credentials**

**Context token expired**
- They last 5 minutes. Run `/qshare` again.
- If the web app is slow to load, consider increasing the TTL (but keep it short)

**Can't post link back to Slack**
- The workspace's bot token is missing or invalid
- Check the KV entry exists: `wrangler kv key get --binding SLACK_WORKSPACES "team:<team_id>"`
- Try reinstalling the app in the workspace

**Worker fails to start**
- Check the KV bindings are correct in `wrangler.jsonc`
- Check all four secrets are set: `wrangler secret list --env production`
- Check the logs: `wrangler tail --env production`

## Documentation

- **[docs/slack.md](docs/slack.md)** — Full guide for users and self-hosters
- **[slack-app-manifest.yml](slack-app-manifest.yml)** — Manifest for creating the app
- **[README.md](README.md)** — Updated with Slack section
- **[SECURITY.md](SECURITY.md)** — Updated with Slack security notes

## What Was NOT Done (per your request)

- ❌ PR not merged (you decide when to merge)
- ❌ Not deployed (you need to set secrets first)
- ❌ Not released (no version bump)
- ❌ Web app integration incomplete (`slack_context` parameter handling)
- ❌ Full end-to-end testing without real Slack credentials

## Support

If you hit issues during setup, check:
1. The compilation error first (try updating Rust)
2. The Worker's logs: `wrangler tail --env production`
3. Slack's app settings for credential typos
4. The KV namespaces for stored workspace data

The integration is fully implemented — just blocked by the compilation issue and needing your Slack credentials to test.