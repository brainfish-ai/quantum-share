# Slack Integration

Quantum Share can be installed as a Slack app to share secrets directly from Slack.

**Supported Deployments:**
- Cloudflare Worker (`quantum-share-worker`) - full support
- Self-hosted API (`quantum-share-api`) - full support (requires Redis)

## Security Note: Link Sharing Transit

When you post a secret link to Slack from the share page (`/qshare` > **Open Quantum Share**):

- The **full URL including the key fragment** passes through the Worker and Slack in transit
- This is inherent to posting any link in Slack - the complete URL must be transmitted
- The link works like any other share link: recipient opens it, browser decrypts client-side
- The stored ciphertext remains zero-knowledge (server never decrypts)

The key fragment travels in the URL for all Slack-posted links. This is by design: Slack must receive the complete URL to post it.

## How it works

### Request Flow (Recommended)

**When you mention a user: `/qshare @user`**

This DM-based flow uses post-quantum encryption where only the recipient's browser holds the decryption key:

1. **Bot DMs the recipient** with a "Receive securely" button containing a signed 24-hour token
2. **Recipient clicks button** → Opens web app → Browser generates ML-KEM-768 + X25519 keypair → Private key stays in browser → Server stores only public key
3. **Bot DMs the sender** "@user is ready" with a "Send secret" button containing a signed 24-hour token
4. **Sender clicks button** → Opens web app with recipient's public key fingerprint → Sender's browser encrypts to recipient's public key → Server stores only ciphertext
5. **Bot DMs the recipient** "Your secret is ready" with "Open secret" button containing a signed 24-hour token
6. **Recipient clicks button** → Opens web app → Recipient's browser decrypts with its stored private key → Secret is burned (deleted from server) after opening

**Security verification**: Both pages show a short safety code (derived from the recipient's public key fingerprint). The sender and recipient should verify they see the same code. This protects against man-in-the-middle attacks even if the server is compromised.

**Nudges**: If the recipient hasn't clicked "Receive securely" after 2 hours (or half the expiry, whichever is shorter), the bot sends ONE reminder threaded on the original DM. If the secret is ready but unopened, the recipient gets ONE reminder with a fresh "Open secret" button.

**Receipts**: Bot DMs the sender when the recipient opens the secret or when it expires unopened.

### Link Sharing (`/qshare`)

`/qshare` with nothing after it replies, only to you, with one line and one button:

> **Share a secret securely**
> [Open Quantum Share]
> Tip: `/qshare @user` to request a secret from someone.

The button opens the share page for the conversation you ran the command in. Your browser encrypts the secret, and then you choose:

- **Post to channel / Send DM**: posts the link into that conversation. The complete URL including the key fragment passes through Slack and our server in transit (see "Security Note" above); the page says so before you post.
- **Copy link instead**: manual paste. The key never passes through Slack or our server.

The post goes through the command's `response_url`, which Slack gives every slash command for replying where it was run. That works in DMs and private channels, where the bot isn't a member and couldn't post itself. The `response_url` travels in the button's context token, encrypted with `SLACK_TOKEN_ENCRYPTION_KEY`, so the browser can't read or use it, and only `https://hooks.slack.com/` URLs are accepted. `/qshare #channel` (a different channel) posts with the bot, which needs to be in a private channel.

If a post fails, the page says why: the workspace isn't connected (`workspace_not_installed`), the app needs adding again (`workspace_reinstall_needed`), the button was used or expired (`token_used`, `token_expired`), or Slack refused it (`slack_error`, with Slack's code such as `not_in_channel`).

### Commands

- `/qshare` - Open the share page (one button)
- `/qshare @user` - Request flow
- `/qshare help` - The full explanation

## Security

Secrets are encrypted in your browser. Quantum Share stores only ciphertext, and each link opens once.

- **Input validation**: The app refuses to process commands containing text that looks like it might contain secrets (long strings, words like "password"/"secret"/"token"/"key") and tells the user to use the button instead, which opens the web app where encryption happens before upload.

- **Encryption happens in the browser**: Both share and request flows open the web app. Your browser encrypts before sending anything to the server.

- **Keys stay in the URL fragment**: Browsers don't send the part after `#` to servers, and Slack's link previews can't burn one-time secrets because the web app asks for confirmation before decrypting.

- **Context tokens are signed and short-lived**: When you click a button from `/qshare`, the app creates a signed token that identifies your workspace, your user, and optionally the target channel or person. The token expires after 5 minutes and can only be used once.

- **Workspace bot tokens are encrypted at rest**: When a workspace installs the app via OAuth, the app encrypts its bot token with XChaCha20-Poly1305 before storing it. Each token is bound to its `team_id` as associated data, uses a fresh random nonce, and includes authentication tags that reject any tampering.

- **Request signatures are verified**: Every request from Slack (slash commands, events, OAuth callback) is verified against Slack's signature with a timestamp replay window, so the app only acts on requests that came from Slack within the last 5 minutes.

- **Human verification**: Secrets created with Slack context require passing a Turnstile challenge before opening. This prevents automated Slack link unfurlers from opening one-time secrets. The check is fail-closed: if Turnstile isn't configured, the secret returns 403 Forbidden rather than bypassing the check.

- **No logging of posted links**: When you post a secret link to Slack, the app never logs the request body, the full link, or any URL fragments. Only generic error codes are logged without exposing user data.

- **Slack link unfurling is disabled**: When the app posts a secret link to Slack, it sets `unfurl_links: false` and `unfurl_media: false` to prevent Slack from fetching and previewing the link.

## Threat Model: Request Flow

The DM-based request flow provides stronger security guarantees than link sharing:

**What Slack and our server can see:**
- Signed, single-use, purpose-bound tokens (5min expiry for slash command, 24h default for DM buttons)
- Request metadata (sender/recipient user IDs, Slack team ID, flow state)
- Recipient's public key (ML-KEM-768 + X25519) - generated in recipient's browser
- Public key fingerprint - **relayed via our bot** to the sender's browser for verification
- Ciphertext encrypted to recipient's public key

**What only the recipient's browser knows:**
- Private key (generated in recipient's browser; never transmitted anywhere)
- Plaintext secret (sender encrypts it before upload; recipient decrypts it after download)
- Passphrases (if added)

**Security guarantees:**

1. **End-to-end encryption**: Only the recipient's browser can decrypt the secret. The server and Slack see only ciphertext.

2. **Post-quantum security**: Uses X-Wing (ML-KEM-768 + X25519) so the secret stays private even if someone records it now and tries to decrypt it later with a quantum computer.

3. **Safety code verification**: The sender and recipient both see an 8-character code derived from the recipient's public key fingerprint. **Important**: The fingerprint is relayed through our server and bot, so if you don't trust the server operator, compare the safety codes via another channel (like a voice call) before the sender replies.

4. **Protection against key tampering**: If someone (including a malicious server) swaps the recipient's public key, the safety codes won't match. The sender will see a different code than the recipient, exposing the attack.

5. **Limited trust in server**: Our server cannot read the secret, but it could replace the recipient's public key with its own. The safety code detects this IF both users compare it out-of-band. If they don't compare it, a malicious server operator could mount a man-in-the-middle attack.

**Attack scenarios:**

1. **Compromised server**: Can see public keys and ciphertext, but cannot decrypt without the recipient's private key. Could attempt to replace the public key with its own (detected if users compare safety codes).

2. **Compromised Slack**: DM messages contain only buttons with signed tokens. Tokens are single-use and expire after 24 hours. No plaintext or private keys transit through Slack messages.

3. **Token replay**: Tokens are consumed atomically on first use. Replaying a captured token is detected and redirects to `/expired?reason=used`.

4. **Token forgery**: Tokens are HMAC-SHA256 signed with server's signing secret. Forged tokens fail signature verification and redirect to `/expired?reason=invalid`.

5. **Wrong recipient**: Each token is bound to its purpose (Receive/Compose/Open) and Slack user ID. Using a token for the wrong purpose or as the wrong user redirects to `/expired?reason=invalid`.

6. **Link in Slack history**: There are no complete secret links in DM history. Buttons contain only single-use tokens that redirect to the web app.

7. **Nudge spam**: Each flow can be nudged exactly once, 2 hours after the last action (or half the expiry time, whichever is shorter). Nudges are threaded on the original DM and contain no key material.

8. **Automated secret collection**: Replies via Slack request flow require passing Turnstile + motorprint bot detection before the secret can be collected. This prevents automated scrapers from burning secrets through the Slack bot.

**Comparison to link sharing:**
- Link sharing: Complete URL (including key fragment) passes through Slack and server when posted. Anyone with the URL can open the secret.
- Request flow: Private key never leaves recipient's browser. Server and Slack see only public key and ciphertext. Only the specific recipient's browser can decrypt it.

**Honest assessment:**
- Against network eavesdroppers or leaked databases: Very strong protection (end-to-end encrypted, post-quantum secure)
- Against stored-key tampering by third parties: Protected (safety code detects swapped keys)
- Against a malicious server operator: Protected IF the sender and recipient compare safety codes out-of-band (e.g., via voice call). If they don't compare codes, a malicious operator could intercept the secret by replacing the recipient's public key with their own.

## Installing the app

### For users (share.brainfish.ai)

Go to https://share.brainfish.ai/slack and click "Add to Slack". The app requests these permissions:

- `commands` — to register `/qshare`
- `chat:write` — to post messages (DMs for request flow, channel posts for link sharing)
- `im:write` — to open DM channels for the request flow
- `users:read` — to look up user names for DMs

### For self-hosters

1. **Prerequisites**: The self-hosted API requires Redis for Slack integration. Set `REDIS_URL` (defaults to `redis://127.0.0.1:6379`).

2. **Create the Slack app**: Go to https://api.slack.com/apps → **Create New App** → **From an app manifest** → Paste [`slack-app-manifest.yml`](../slack-app-manifest.yml) (replace `share.brainfish.ai` with your domain in OAuth redirect URL and event subscriptions).

3. **Copy credentials**: From your Slack app's **Basic Information** > **App Credentials**, copy **Client ID**, **Client Secret**, and **Signing Secret**. Generate a 32-byte encryption key: `openssl rand -hex 32`.

4. **Set environment variables**:
   ```bash
   export REDIS_URL="redis://127.0.0.1:6379"  # or your Redis connection string
   export SLACK_CLIENT_ID="..."
   export SLACK_CLIENT_SECRET="..."
   export SLACK_SIGNING_SECRET="..."
   export SLACK_TOKEN_ENCRYPTION_KEY="..."  # hex-encoded 32-byte key from step 3
   ```

   The `/slack` routes are mounted automatically when all four `SLACK_*` environment variables are set. If any are missing, Slack integration is disabled and the server logs a warning.

5. **Configure cron**: The self-hosted API spawns a background task to process nudges every 5 minutes. No additional cron setup needed. For Worker deployment, add cron trigger to `wrangler.jsonc`:
   ```jsonc
   { "triggers": { "crons": ["*/5 * * * *"] } }
   ```

6. **Deploy**: The Slack app is now live at `https://your-domain.com/slack`. Test it in your workspace.

### For the Cloudflare Worker (share.brainfish.ai)

Add three **repository secrets** in GitHub (**Settings** > **Secrets and variables** > **Actions**), with these exact names. Copy the values from the Slack app's **Basic Information** > **App Credentials** at https://api.slack.com/apps:

| GitHub secret | Slack app setting |
| --- | --- |
| `SLACK_CLIENT_ID` | **Client ID** |
| `SLACK_CLIENT_SECRET` | **Client Secret** (click Show) |
| `SLACK_SIGNING_SECRET` | **Signing Secret** (click Show) |

Then run the Deploy workflow (it runs for staging on every push to `main`, and for production with each release). That's all. The deploy does the rest:

- **KV namespaces**: `quantum-share-<env>-SLACK_WORKSPACES` and `quantum-share-<env>-SLACK_NONCES` already exist, and their IDs are in `wrangler.jsonc`.
- **Encryption key**: it makes `SLACK_TOKEN_ENCRYPTION_KEY` itself the first time and never changes it afterwards, so installed workspaces keep working. Don't add it as a GitHub secret.
- **Cron and Durable Object**: already in `wrangler.jsonc`.
- On a new Cloudflare account, the deploy can create the KV namespaces too; see [docs/deploy-cloudflare.md](deploy-cloudflare.md).

Until all three secrets are set, Slack stays off: `/slack/*` answers `503` with `{"error":"slack_not_configured","message":"Slack not configured"}` and the rest of the site works as normal. The same GitHub secrets go to staging and production, so give staging its own Slack app if you want to test there without touching the production one.

## Uninstalling

When a workspace uninstalls the app or Slack revokes its tokens, the app receives an event and deletes the workspace's encrypted bot token. That needs **Event Subscriptions** on, with the request URL `https://share.brainfish.ai/slack/events` and the bot events `app_uninstalled` and `tokens_revoked` (the manifest has them). No other data is kept: context tokens expire after 5 minutes, and secrets and requests follow the same expiry rules as the rest of Quantum Share (1 hour to 1 week).

## Troubleshooting

**Slash command returns "Failed to verify signature"**

Check that `SLACK_SIGNING_SECRET` is set correctly and matches the **Signing Secret** in your app's **Basic Information** > **App Credentials**. Requests older than 5 minutes are rejected to prevent replay attacks.

**`/slack` answers 503 "Slack not configured"**

On the Worker, one of `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET` or `SLACK_TOKEN_ENCRYPTION_KEY` isn't set on that environment's Worker. Add the three GitHub secrets above and deploy again, which also makes the encryption key. `npx wrangler secret list --env production` shows the names that are set.

**OAuth fails with "invalid_client"**

The `SLACK_CLIENT_ID` or `SLACK_CLIENT_SECRET` is wrong or not set. Double-check them in **Basic Information** > **App Credentials**.

**Context token expired**

Context tokens last 5 minutes. If you open the web app from a `/qshare` button and wait longer than that before creating the secret, the token expires. Run `/qshare` again.

**`/qshare` says "Quantum Share isn't connected to this workspace yet"**, or the share page says so

The workspace has no stored bot token, usually because the app was added with **Install to Workspace** on the app's settings page instead of https://share.brainfish.ai/slack/install. Only our OAuth stores the token. Add it again from `/slack/install`.

**Buttons show a warning icon in Slack**

Slack sends every button click to the app's interactivity request URL, even for link buttons, and shows a warning when there isn't one. Turn on **Interactivity & Shortcuts** with the request URL `https://share.brainfish.ai/slack/interactions` (the manifest has it).

**Can't post the link back to Slack**

The page shows the reason. If the workspace's bot token is missing or invalid, check:

- The app is installed in the workspace (re-install if needed).
- The bot token is stored (for Worker: check KV namespace; for self-hosted: check Redis with key `slack:workspace:{team_id}`).
- The bot token decrypts correctly (the encryption key hasn't changed since install).
- Redis is accessible (for self-hosted: verify `REDIS_URL` and that Redis is running).

If the token was revoked, Slack sends a `tokens_revoked` event and the app deletes the entry. The workspace needs to re-install the app.

**Self-hosted: Slack routes not mounting**

The server only mounts `/slack` routes when all four `SLACK_*` environment variables are set. Check the startup logs for "Slack integration enabled" or "Slack integration disabled (missing env vars)". Missing any of `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET`, or `SLACK_TOKEN_ENCRYPTION_KEY` disables Slack integration.
