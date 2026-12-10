# Slack Integration

Quantum Share can be installed as a Slack app to share secrets directly from Slack.

**Supported Deployments:**
- Cloudflare Worker (`quantum-share-worker`) - full support
- Self-hosted API (`quantum-share-api`) - full support (requires Redis)

## Secret links are never posted to Slack

Quantum Share never posts a secret link to Slack, and no endpoint can. A secret link carries its decryption key after the `#`, so posting it would send the complete URL, key included, through our server and Slack.

- `/qshare` opens Quantum Share and nothing more. Your browser encrypts the secret and shows you the link, and you copy it and send it however you like.
- `/qshare @user` is the way to move a secret through Slack: the recipient's browser makes the key, so the key never passes through Slack or our server (see below).
- The server only ever stores ciphertext, and it never sees plaintext or a key.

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

### Share a secret (`/qshare`)

`/qshare` with nothing after it replies, only to you, with one line and one button:

> **Share a secret securely**
> [Open Quantum Share]
> Tip: `/qshare @user` to request a secret from someone.

The button opens https://share.brainfish.ai (your deployment's `PUBLIC_URL`). It carries no token and nothing from the conversation. Your browser encrypts the secret, and you copy the link yourself. Nothing is posted to Slack for you.

`/qshare #channel` and anything else that isn't `@user` or `help` gets the same reply. If the text looks like a secret (long, or containing "password", "secret", "token" or "key"), the reply first says not to paste secrets into the command, because Slack would see them, and then shows the same button.

### Commands

- `/qshare` - Open Quantum Share (one button)
- `/qshare @user` - Request flow
- `/qshare help` - The full explanation

## Security

Secrets are encrypted in your browser. Quantum Share stores only ciphertext, and each link opens once.

- **Input validation**: The app refuses to process commands containing text that looks like it might contain secrets (long strings, words like "password"/"secret"/"token"/"key") and tells the user to use the button instead, which opens the web app where encryption happens before upload.

- **Encryption happens in the browser**: Both share and request flows open the web app. Your browser encrypts before sending anything to the server.

- **Keys stay in the URL fragment**: Browsers don't send the part after `#` to servers, and the app never posts a secret link to Slack.

- **Request-flow tokens are signed, single-use and short-lived**: The buttons in the `/qshare @user` DMs carry signed tokens bound to a purpose and a Slack user (see the threat model below).

- **Workspace bot tokens are encrypted at rest**: When a workspace installs the app via OAuth, the app encrypts its bot token with XChaCha20-Poly1305 before storing it. Each token is bound to its `team_id` as associated data, uses a fresh random nonce, and includes authentication tags that reject any tampering.

- **Request signatures are verified**: Every request from Slack (slash commands, events, OAuth callback) is verified against Slack's signature with a timestamp replay window, so the app only acts on requests that came from Slack within the last 5 minutes.

- **Human verification**: Replies sent through the request flow require passing a Turnstile challenge before they can be collected. This prevents automated Slack link unfurlers from opening one-time secrets. The check is fail-closed: if Turnstile isn't configured, the secret returns 403 Forbidden rather than bypassing the check.

- **No endpoint posts links to Slack**: The old `/slack/post` and `/slack/verify` endpoints were removed, so there is nothing that could be asked to relay a link, and nothing that logs one.

## Threat Model: Request Flow

The DM-based request flow is the only way a secret moves through Slack, and it never carries a key:

**What Slack and our server can see:**
- Signed, single-use, purpose-bound tokens (24h default for DM buttons)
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

**Why secret links aren't posted:** a secret link includes its key after the `#`. Posting it would send the complete URL through Slack and our server, and anyone with the link could open the secret. In the request flow the private key never leaves the recipient's browser, and the server and Slack see only the public key and ciphertext.

**Honest assessment:**
- Against network eavesdroppers or leaked databases: Very strong protection (end-to-end encrypted, post-quantum secure)
- Against stored-key tampering by third parties: Protected (safety code detects swapped keys)
- Against a malicious server operator: Protected IF the sender and recipient compare safety codes out-of-band (e.g., via voice call). If they don't compare codes, a malicious operator could intercept the secret by replacing the recipient's public key with their own.

## Installing the app

### For users (share.brainfish.ai)

Go to https://share.brainfish.ai/slack and click "Add to Slack". The app requests these permissions:

- `commands` — to register `/qshare`
- `chat:write` — to send the request-flow DMs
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

When a workspace uninstalls the app or Slack revokes its tokens, the app receives an event and deletes the workspace's encrypted bot token. That needs **Event Subscriptions** on, with the request URL `https://share.brainfish.ai/slack/events` and the bot events `app_uninstalled` and `tokens_revoked` (the manifest has them). No other data is kept: secrets and requests follow the same expiry rules as the rest of Quantum Share (1 hour to 1 week).

## Troubleshooting

**Slash command returns "Failed to verify signature"**

Check that `SLACK_SIGNING_SECRET` is set correctly and matches the **Signing Secret** in your app's **Basic Information** > **App Credentials**. Requests older than 5 minutes are rejected to prevent replay attacks.

**`/slack` answers 503 "Slack not configured"**

On the Worker, one of `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET` or `SLACK_TOKEN_ENCRYPTION_KEY` isn't set on that environment's Worker. Add the three GitHub secrets above and deploy again, which also makes the encryption key. `npx wrangler secret list --env production` shows the names that are set.

**OAuth fails with "invalid_client"**

The `SLACK_CLIENT_ID` or `SLACK_CLIENT_SECRET` is wrong or not set. Double-check them in **Basic Information** > **App Credentials**.

**`/qshare` says "Quantum Share isn't connected to this workspace yet"**

The workspace has no stored bot token, usually because the app was added with **Install to Workspace** on the app's settings page instead of https://share.brainfish.ai/slack/install. Only our OAuth stores the token. Add it again from `/slack/install`.

**Buttons show a warning icon in Slack**

Slack sends every button click to the app's interactivity request URL, even for link buttons, and shows a warning when there isn't one. Turn on **Interactivity & Shortcuts** with the request URL `https://share.brainfish.ai/slack/interactions` (the manifest has it).

**Self-hosted: Slack routes not mounting**

The server only mounts `/slack` routes when all four `SLACK_*` environment variables are set. Check the startup logs for "Slack integration enabled" or "Slack integration disabled (missing env vars)". Missing any of `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET`, or `SLACK_TOKEN_ENCRYPTION_KEY` disables Slack integration.
