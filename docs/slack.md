# Slack Integration

Quantum Share can be installed as a Slack app to share secrets directly from Slack.

**Note**: The Slack integration currently runs only on the Cloudflare Worker deployment (`quantum-share-worker`). Self-hosted servers (`quantum-share-api`) do not expose the `/slack/*` routes. This may change in a future release.

## Security Note: Posted Links

When a secret link is posted to Slack via "Post to Slack":

- The **full URL including the key fragment** passes through the Worker and Slack in transit
- This is inherent to posting any link in Slack - the complete URL must be transmitted
- The link works like any other share link: recipient opens it, browser decrypts client-side  
- The stored ciphertext remains zero-knowledge (server never decrypts)

The key fragment travels in the URL for all Slack-posted links. This is by design: Slack must receive the complete URL to post it.

## How it works

Quantum Share can be installed as a Slack app, letting teams share secrets securely without leaving Slack.

## How it works

### Request Flow (Primary)

**When you mention a user: `/qshare @user`**

This DM-based flow ensures no usable key ever passes through Slack or our server:

1. **Bot DMs the recipient** with a "Receive securely" button
2. **Recipient clicks button** → Opens web app → Browser generates ML-KEM-768 + X25519 keypair → Private key stays in browser (sessionStorage or IndexedDB) → Server stores only public key
3. **Bot DMs the sender** "@user is ready" with compose button
4. **Sender clicks button** → Opens web app → Browser encrypts to recipient's public key → Server stores only ciphertext
5. **Bot DMs the recipient** "Your secret is ready" with open button
6. **Recipient clicks button** → Opens web app → Browser decrypts with stored private key

**Nudges**: If recipient hasn't clicked "Receive" (step 2) or hasn't opened the secret (step 5) after 2 hours (or half the expiry, whichever is shorter), the bot sends ONE reminder threaded on the original DM.

**Receipts**: Bot DMs sender when recipient opens the secret or when it expires unopened.

### Link Sharing (Secondary - "Share a link instead")

**For channel posts or when you prefer link sharing:**

`/qshare` (without @mention) opens the web app where you encrypt before upload. After creating the link, choose:
- **Post to Slack**: Bot posts the link to the channel. The complete URL including key fragment passes through Slack and our server in transit (see "Security Note: Posted Links").
- **Copy link instead**: Manual paste. Key never transits through Slack or server beyond the ciphertext at rest.

### Commands

- `/qshare @user` - Request flow (primary)
- `/qshare` - Link sharing flow  
- `/qshare help` - Show help

## Security

Secrets are encrypted in your browser. Quantum Share stores only ciphertext, and each link opens once. Links you post through Slack pass through Slack and our server in transit.

- **Don't type secrets into Slack.** The app refuses to process commands that look like they might contain secrets and tells the user to use the button instead, which opens the web app where encryption happens before upload.

- **Encryption happens in the browser.** The share and request flows both open the web app. Your browser encrypts before sending anything to the server.

- **Keys stay in the URL fragment.** Browsers don't send the part after `#` to servers, and Slack's link previews can't burn one-time secrets because the web app asks for confirmation before decrypting.

- **Context tokens are signed and short-lived.** When you click the button from `/qshare`, the app creates a signed token that identifies your workspace, your user, and optionally the target channel or person. The token expires after 5 minutes and can only be used once. It opens the web app with that context pre-filled, so after you encrypt and create the link, the app can optionally "Post to Slack" for you.

- **Workspace bot tokens are encrypted at rest with XChaCha20-Poly1305 authenticated encryption.** When a workspace installs the app via OAuth, the Worker encrypts its bot token before storing it in KV. Each token is bound to its `team_id` as associated data, uses a fresh random nonce, and includes authentication tags that reject any tampering. The token is only decrypted when the app needs to post a message on behalf of that workspace.

- **Request signatures are verified.** Every request from Slack (slash commands, events, OAuth callback) is verified against Slack's signature with a timestamp replay window, so the Worker only acts on requests that came from Slack within the last 5 minutes.

- **Human verification for Slack-posted secrets (Cloudflare Turnstile + on-device bot detection).** Secrets created with `slack_post_intended` require passing a Turnstile challenge before opening. This prevents automated Slack link unfurlers from opening one-time secrets. The web app uses [@brainfish-ai/motorprint](https://www.npmjs.com/package/@brainfish-ai/motorprint) for on-device bot detection: an invisible Turnstile challenge runs by default, escalating to an interactive managed challenge only when bot signals (e.g. `teleportClick`) fire immediately or motion scoring has collected enough evidence (≥4 windows). Once escalated, the challenge stays interactive for the session. This check is fail-closed: if Turnstile isn't configured, the secret returns 403 Forbidden rather than bypassing the check. **Note on licensing**: motorprint's code is MIT-licensed, but its model weights are AGPL-3.0-only. See [THIRD_PARTY_NOTICES](../THIRD_PARTY_NOTICES) for details. Quantum Share uses motorprint as-is without modifying the model weights.

- **No logging of posted links.** When you post a secret link to Slack via "Post to Slack", the Worker never logs the request body, the full link, or any URL fragments. Only generic error codes are logged without exposing user data. This applies to all Slack integration endpoints (`/slack/post`, `/slack/command`, etc.).

- **Slack link unfurling is disabled.** When the app posts a secret link to Slack, it sets `unfurl_links: false` and `unfurl_media: false` in the `chat.postMessage` call. This prevents Slack from fetching and previewing the link, which would open and burn a one-time secret before the recipient sees it.

- **Self-hosted fonts for CSP compliance.** The `/slack` installation page uses self-hosted Geist and Fraunces fonts (served from `/fonts/`) instead of external CDNs, so it complies with the site's Content Security Policy (`font-src 'self'`) without weakening it.

## Threat Model: Request Flow

The DM-based request flow provides stronger security guarantees than link sharing:

**What passes through Slack and our server:**
- Signed, single-use, purpose-bound tokens (5min expiry for slash command, 24h default for DM buttons)
- Request metadata (sender/recipient user IDs, team ID, flow state)
- Public key (ML-KEM-768 + X25519) - recipient's browser generates this, server stores it
- Ciphertext encrypted to recipient's public key

**What stays in the browser:**
- Private key (recipient's browser generates and stores it; never transmitted)
- Plaintext secret (sender encrypts before upload; recipient decrypts after download)
- Passphrases (if added)

**Attack scenarios:**

1. **Compromised server**: Can see public keys and ciphertext, but cannot decrypt without the recipient's private key (which never leaves their browser).

2. **Compromised Slack**: DM messages contain only buttons with signed tokens. Tokens are single-use and expire. No plaintext or keys transit through Slack messages.

3. **Token replay**: Tokens are consumed atomically on first use. Replaying a captured token returns 403.

4. **Token forgery**: Tokens are HMAC-SHA256 signed with server's signing secret. Forged tokens fail signature verification.

5. **Wrong recipient**: Each token is bound to its purpose (Receive/Compose/Open) and user ID. Using a token for the wrong purpose or as the wrong user returns 403.

6. **Link in Slack history**: There are no complete secret links in DM history. Buttons contain only single-use tokens that redirect to the web app. The web app holds the state machine (Created → RecipientReady → SecretReady → Opened/Expired).

7. **Nudge spam**: Each flow can be nudged exactly once (idempotent marking). Nudges are threaded on the original DM and contain no key material.

**Comparison to link sharing:**
- Link sharing: Complete URL (including key fragment) passes through Slack and server when posted.
- Request flow: Private key never leaves recipient's browser. Server and Slack see only public key and ciphertext.

## What Slack can see

**When you post a link through "Post to Slack":**

- The **complete URL including the key fragment after #** passes through Slack and our Worker in transit. This is inherent to posting: Slack must receive the complete URL to post it.
- Metadata: who ran `/qshare`, in which channel, and when.
- The fact that someone requested a secret from someone else.

**When you don't post through Slack (just create the link and share it elsewhere):**

- Slack sees only the slash command invocation and metadata (who, when, where).
- The link itself, the key fragment, and the secret stay out of Slack.

**What Slack cannot see (even when posting):**

- The secret itself is encrypted in your browser before upload. Quantum Share stores only ciphertext.
- Passphrases you add to secrets.
- File names or file contents (all encrypted).

## Installing the app

### For users (share.brainfish.ai)

Go to https://share.brainfish.ai/slack and click "Add to Slack". The app requests these permissions:

- `commands` — to register `/qshare`
- `chat:write` — to post messages (DMs for request flow, channel posts for link sharing)
- `im:write` — to open DM channels for the request flow
- `users:read` — to look up user names for DMs

### For self-hosters

#### 1. Create the Slack app

1. Go to https://api.slack.com/apps and click **Create New App** > **From an app manifest**.
2. Choose your workspace (you can distribute to other workspaces later).
3. Paste the contents of [`slack-app-manifest.yml`](../slack-app-manifest.yml).
4. Replace `share.brainfish.ai` with your domain in:
   - OAuth redirect URL
   - Event subscriptions request URL
5. Review and create the app.

The manifest sets up the bot scopes, slash command, and event subscriptions.

#### 2. Copy credentials to Worker secrets

In your Slack app's settings:

- **Basic Information** > **App Credentials**: copy the **Client ID**, **Client Secret**, and **Signing Secret**.
- Generate a 32-byte encryption key for workspace tokens: `openssl rand -hex 32`

Set these as Worker secrets (never commit them):

```bash
cd crates/quantum-share-worker
npx wrangler secret put SLACK_CLIENT_ID --env production
npx wrangler secret put SLACK_CLIENT_SECRET --env production
npx wrangler secret put SLACK_SIGNING_SECRET --env production
npx wrangler secret put SLACK_TOKEN_ENCRYPTION_KEY --env production
```

For staging, use `--env staging`.

#### 3. Create KV namespaces

```bash
npx wrangler kv namespace create SLACK_WORKSPACES --env production
npx wrangler kv namespace create SLACK_NONCES --env production
# Repeat for staging with --env staging
```

Each command outputs a namespace ID. Put those IDs in `wrangler.jsonc` where it says `REPLACE_WITH_PROD_WORKSPACES_ID` and `REPLACE_WITH_PROD_NONCES_ID` (and the staging equivalents).

#### 4. Configure cron trigger for nudges

Add a cron trigger to `wrangler.jsonc` to process nudges every 5 minutes:

```jsonc
{
  "triggers": {
    "crons": ["*/5 * * * *"]
  }
}
```

This runs the scheduled event handler which sends reminder DMs when recipients haven't acted on request flows.

#### 5. Deploy

```bash
npx wrangler deploy --env production
```

The Slack app is now live at `https://your-domain.com/slack`. Test it in your workspace, then distribute it from **Manage Distribution** in the app settings if you want other workspaces to install it.

## Token Storage

Workspace bot tokens are encrypted at rest in KV using **XChaCha20-Poly1305** authenticated encryption:

- **Key**: 32-byte key decoded from `SLACK_TOKEN_ENCRYPTION_KEY` (hex-encoded)
- **Nonce**: Fresh random 24-byte nonce per token (never reused)
- **Associated Data**: `team_id` bound to authenticate workspace ownership
- **Storage Format**: `version || nonce || ciphertext` (hex-encoded)
  - Version byte (0x01)
  - 24-byte XChaCha20 nonce
  - Ciphertext with integrated Poly1305 authentication tag

**Security Properties**:
- **Authenticated encryption**: Tampered ciphertexts are rejected
- **Domain separation**: Each token is cryptographically bound to its `team_id`
- **Decryption failures are clean errors** (never panics)
- Wrong key, wrong team, or tampered data all fail authentication

Rotating `SLACK_TOKEN_ENCRYPTION_KEY` requires re-encrypting every stored token (each with a fresh nonce).

## Endpoints

All endpoints verify Slack's request signature and timestamp before processing (except `/slack/verify` and `/slack/post`, which verify the signed context token instead).

| Path | Purpose |
| --- | --- |
| `GET /slack` | Installation page with "Add to Slack" button (self-hosted fonts for CSP compliance) |
| `GET /slack/oauth/callback` | OAuth redirect; exchanges code for access token and stores encrypted bot token |
| `POST /slack/command` | Handles `/qshare` slash command; initiates request flow or link sharing flow |
| `POST /slack/events` | Receives `app_uninstalled` and `tokens_revoked` events; deletes workspace data |
| `POST /slack/verify` | Verifies a signed context token and returns its workspace/user/target info (used by the web app to show Slack context) |
| `POST /slack/post` | Posts a secret link to Slack on behalf of a user (verifies and consumes single-use context token, never logs the link) |
| `GET /request/receive` | Recipient clicks "Receive securely"; verifies single-use token, redirects to request creation page |
| `GET /request/compose` | Sender clicks compose button after recipient is ready; verifies token, redirects to upload page |
| `GET /request/open` | Recipient clicks to open secret; verifies token, redirects to view page for decryption |

## Uninstalling

When a workspace uninstalls the app or Slack revokes its tokens, the Worker receives an event and deletes the workspace's encrypted bot token from KV. No other data is kept: context tokens expire after 5 minutes, and secrets and requests follow the same expiry rules as the rest of Quantum Share (1 hour to 1 week).

## Development

To test locally with `wrangler dev`:

1. Create a Slack app in a test workspace using the manifest.
2. Use ngrok or Cloudflare Tunnel to expose `localhost:8787` with HTTPS, because Slack requires HTTPS for OAuth and event URLs.
3. Set the OAuth redirect and event request URL to your tunnel.
4. Set the secrets with `npx wrangler secret put <name>`.
5. Run `npx wrangler dev`.

The slash command will work, but posting the link back to Slack needs the bot token, so test the full flow by installing the app in a workspace.

## Security checklist

Before going live:

- [ ] Slack secrets (`SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET`, `SLACK_TOKEN_ENCRYPTION_KEY`) are set as Worker secrets, never committed.
- [ ] The token encryption key is 32 random bytes, generated with `openssl rand -hex 32`.
- [ ] KV namespaces are created and their IDs are in `wrangler.jsonc`.
- [ ] Request signature verification is on (it is, by default).
- [ ] Context tokens expire after 5 minutes (they do).
- [ ] The web app's `/upload` and `/request` pages check the `slack_context` query parameter, verify the token, and mark it as used.

## Troubleshooting

**How does the "Post to Slack" feature work?**

Secrets are encrypted in your browser before upload. Quantum Share stores only ciphertext at rest. However, when you post a link through Slack, the complete URL (including the key fragment after #) passes through Slack and our server in transit, so the posted link can be decrypted. This is inherent to posting: Slack must receive the complete URL to post it.

The Slack app is a convenience wrapper around the existing web flows. When you run `/qshare`, the app doesn't ask you to paste a secret into Slack. It gives you a button that opens the web app in your browser, where you type the secret and encrypt it before it leaves your machine. The signed context token tells the web app which workspace and user you are, so after you create the link, the app can optionally post it to the channel or DM for you.

**Slash command returns "Failed to verify signature"**

Check that `SLACK_SIGNING_SECRET` is set correctly and matches the **Signing Secret** in your app's **Basic Information** > **App Credentials**. If the secret is correct, check the Worker's logs for the timestamp difference; requests older than 5 minutes are rejected to prevent replay attacks.

**OAuth fails with "invalid_client"**

The `SLACK_CLIENT_ID` or `SLACK_CLIENT_SECRET` is wrong or not set. Double-check them in **Basic Information** > **App Credentials**.

**Context token expired**

Context tokens last 5 minutes. If you open the web app from a `/qshare` button and wait longer than that before creating the secret, the token expires. Run `/qshare` again.

**Can't post the link back to Slack**

The workspace's bot token is missing or invalid. Check:

- The app is installed in the workspace (re-install if needed).
- The Worker's KV namespace has the workspace entry (`wrangler kv key get --binding SLACK_WORKSPACES "team:<team_id>"`).
- The bot token decrypts correctly (the encryption key hasn't changed since install).

If the token was revoked, Slack sends a `tokens_revoked` event and the Worker deletes the entry. The workspace needs to re-install the app.
