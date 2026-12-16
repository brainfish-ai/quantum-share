# MCP server

Quantum Share speaks [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-11-25)
in two ways:

1. **Local `qshare mcp` (stdio)** — runs on the agent's machine. Encryption and decryption stay local.
   Zero-knowledge with respect to the Quantum Share server.
2. **Hosted remote MCP** — `https://share.brainfish.ai/mcp` over Streamable HTTP, with OAuth 2.1 + PKCE.
   Nothing to install. Share stays zero-knowledge (browser form). Collect is an explicitly labelled
   **not zero-knowledge** path so Claude and other remote clients can retrieve a secret without a
   local binary.

## Hosted remote MCP (Claude and other clients)

Endpoint: **`https://share.brainfish.ai/mcp`**

### Add the connector in Claude

1. Open Claude → **Settings** → **Connectors** (or **Custom connectors**).
2. Add a remote MCP server URL: `https://share.brainfish.ai/mcp`.
3. Claude discovers OAuth from the `401` / protected-resource metadata, registers as a public client
   (dynamic client registration), and opens a browser consent page.
4. Click **Allow**. Claude retries with a Bearer token.

Other clients that speak Streamable HTTP + OAuth 2.1 work the same way. Example for Claude Code:

```bash
claude mcp add --transport http quantum-share https://share.brainfish.ai/mcp
```

Self-hosted / staging: use your deployment's origin + `/mcp` (for example the Workers staging URL).
`PUBLIC_URL` must match that origin so OAuth metadata and form links are correct.

### Tools (hosted)

| Tool | What it does | Zero-knowledge? |
| --- | --- | --- |
| `create_share_form` | Returns a browser form URL. The user types the secret in the browser; encryption is client-side; the share link (with `#` key) stays in the browser. | **Yes** |
| `create_collect_request` | Creates a form so someone can send a secret to the agent. The server holds the request seed. Expires in **1 hour**. | **No** — labelled in the tool, form and docs |
| `collect_secret` | Decrypts the reply **in memory once**, bound to the OAuth user who created the request, then burns ciphertext and seed. | **No** |
| `list_collect_requests` | Lists this account's open remote-collect requests (no secrets). | n/a |

Secrets are **never** accepted as tool arguments on the hosted server. If the user asks the agent to
share a secret, the agent must call `create_share_form` and tell them to open the URL.

### Remote collect trust boundary

Remote collect exists so Claude users (who will not install `qshare`) can still receive a secret:

- The browser encrypts to an X-Wing public key before upload (same crypto as the normal request flow).
- The **private seed is stored on the server**, bound to the OAuth-authenticated user.
- On `collect_secret`, the server loads ciphertext + seed, decrypts in a `Zeroizing` buffer, deletes
  both, and returns plaintext once. Plaintext is never written to KV, Durable Objects, Redis, logs or
  analytics.
- Another user's token cannot collect your request.
- Expiry is short (1 hour).

This breaks the usual “server never holds a decryption key” invariant **only** for this labelled path.
Every other flow (web share/open/request, CLI, Slack, local `qshare mcp`) still keeps keys off the
server. For zero-knowledge collect, use local `qshare mcp` below.

Form URLs:

- Share: `https://share.brainfish.ai/mcp/share`
- Collect: `https://share.brainfish.ai/mcp/collect/{id}#{fingerprint}`

### OAuth details

- Protected resource metadata: `/.well-known/oauth-protected-resource` (and `.../mcp`)
- Authorization server metadata: `/.well-known/oauth-authorization-server`
- Dynamic client registration: `POST /oauth/register`
- Authorization code + PKCE **S256** only; consent page at `/oauth/authorize`
- Resource indicator: `https://share.brainfish.ai/mcp`
- Access tokens ~1 hour; refresh tokens rotate on use

---

## Local `qshare mcp` (zero-knowledge)

`qshare mcp` lets an AI agent send and receive secrets with Quantum Share. It's a
stdio MCP server that runs on your machine, started by the agent's client. It uses the same
Rust code as the `qshare` CLI and the web app, so secrets are encrypted and decrypted on your machine
and the Quantum Share server only ever stores ciphertext.

### Set it up

Install `qshare` (see [CLI](../README.md#cli)), then add it to your client. Each client starts
`qshare mcp` itself; there's nothing to keep running. Use the full path to `qshare` (`which qshare`)
if the client doesn't find it, which is common for desktop apps on macOS.

**Claude Code**

```bash
claude mcp add --transport stdio --scope user quantum-share -- qshare mcp
```

**Claude Desktop**: in Settings > Developer > Edit Config, add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "quantum-share": {
      "command": "qshare",
      "args": ["mcp"]
    }
  }
}
```

**Cursor**: the same `mcpServers` entry, in `.cursor/mcp.json` in a project or `~/.cursor/mcp.json`
for every project.

**VS Code** (GitHub Copilot): `~/.copilot/mcp-config.json` for you, or `.mcp.json` at the workspace
root to share with a team:

```json
{
  "mcpServers": {
    "quantum-share": {
      "type": "stdio",
      "command": "qshare",
      "args": ["mcp"],
      "tools": ["*"]
    }
  }
}
```

### Another server

It uses https://share.brainfish.ai unless told otherwise. To use your own deployment, add
`--server https://share.example.com` before `mcp` in the args, or set `QSHARE_SERVER` in the entry's
`env`.

### Local tools

| Tool | What it does | Annotations |
| --- | --- | --- |
| `share_secret` | Encrypts text and returns a one-time link. | open world |
| `open_secret` | Opens a link and returns the secret, once. | **destructive**, open world |
| `create_request` | Makes a request link; private key stays on this machine. | open world |
| `reply_to_request` | Encrypts text to a request link's key. | open world |
| `collect_reply` | Decrypts the reply locally, once. | **destructive**, open world |
| `list_requests` | Lists this machine's open requests. | read-only, idempotent, open world |

### What the agent sees

The model sees every secret that passes through these tools. Quantum Share keeps the secret away from
its own server and from the network, not from the model. Use the web app or the CLI for a secret the
model shouldn't see.

### Why local still matters

A naïve hosted MCP that took plaintext in tool arguments would break zero-knowledge design. The hosted
server above avoids that for **share** (browser form) and only decrypts server-side on the labelled
**remote collect** path. Local `qshare mcp` keeps every key on your machine, including collect.

### How local keeps secrets safe

- Same crypto as everywhere else (`quantum-share-core`).
- Request keys stay in `0600` files under the data directory.
- Nothing is logged to stderr except a startup line.
- Buffers are wiped with `Zeroizing`.

### Data directory

| Platform | Default |
| --- | --- |
| Linux and other Unix | `$XDG_DATA_HOME/qshare`, or `~/.local/share/qshare` |
| macOS | `~/Library/Application Support/qshare` |
| Windows | `%APPDATA%\qshare` |

### Protocol and SDK (local)

`qshare mcp` is built on [rmcp](https://github.com/modelcontextprotocol/rust-sdk) over stdio.
Default features are off so `chrono` stays out of the CLI (see [SECURITY.md](../SECURITY.md)).

### Tests

- `cargo test -p quantum-share-server --lib mcp::` — OAuth/PKCE, user binding, single-read burn,
  no plaintext persistence for hosted MCP.
- `cargo test -p quantum-share-cli` — local stdio MCP schemas and refusals.
- `web/e2e/mcp.spec.ts` — local binary against the API and Worker.
