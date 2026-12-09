# MCP server

`qshare mcp` lets an AI agent send and receive secrets with Quantum Share. It's a
[Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28) server that runs on
your machine, started by the agent's client and spoken to over stdin and stdout. It uses the same
Rust code as the `qshare` CLI and the web app, so secrets are encrypted and decrypted on your machine
and the Quantum Share server only ever stores ciphertext.

## Set it up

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

Older VS Code setups that still read `.vscode/mcp.json` use `"servers"` in place of `"mcpServers"`,
with the same entry.

### Another server

It uses https://share.brainfish.ai unless told otherwise. To use your own deployment, add
`--server https://share.example.com` before `mcp` in the args, or set `QSHARE_SERVER` in the entry's
`env`:

```json
"env": { "QSHARE_SERVER": "https://share.example.com" }
```

With Claude Code, put `--env QSHARE_SERVER=https://share.example.com` right after `claude mcp add`.

## Tools

| Tool | What it does | Annotations |
| --- | --- | --- |
| `share_secret` | Encrypts text and returns a one-time link. Optional expiry (`1h`, `1d`, `1w`; default `1h`) and passphrase. | open world |
| `open_secret` | Opens a link and returns the secret, once. Warns that the link is now burned. | **destructive**, open world |
| `create_request` | Makes a request link and fingerprint, and keeps the private key on this machine. | open world |
| `reply_to_request` | Checks a request link's fingerprint, then sends text encrypted to its key. | open world |
| `collect_reply` | Decrypts the reply to a request, once, then deletes the local key. Says `waiting` if nobody has replied. | **destructive**, open world |
| `list_requests` | Lists this machine's open requests and whether each has a reply. Returns no secrets. | read-only, idempotent, open world |

Each tool has a JSON Schema for its input and output, and its description tells the model what it may
and may not do with the result. Clients that honour annotations ask before running a destructive tool.

A conversation looks like this:

> **You:** Send the staging database password to Priya. It's `correct-horse-battery`.
>
> **Agent:** *calls `share_secret` with the text and `expiry: "1d"`* Here's a link that opens once and
> expires in a day: `https://share.brainfish.ai/s/…#…`. Send it to Priya over a channel you trust.
>
> **You:** Ask Sam for the new Stripe key.
>
> **Agent:** *calls `create_request`* Send Sam this link: `https://share.brainfish.ai/r/…#…`. Their
> browser will show the fingerprint `uggq bpnt …`. I'll collect the reply when you tell me they've sent it.

### What the agent sees

The model sees every secret that passes through these tools. Text you ask it to share is already in
the conversation, and `open_secret` and `collect_reply` put the plaintext into it. Depending on your
client and provider, conversations can be logged, kept or used for training. Quantum Share keeps the
secret away from its own server and from the network, not from the model. Use the web app or the CLI
for a secret the model shouldn't see.

To limit what reaches the model:

- `open_secret` and `collect_reply` say "ONE TIME" and are marked destructive, so the model knows a
  call can't be undone and clients can ask you first. The descriptions tell the model to open things
  only when you ask, and not to repeat the plaintext.
- A secret or reply that needs a passphrase is refused before anything is opened, so a missing
  passphrase doesn't burn the link. A wrong one still does, because the server deletes a one-time
  secret as it hands over the ciphertext.
- Files are saved to disk, not returned: `open_secret` and `collect_reply` give the path, name and size.
  They go in `received/` in the data directory, readable only by you.

## Why it runs locally

A hosted MCP endpoint, where agents connect to `https://share.brainfish.ai/mcp`, would be easier to set
up, and we don't offer one. MCP tools take their arguments and return their results as plain JSON. For
a hosted endpoint, that means:

- `share_secret` would send the plaintext to our server, which would encrypt it. The server would see
  every secret before encryption.
- `open_secret` would send the whole link, key included, to our server, which would decrypt and return
  the secret. The key would pass through the server, which is the thing the link's `#` fragment exists
  to prevent.
- `collect_reply` would need the request's private key on our server.

That's the same as handing the server your plaintext. It would break the zero-knowledge design that
the browser and CLI keep: the server stores ciphertext and never holds a key. It would also put many
people's secrets in one place, in transit through our TLS termination and in our logs if anything went
wrong. Running the server on your machine keeps the trust boundary where it is for the CLI. Only
ciphertext, ids and token hashes leave your machine.

## How it keeps secrets safe

- **Same crypto as everywhere else.** The tools call `quantum-share-core`: XChaCha20-Poly1305 for
  links, X-Wing (ML-KEM-768 + X25519) for requests, Argon2id for passphrases, all with the format v2
  associated data. Links made by the agent open in the browser and the CLI, and the other way round.
- **Request keys stay on this machine.** `create_request` writes the private key to
  `requests/<id>.json` in the data directory. It's the same format `qshare request` writes, and
  `qshare collect --keys` reads it too. The directory is created `0700` and the file `0600`. Like the
  CLI's key file, it isn't encrypted at rest; disk encryption and your account's permissions protect
  it. Keys for requests that have expired are deleted when the server starts, and a key is deleted after
  its reply is collected.
- **Nothing is logged.** stdout carries only protocol messages. stderr gets one line at startup, with
  the version, the server URL and the data directory. Tool arguments and results are never written to
  stderr or to files. Error messages say what went wrong without repeating input.
- **Buffers are wiped.** Keys, seeds, passphrases, tool input text and decrypted plaintext are held in
  `Zeroizing` and cleared when dropped. The JSON the client sends and the result returned to it pass
  through the MCP SDK and the client, outside qshare's control.
- **Size is capped.** Text over 10 MiB, the most the server accepts once encrypted, is refused before
  anything is uploaded.
- **The request key is checked.** `reply_to_request` compares the server's public key with the 160-bit
  fingerprint in the link and refuses to send if they differ, the same as the CLI and browser.

The [threat model](threat-model.md) covers the rest, including what a compromised device can do.

## Data directory

| Platform | Default |
| --- | --- |
| Linux and other Unix | `$XDG_DATA_HOME/qshare`, or `~/.local/share/qshare` |
| macOS | `~/Library/Application Support/qshare` (or `$XDG_DATA_HOME/qshare` if set) |
| Windows | `%APPDATA%\qshare` |

Override it with `--data-dir` (after `mcp`) or `QSHARE_DATA_DIR`. It holds `requests/` (one key file
per open request) and `received/` (files from secrets and replies).

## Protocol and SDK

`qshare mcp` is built on [rmcp](https://github.com/modelcontextprotocol/rust-sdk), the official Rust
SDK from the Model Context Protocol project. We chose it because:

- It's maintained with the spec. Version 3.12 serves MCP 2026-07-28, where each request carries its
  protocol version in `_meta`. It also still answers the `initialize` handshake (2025-11-25 and
  earlier) that many clients send.
- Tool input and output schemas are generated from the Rust types, so the schema and the code can't
  drift apart. Tool annotations are declared next to each tool. Optional fields are plain optional
  properties rather than `["string", "null"]` unions, and unknown arguments are refused, so a
  misspelled `expiry` fails instead of silently falling back to the default. The schemas pass the
  MCP Inspector's `--strict` portability check, which flags shapes that clients mapping to narrower
  dialects (such as Gemini's) reject.
- It's async on tokio, and the stdio transport is built in.
- It's Apache-2.0 and works with its default features turned off. Those defaults include chrono, which
  has an unmaintained-crate advisory and which this repository keeps out of everything but the Worker
  (see [SECURITY.md](../SECURITY.md)).

The alternatives were a hand-written JSON-RPC loop, which would need to track every spec revision by
hand, or community crates with less activity and no tie to the spec's maintainers.

Errors in a tool call, such as a burned link, a missing passphrase or an unreachable server, come back
as a tool result with `isError: true`, so the model can read them and tell you. The process exits when
the client closes stdin.

## Tests

- `cargo test -p quantum-share-cli` drives the server over an in-memory pipe: the tool list,
  schemas and annotations, and input that's refused before the network is used (oversized text, links
  without keys, ids that try to leave the data directory, unknown arguments).
- `web/e2e/mcp.spec.ts` starts the real binary over stdio against the self-hosted API and the
  Cloudflare Worker in CI. It runs share and open, and request, reply and collect, between two agents
  and between an agent and a browser, with both protocol versions, and checks that no secret reaches
  stderr. Run it locally with `QSHARE_BIN=target/debug/qshare npx playwright test e2e/mcp.spec.ts`
  from `web/`.
