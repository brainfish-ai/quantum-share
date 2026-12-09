<p align="center">
  <a href="https://share.brainfish.ai">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg">
      <img src="docs/assets/logo.svg" alt="Quantum Share logo: an isometric lattice cube" width="96" height="96">
    </picture>
  </a>
</p>

<h1 align="center">Quantum Share</h1>

<p align="center">Post-quantum, zero-knowledge secrets that open once.</p>

<p align="center">
  <a href="https://share.brainfish.ai"><strong>Live site</strong></a> ·
  <a href="https://share.brainfish.ai/how-it-works">How it works</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="https://github.com/brainfish-ai/quantum-share/releases">Releases</a>
</p>

<p align="center">
  <a href="https://github.com/brainfish-ai/quantum-share/actions/workflows/ci.yml"><img src="https://github.com/brainfish-ai/quantum-share/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
  <a href="https://github.com/brainfish-ai/quantum-share/releases/latest"><img src="https://img.shields.io/static/v1?label=release&message=v1.0.0&color=4d7c0f" alt="Latest release"></a> <!-- x-release-please-version -->
</p>

<p align="center">
  <a href="https://share.brainfish.ai"><img src="web/public/og-image.png" alt="Quantum Share: send a secret that opens once, with quantum-safe encryption in your browser" width="720"></a>
</p>

Send a password, API key or file as a link that opens once. Your browser encrypts it before upload, the
key stays in the part of the link after `#`, and the server deletes the ciphertext after it's read or
when it expires.

It works like [Yopass](https://github.com/jhaals/yopass), with two differences:

- **A passphrase adds to the link key.** Yopass lets you swap the random key for your own password. Here a
  passphrase is required as well as the key in the link, so a leaked link alone opens nothing.
- **Requests are post-quantum and free.** Ask someone to send you a secret: your browser makes a key pair
  and keeps the private half, and their browser encrypts the reply with ML-KEM-768 (FIPS 203) combined with
  X25519. Yopass's requests use OpenPGP elliptic-curve keys and need a business licence.

Made by [Brainfish](https://brainfish.ai), and running at https://share.brainfish.ai.

## How it works

**Sending a secret**

1. The browser generates a random 256-bit key and encrypts with XChaCha20-Poly1305.
2. With a passphrase, an Argon2id key (64 MiB, 3 passes) is XORed with the random key, so both are needed.
3. The ciphertext is uploaded. The server returns an id; the link is `/s/{id}#{key}`.
4. The recipient confirms before decrypting, so chat-app link previews can't burn a one-time secret.
   Opening reads and deletes in one step (Redis `GETDEL`, or the secret's Durable Object on Cloudflare), so
   two people can't both read a one-time secret.

**Requesting a secret**

1. The requester's browser creates an X25519 + ML-KEM-768 key pair and registers the public key.
   The link is `/r/{id}#{fingerprint}`, where the fingerprint is the first 8 bytes of SHA3-256 of the public key.
2. The sender's browser checks the public key against the fingerprint, then encapsulates to both keys.
   The two shared secrets are combined with HKDF-SHA3-256 and used with XChaCha20-Poly1305.
3. The server accepts one reply. The requester collects it with a bearer token, and the server deletes it.

The private key is stored in the requester's browser (localStorage) and can be exported as a key file,
which the CLI also reads.

**Email (optional).** The sender can email the link. By default the email has no key, and the page tells
them to send the key another way; putting the key in the email is a separate choice behind a warning. A
request can email the requester once when the reply arrives. Email goes through Resend, and addresses
aren't kept after sending.

**What the server stores:** ciphertext, expiry, and flags for one-time, passphrase and file. Never the
key, passphrase, file name or plaintext. See [SECURITY.md](SECURITY.md) for the threat model.

## Run it

### Cloudflare

share.brainfish.ai runs as a Rust Cloudflare Worker with Durable Objects and R2. The resources, secrets and
DNS records are in [docs/deploy-cloudflare.md](docs/deploy-cloudflare.md).

### Docker images

Each release publishes multi-arch images (amd64 and arm64): `ghcr.io/brainfish-ai/quantum-share` (the API
server) and `ghcr.io/brainfish-ai/quantum-share-web` (nginx with the web app). Tags are `X.Y.Z`, `X.Y`, `X` and
`latest`. They take the same environment variables as the table below.

### Docker Compose

```bash
docker compose up --build
```

Open http://localhost:8080. nginx serves the app and proxies `/api` to the API; Redis keeps nothing on disk.
To turn on email, set `RESEND_API_KEY` and `PUBLIC_URL` (the address people open links at) before starting.

### From source

You need Rust (stable), [wasm-pack](https://github.com/rustwasm/wasm-pack), Node.js 22 or later, and Redis.

```bash
redis-server &
REDIS_URL=redis://127.0.0.1:6379 cargo run -p quantum-share-api   # API on :3000

cd web
npm ci
npm run wasm     # compiles crates/quantum-share-wasm into web/src/wasm
npm run dev      # http://localhost:5173, proxies /api to :3000
```

`npm run build` writes a static site to `web/dist`. Serve it with [nginx.conf](nginx.conf), which sets the
Content Security Policy the app is tested under.

| Variable | Used by | Default |
| --- | --- | --- |
| `REDIS_URL` | API | `redis://127.0.0.1:6379` |
| `PORT` | API | `3000` |
| `CORS_ALLOW_ORIGIN` | API | unset (no CORS headers; serve the app and API from one origin) |
| `RUST_LOG` | API | `info` |
| `PUBLIC_URL` | API | unset. Base of links in emails; email needs it. |
| `RESEND_API_KEY` | API | unset. Turns on email. |
| `EMAIL_FROM` | API | `Quantum Share <noreply@share.brainfish.ai>` |
| `RESEND_API_URL` | API | `https://api.resend.com/emails` |
| `CLIENT_IP_HEADER` | API | unset, so the TCP peer address. Set to `x-real-ip` behind the bundled nginx. |
| `RATE_LIMIT_CREATE_PER_MINUTE` | API | `60` per IP for secrets, requests and replies; `0` turns it off |
| `RATE_LIMIT_EMAIL_PER_MINUTE` | API | `10` per IP; `0` turns it off |
| `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` | API | unset. Both turn on Turnstile; self-hosted, also add `https://challenges.cloudflare.com` to `script-src` and `frame-src` in nginx.conf. |
| `QS_API_URL` | `vite dev` / `vite preview` proxy | `http://localhost:3000` |
| `QSHARE_SERVER` | CLI | `https://share.brainfish.ai` |

## CLI

Download `qshare` for Linux, macOS or Windows from the
[latest release](https://github.com/brainfish-ai/quantum-share/releases/latest) and check it against
`SHA256SUMS` (see [Checking a download](docs/releasing.md#checking-a-download)), or build it:

```bash
cargo install --locked --git https://github.com/brainfish-ai/quantum-share quantum-share-cli
cargo install --locked --path crates/quantum-share-cli   # from a checkout
```

```bash
qshare create "db password: hunter2"          # prints a link; opens once, deleted after 1 hour
qshare create --file id_ed25519 -e 1d -p "pw"  # a file, 1 day, passphrase required
qshare create --keep -e 1w "wifi: guest/guest" # can be opened until it expires
qshare create --separate-key "token"           # link and key on separate lines
qshare get "https://share.brainfish.ai/s/ID#KEY"

qshare request                                 # prints a request link, writes qshare-request.json
qshare reply "https://share.brainfish.ai/r/ID#FINGERPRINT" "the secret"
qshare collect                                 # reads the reply, which the server then deletes
```

It uses https://share.brainfish.ai unless you point it at another server with `--server` or
`QSHARE_SERVER` (for local development, `http://localhost:3000`). Links and key files work in both the CLI and the
browser.

## API

All bodies are JSON. Errors are `{"error": "<code>", "message": "..."}`.

| Method and path | Purpose |
| --- | --- |
| `POST /api/secrets` | Store `{encrypted_data, expiration, one_time, is_file}`. `expiration` is 3600, 86400 or 604800. Returns `{id, expires_at, one_time}`. |
| `GET /api/secrets/{id}` | Metadata only: `{mode, has_passphrase, one_time, is_file, expires_at}`. |
| `POST /api/secrets/{id}/open` | Returns the ciphertext. Deletes one-time secrets in the same operation. |
| `POST /api/secrets/{id}/email` | Email the link to `{to}`, without its key unless `key` is given. `202`; `503` if email is off; `429` after 3 emails. |
| `POST /api/requests` | Register `{public_key, expiration, notify_email?}`. Returns `{id, token, expires_at}`. |
| `GET /api/requests/{id}` | `{public_key, expires_at, fulfilled, has_passphrase}`. |
| `DELETE /api/requests/{id}` | Cancel a request. Needs `Authorization: Bearer <token>`. |
| `POST /api/requests/{id}/reply` | Store one PQC-encrypted reply. `409` if already answered. |
| `POST /api/requests/{id}/collect` | Return and delete the reply. Needs the bearer token. `409` if there's no reply yet. |
| `GET /api/config` | Optional features: `{email, turnstile_site_key, max_body_bytes}`. |
| `GET /health` | `200` when storage answers, `503` otherwise. |

Request bodies are capped at 15 MiB; the web app limits files to 10 MB. Too many requests from one IP get
`429`. With Turnstile on, creating secrets and requests and sending email need a `cf-turnstile-response`
header.

## Repository

```
crates/quantum-share-core   encryption (classic and hybrid post-quantum), shared by everything below
crates/quantum-share-wasm   wasm-bindgen wrapper used by the web app
crates/quantum-share-server the HTTP API as an axum router over a storage trait, shared by both servers
crates/quantum-share-api    self-hosted server: the router on Redis
crates/quantum-share-worker Cloudflare Worker: the router on Durable Objects and R2, plus static assets
crates/quantum-share-cli    qshare
web/                        React app (Vite, Tailwind, React Router) and Playwright tests
```

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo audit --deny warnings && cargo deny check

cd web
npm run typecheck
npx playwright install chromium
QSHARE_BIN=../target/debug/qshare npm run test:e2e   # needs the API on :3000 and a built app
```

The Playwright suite runs every flow on a desktop and a 375px mobile viewport, against `vite preview` with
the production Content Security Policy, and checks that links and key files work between the CLI and the
browser. With `MOCK_RESEND_URL` set (see `web/e2e/mock-resend.mjs`), it also checks what each email contains.
CI runs it on every push against both the self-hosted server and the Worker under `wrangler dev`; see
[docs/deploy-cloudflare.md](docs/deploy-cloudflare.md#local-development).

### Releases

Merging the release pull request that Release Please keeps open on `main` releases the next version. It tags
`vX.Y.Z` and publishes `qshare` archives with `SHA256SUMS` and the Docker images, with build provenance. It
then deploys share.brainfish.ai once a reviewer approves. Commit messages decide the version. See
[docs/releasing.md](docs/releasing.md).

### Pinned versions

- `chacha20poly1305` 0.10, `hkdf` 0.12 and `sha3` 0.10 stay on their current lines. Their next releases
  move to a newer `getrandom`, whose browser backend has to be switched on with a `getrandom_backend`
  cfg flag in every WASM build; the workspace still uses `getrandom` 0.2 with the `js` feature.
- `cargo audit --deny warnings` and `cargo deny check` must pass. One advisory is ignored,
  RUSTSEC-2026-0543 (chrono unmaintained, only through the Cloudflare `worker` crate); [SECURITY.md](SECURITY.md#dependency-advisories)
  says why and when it goes.

## Licence

MIT. See [LICENSE](LICENSE). Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
