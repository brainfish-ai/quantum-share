# Security

## Reporting a vulnerability

Email security@brainfish.ai. Please don't open a public issue.

## Threat model

Quantum Share protects a secret from the server operator, anyone who reads the server's storage or logs,
and anyone on the network, as long as they don't also get the full link. The details, including what it
can't protect against, are in [docs/threat-model.md](docs/threat-model.md).

- **Encryption happens on the client.** The browser (WASM built from `quantum-share-core`) or the CLI
  encrypts before upload. The server stores ciphertext, a few flags (one-time, passphrase, file), the
  expiry, and hashes of access tokens.
- **The key travels in the URL fragment.** Browsers don't send the part after `#` to servers, and the app
  sets `Referrer-Policy: no-referrer`. The page reads the fragment once, then removes it from the address
  bar and history with `history.replaceState`.
- **The metadata is bound to the ciphertext.** The AEAD's associated data holds the format version, the
  purpose (secret or reply), the one-time, passphrase and file flags, the lifetime and the id. A server
  that flips a flag, stretches the expiry or moves a ciphertext to another id makes decryption fail.
- **Ids aren't enough to fetch anything.** Every read presents a 256-bit token derived with
  HKDF-SHA3-256 from what the link carries: the link key for secrets, the key fingerprint for sending a
  reply, and the request's seed for collecting it. The server stores a domain-separated SHA3-256 of each
  token, compares in constant time, and answers a wrong token with the same 404 as a missing id. A
  leaked id, or a server log of one, can't be used to burn a one-time secret.
- **One-time secrets are deleted as they're read.** Self-hosted, opening uses Redis `GETDEL`. On Cloudflare,
  each secret has its own Durable Object, which reads and deletes in one storage turn and handles one
  request at a time. Either way, concurrent opens can't both succeed, and the e2e suite checks it with 20 at
  once. A confirmation step before decrypting stops link previewers from using up the one read.
- **Everything expires.** Secrets and requests last 1 hour, 1 day or 1 week: a Redis TTL self-hosted, a
  Durable Object alarm on Cloudflare. Ciphertexts over 64 KiB on Cloudflare live in R2 and are deleted with
  their secret, and an R2 lifecycle rule removes anything older than 8 days. The Compose file runs Redis
  without persistence.
- **Requests use X-Wing.** [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
  (draft-connolly-cfrg-xwing-kem-06) combines ML-KEM-768 (FIPS 203) and X25519 with SHA3-256 over both
  shared secrets, both ciphertexts and the X25519 public key, so a reply stays private unless both are
  broken. The request link carries a 160-bit fingerprint of the public key, and the sender refuses to
  encrypt if the server returns a different key. X25519 keys that would give an all-zero shared secret
  are rejected: the request key by the server when it's registered and by the sender before encrypting,
  and the reply's ephemeral key by the requester when decrypting.
- **Request keys are sealed in the browser.** The seed and any collected reply are encrypted with AES-GCM
  under a WebCrypto key created as non-extractable and kept in IndexedDB, with the request id as
  associated data. `localStorage` holds only public fields and ciphertext. Both are deleted once the
  reply is read. This keeps raw keys out of storage dumps, backups and disk images; it doesn't stop
  script running on the origin, which can ask the browser to unseal them.
- **Key material is wiped after use.** In the Rust core, CLI and WASM, keys, seeds, shared secrets,
  passphrase-derived keys and plaintext buffers are held in `Zeroizing` and cleared when dropped. Browsers
  give no such guarantee for JavaScript strings; the app clears the byte buffers it controls.
- **The CLI keeps secrets off the command line.** It reads secrets and links from stdin, asks for
  passphrases without echo (`-P`), and reads `QSHARE_PASSPHRASE` and `QSHARE_KEY`. Values passed as
  arguments still work, with a warning, because argv is visible to other local users and saved in shell
  history.
- **Local MCP stays zero-knowledge.** `qshare mcp` encrypts and decrypts locally with the same code as
  the CLI, never logs tool arguments or results, and keeps request keys in `0600` files.
- **Hosted MCP (`/mcp`) never takes secrets as tool arguments.** Share uses a browser form with
  client-side encryption (zero-knowledge). Remote collect is an explicitly labelled exception: the
  server holds a request seed, decrypts **in memory once** for the OAuth user who created the request,
  and never stores, logs or caches plaintext. See [docs/mcp.md](docs/mcp.md).
- **The Slack app never sees secrets.** When you run `/qshare` in Slack, it opens the web app in your
  browser where you encrypt before upload. The signed, short-lived context token tells the app which
  workspace and user you are, so it can optionally post the link to Slack after you create it. What
  Slack can see: the link it posts and metadata (who shared with whom, when), but never the secret
  itself, the key, or passphrases. Workspace bot tokens are encrypted at rest. See
  [docs/slack.md](docs/slack.md).

- **Email never needs the key.** "Email the link" sends the link without its key by default, and the page
  tells the sender to share the key another way. Putting the key in the email is a separate choice behind a
  warning, because the key then passes through the server, Resend and the recipient's mailbox. Passphrases
  are never emailed. Links are built from the configured `PUBLIC_URL`, not the request's Host header.
- **Email addresses aren't kept.** An address for "Email the link" is used for one send. A requester's
  address for the reply notice is stored with the request until the notice is sent, or until the request
  is collected, revoked or expires. The notice says a reply is waiting and contains none of it. Each secret
  can be emailed 3 times, and sends are rate-limited per IP.
- **Abuse limits.** Creating secrets, requests and replies, and sending email, are rate-limited per client
  IP. On Cloudflare, Turnstile can also be required for creating secrets and requests and for sending email.

It does **not** protect against a compromised sender or recipient device, a full link forwarded to someone
else, or a recipient who copies the secret after reading it. Whoever runs the server controls the
JavaScript it serves. The build is reproducible and each release publishes the hash of every file, so a
deployment can be checked (see [Build integrity](#build-integrity)); self-host if you need to control that
code yourself.

## Format versions

Every envelope carries `v`. Version 2 is described above. Version 1, used up to 1.0.0, combined ML-KEM-768
and X25519 with its own HKDF construction, put a 64-bit fingerprint in request links, XORed the
passphrase key into the link key, bound no metadata, and gave out ids that opened a secret on their own.

The rule is **decrypt v1, never create v1**:

- Clients only create v2. Servers refuse v1 uploads with `400 outdated_client`, so an old cached page or
  CLI can't keep making weaker secrets.
- Secret links made with v1 keep opening until they expire (a week at most). v1 records have no token
  hash, so the server serves them without one, as before.
- v1 requests can still be collected with the token the server issued, from a key file or a browser that
  holds it. They no longer accept replies (`410 outdated_request`), and senders see that the link is from
  an older version.
- `tests/vectors/format-v1.json` and `format-v2.json` are frozen. The KATs fail if either format's output
  or decryption changes, so any future change needs a new version number.

Known-answer tests also pin each primitive: the NIST ACVP ML-KEM-768 vectors, the X-Wing draft-06 vectors,
XChaCha20-Poly1305 from draft-irtf-cfrg-xchacha, HKDF from RFC 5869, Argon2id from RFC 9106 and SHA3-256.

## Web hardening

[nginx.conf](nginx.conf) and the Cloudflare Worker send, and the Playwright suite runs under:

- `Content-Security-Policy` with `default-src 'none'` and only `'self'` sources. `'wasm-unsafe-eval'` is
  there so the page can compile the crypto WASM; it does not allow `eval()`.
- `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, and a restrictive `Permissions-Policy`.

The Worker also sends `Strict-Transport-Security: max-age=63072000; includeSubDomains`: two years, for this
host and any below it. It deliberately has no `preload`. The preload list works on whole registrable
domains, so preloading would bind every host under brainfish.ai, which other projects own. CI fails if
the header changes or gains `preload`. nginx listens on plain HTTP behind your TLS terminator, so set HSTS
there when you self-host.

The page has no third-party scripts, fonts or analytics. The one exception is optional: when Turnstile is
on, the Worker adds `https://challenges.cloudflare.com` to `script-src` and `frame-src` so the widget can
load.

The self-hosted server sends email over rustls with aws-lc-rs, which prefers the X25519MLKEM768
post-quantum key exchange where the provider supports it.

## Build integrity

- **Subresource Integrity.** The page's script and stylesheet carry `integrity="sha384-..."`, taken from
  the final bundle and checked against `dist` in CI (`npm run check:integrity`). The crypto worker and the
  WASM it loads are referenced by content-hashed names from inside that script; browsers have no
  integrity attribute for workers, so those two are covered by the manifest below.
- **Reproducible build.** CI builds the WASM and web app a second time from a copy of the repository at
  another path, with a fresh Cargo target directory, and fails unless every file is byte-identical.
- **Published hashes.** Each release attaches `quantum-share-web-vX.Y.Z.tar.gz`, `web-SHA256SUMS` (the
  SHA-256 of every file the site serves) and `web-build-info.txt` (commit, rustc, wasm-pack, Node and npm
  versions). They're listed in the release's `SHA256SUMS`, which has GitHub build provenance like the CLI
  archives and images.
- **Checking a deployment.** The deploy workflow checks that the live site serves exactly the files it
  built. To check it yourself:

  ```bash
  gh release download vX.Y.Z -R brainfish-ai/quantum-share -p web-SHA256SUMS -p SHA256SUMS
  gh attestation verify web-SHA256SUMS -R brainfish-ai/quantum-share
  node web/scripts/verify-deployment.mjs https://share.brainfish.ai web-SHA256SUMS
  ```

  This shows what was served when you checked, not what every visitor got. Rebuilding with the versions
  in `web-build-info.txt` and comparing with `npm run manifest` checks the release itself.

## Dependency advisories

CI runs `cargo audit --deny warnings` and `cargo deny check` on every push. Findings are fixed by upgrading
or replacing the dependency. If an ignore becomes unavoidable, it is limited to that one advisory ID and
explained here, in `deny.toml`, and next to the CI command.

One advisory is ignored:

- **RUSTSEC-2026-0543, chrono is unmaintained.** This is an informational notice, not a vulnerability. The
  Cloudflare Worker needs the `worker` crate, and its latest release (0.9.0) depends on chrono with no way to
  turn it off. Upstream [workers-rs#1149](https://github.com/cloudflare/workers-rs/pull/1149) replaces chrono
  with optional Jiff but isn't released, and depending on an unreleased branch would be a worse supply-chain
  risk. chrono is only in the Worker's build; the self-hosted server and the CLI don't include it. A CI step
  fails if anything other than `worker` starts depending on chrono. The ignore goes when a `worker` release
  drops it.

RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend) was previously ignored because no x25519-dalek
release depended on a fixed curve25519-dalek. x25519-dalek 3.0 does (curve25519-dalek 5.1), so the
workspace now uses it and the ignore is gone.
