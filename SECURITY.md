# Security

## Reporting a vulnerability

Email security@brainfish.ai. Please don't open a public issue.

## Threat model

Quantum Share protects a secret from the server operator, anyone who reads the server's storage or logs,
and anyone on the network, as long as they don't also get the full link.

- **Encryption happens on the client.** The browser (WASM built from `quantum-share-core`) or the CLI
  encrypts before upload. The server stores ciphertext and a few flags: one-time, passphrase, file, expiry.
- **The key travels in the URL fragment.** Browsers don't send the part after `#` to servers, and the app
  sets `Referrer-Policy: no-referrer`.
- **One-time secrets are deleted as they're read.** Self-hosted, opening uses Redis `GETDEL`. On Cloudflare,
  each secret has its own Durable Object, which reads and deletes in one storage turn and handles one
  request at a time. Either way, concurrent opens can't both succeed, and the e2e suite checks it with 20 at
  once. A confirmation step before decrypting stops link previewers from using up the one read.
- **Everything expires.** Secrets and requests last 1 hour, 1 day or 1 week: a Redis TTL self-hosted, a
  Durable Object alarm on Cloudflare. Ciphertexts over 64 KiB on Cloudflare live in R2 and are deleted with
  their secret, and an R2 lifecycle rule removes anything older than 8 days. The Compose file runs Redis
  without persistence.
- **Requests use hybrid post-quantum encryption.** X25519 and ML-KEM-768 (FIPS 203) shared secrets are
  combined with HKDF-SHA3-256, so a reply stays private unless both are broken. The request link carries
  a fingerprint of the public key, and the sender's browser refuses to encrypt if the server returns a
  different key.
- **Request replies need a token to collect.** Only the requester's token (constant-time compared) can
  collect or cancel, and a request accepts one reply.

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
JavaScript it serves; self-host if you need to trust that code.

## Web hardening

[nginx.conf](nginx.conf) and the Cloudflare Worker send, and the Playwright suite runs under:

- `Content-Security-Policy` with `default-src 'none'` and only `'self'` sources. `'wasm-unsafe-eval'` is
  there so the page can compile the crypto WASM; it does not allow `eval()`.
- `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, and a restrictive `Permissions-Policy`.

The Worker also sends `Strict-Transport-Security`. The page has no third-party scripts, fonts or analytics.
The one exception is optional: when Turnstile is on, the Worker adds `https://challenges.cloudflare.com` to
`script-src` and `frame-src` so the widget can load.

The self-hosted server sends email over rustls with aws-lc-rs, which prefers the X25519MLKEM768
post-quantum key exchange where the provider supports it.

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
