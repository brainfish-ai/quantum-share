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
- **One-time secrets are deleted as they're read.** Opening uses Redis `GETDEL`, so concurrent opens can't
  both succeed. A confirmation step before decrypting stops link previewers from using up the one read.
- **Everything expires.** Secrets and requests carry a Redis TTL of 1 hour, 1 day or 1 week. The Compose
  file runs Redis without persistence.
- **Requests use hybrid post-quantum encryption.** X25519 and ML-KEM-768 (FIPS 203) shared secrets are
  combined with HKDF-SHA3-256, so a reply stays private unless both are broken. The request link carries
  a fingerprint of the public key, and the sender's browser refuses to encrypt if the server returns a
  different key.
- **Request replies need a token to collect.** Only the requester's token (constant-time compared) can
  collect or cancel, and a request accepts one reply.

It does **not** protect against a compromised sender or recipient device, a full link forwarded to someone
else, or a recipient who copies the secret after reading it. Whoever runs the server controls the
JavaScript it serves; self-host if you need to trust that code.

## Web hardening

[nginx.conf](nginx.conf) sends, and the Playwright suite runs under:

- `Content-Security-Policy` with `default-src 'none'` and only `'self'` sources. `'wasm-unsafe-eval'` is
  there so the page can compile the crypto WASM; it does not allow `eval()`.
- `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`,
  `X-Content-Type-Options: nosniff`, and a restrictive `Permissions-Policy`.

The page has no third-party scripts, fonts or analytics.

## Dependency advisories

CI runs `cargo audit --deny warnings` and `cargo deny check` on every push, with no ignored advisories.
Findings are fixed by upgrading or replacing the dependency. If an ignore ever becomes unavoidable, it is
limited to that one advisory ID and explained here, in `deny.toml`, and next to the CI command.

RUSTSEC-2026-0620 (curve25519-dalek AVX-512 backend) was previously ignored because no x25519-dalek
release depended on a fixed curve25519-dalek. x25519-dalek 3.0 does (curve25519-dalek 5.1), so the
workspace now uses it and the ignore is gone.
