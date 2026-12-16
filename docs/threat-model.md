# Threat model

What Quantum Share protects, from whom, and where that stops. This describes format v2; see
[SECURITY.md](../SECURITY.md#format-versions) for v1 and how the two coexist. For a readable walkthrough with
diagrams, see [How Quantum Share keeps a secret](https://share.brainfish.ai/security).

## What is protected

| Asset | Where it lives | Who can read it |
| --- | --- | --- |
| Secret or file plaintext | Sender's and recipient's devices | The sender, and whoever holds the full link (and passphrase, if set) |
| Link key | The link's fragment, the sender's page, the recipient's page | Whoever holds the full link |
| Passphrase | The sender's and recipient's heads, and whatever channel they share it over | Them |
| Request seed (private key) | The requester's browser, sealed; or a key file | The requester |
| Ciphertext and metadata | The server, until opened, collected or expired | The operator; it's useless without the key |
| Token hashes | The server | The operator; they can't be turned back into tokens |
| Email addresses | The server, briefly; Resend | The operator and Resend, until the send |

## Adversaries

**A curious or compromised server operator, or anyone who reads its storage, backups or logs.** They see
ciphertext, sizes, timing, client IPs, the one-time, passphrase and file flags, expiry, and token hashes.
They don't see keys, passphrases, file names or plaintext. Ids in logs don't let them open or burn a
secret, because every read needs a token derived from the link key. Changing the stored flags, lifetime
or id, or swapping ciphertexts between secrets, makes decryption fail, because all of that is bound into
the AEAD's associated data.

**A network attacker.** TLS covers transport, and HSTS keeps browsers on HTTPS for this host and the ones
below it. The fragment never leaves the browser, and `Referrer-Policy: no-referrer` keeps the page's URL
out of requests to other sites.

**Someone who records traffic now to decrypt later with a quantum computer.** Link secrets use a 256-bit
symmetric key, which Grover's algorithm only weakens to about 128 bits of work. Requests use X-Wing, so the
reply's key stays secret while either ML-KEM-768 or X25519 holds. Cloudflare offers the X25519MLKEM768
TLS key exchange to browsers that support it, and older ones fall back to classical TLS; either way the
content was encrypted before it was sent.

**A server that hands out the wrong request key.** The link carries a 160-bit fingerprint of the public
key, and the sender's browser or CLI refuses to encrypt to any other key. Finding a different key with the
same fingerprint takes about 2^160 work.

**Link previewers and scanners.** Opening needs a click on the page, so a bot that fetches the link
doesn't burn a one-time secret. A bot that runs the page's JavaScript and clicks could; the burn is then
visible to the recipient as a missing secret.

**Other software on the requester's machine that reads browser storage**, such as backup tools, disk
images or a stolen profile directory. Request seeds and collected replies are sealed under a
non-extractable WebCrypto key in IndexedDB, so the stored bytes don't include the raw seed.

## What it doesn't protect against

- **A compromised sender or recipient device**: malware, a malicious browser extension, or someone at the
  keyboard. They see what the user sees. A malicious extension with access to the page can also ask the
  browser to unseal stored request keys.
- **The server sending malicious JavaScript.** Whoever runs the server controls the code the browser runs,
  and that code could leak keys. Subresource Integrity doesn't change this, because the same server sends
  the HTML that names the hashes. What helps: the build is reproducible, each release publishes the hash of
  every served file with build provenance, and `web/scripts/verify-deployment.mjs` compares a live site
  with a release. That shows what the site served when you checked, not what it served to someone else.
  The CLI, or self-hosting, avoids depending on served code.
- **An AI agent's model and its provider.** With local `qshare mcp`, the secrets an agent shares, opens or
  collects pass through the model's context and whatever the client and provider log or keep; the
  Quantum Share server still sees only ciphertext. Hosted `/mcp` keeps share zero-knowledge (browser
  form) but remote collect is labelled not zero-knowledge: the server holds a seed and decrypts in
  memory once for the OAuth user. See [mcp.md](mcp.md).
- **A full link that's forwarded, pasted into the wrong chat, or synced.** Anyone with the link can open
  the secret, once. Use a passphrase sent another way, or "link and key separately", when the channel
  isn't trusted. The app removes the key from the address bar after reading it, but a copy pasted into a
  chat stays there.
- **The recipient keeping a copy.** Once decrypted, it's theirs.
- **Traffic analysis.** The server sees who uploads and opens, when, from which IPs, and how big the
  ciphertext is; it isn't padded. Use Tor or a VPN if that matters.
- **Weak passphrases once the link leaks.** A passphrase protects a secret whose link reaches the wrong
  person. Argon2id (64 MiB, 3 passes) slows guessing, but someone with the link who can get the ciphertext
  in time can still guess offline, so use a long one.
- **Denial of service.** The operator can delete or withhold anything. A requester who loses their
  browser data and has no key file can't read the reply.
- **Memory of a running process.** The Rust code wipes keys when it drops them, but swap, crash dumps and
  JavaScript's own copies are out of its control.

## How the pieces derive from each other

All derivations are HKDF-SHA3-256 with no salt and a distinct `quantum-share/v2/...` label.

```text
link key (32 random bytes)
├─ aead-key ── with the Argon2id key, if any ──> XChaCha20-Poly1305 key
└─ retrieval-token ──> token ──> SHA3-256("…/token-hash" ‖ token) stored by the server

request seed (32 random bytes)
├─ X-Wing key pair ──> public key ──> SHA3-256("…/fingerprint" ‖ pk)[0..20] ──> link fragment
│                                                                 └─ reply-token ──> hash stored
└─ collect-token ──> hash stored

reply: X-Wing shared secret ── aead-key, with the Argon2id key, if any ──> XChaCha20-Poly1305 key
```

Associated data, for both secrets and replies:

```text
"quantum-share\0" ‖ version ‖ purpose ‖ flags ‖ lifetime (u32, seconds) ‖ id length ‖ id
```

## Testing

- Known-answer tests for ML-KEM-768 (NIST ACVP), X-Wing (draft-06), XChaCha20-Poly1305, HKDF, Argon2id and
  SHA3-256, and frozen vectors for both envelope formats, in `crates/quantum-share-core/tests/kat.rs`.
- Server tests for token checks, legacy records, id collisions and refusing v1 uploads.
- End-to-end tests in Chromium, desktop and mobile, against both the axum server and the Worker. They cover
  single-use under 20 concurrent opens, wrong and missing tokens, the fragment being removed from the URL,
  a server that swaps the request key, sealed storage and its migration, and the CLI and browser
  interoperating.
