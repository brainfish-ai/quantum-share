# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in Quantum Share, please report it responsibly:

1. **DO NOT** open a public GitHub issue
2. Email security concerns to: security@brainfish.ai
3. Include:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

We will acknowledge your report within 48 hours and provide a detailed response within 7 days.

## Security Design

### Encryption Architecture

Quantum Share uses a defense-in-depth approach with Rust-based cryptography compiled to WebAssembly:

#### Classic Mode
- **Symmetric encryption**: XChaCha20-Poly1305 (256-bit keys, 192-bit nonces)
- **Key generation**: Cryptographically secure random bytes via `getrandom`
- **Key storage**: URL fragment only (never sent to server)
- **Nonce**: 24 bytes randomly generated per encryption
- **Authentication**: Poly1305 MAC (authenticated encryption)
- **Key derivation**: HKDF-SHA3-256 for key combination
- **Passphrase KDF**: Argon2id (65536 iterations, 3 parallelism, 4 MiB memory)

#### Post-Quantum Recipient Mode
- **Key encapsulation**: Hybrid X25519 + ML-KEM-768 (NIST FIPS 203)
- **Data encryption**: XChaCha20-Poly1305
- **Hybrid security**: Breaking requires compromising BOTH X25519 AND ML-KEM-768
- **Forward secrecy**: Ephemeral key exchange per secret
- **Deterministic operations**: Uses byte-based APIs to avoid RNG version conflicts
- **Key combination**: HKDF-SHA3-256 to mix X25519 and ML-KEM shared secrets

#### Implementation Details
- **Core library**: Pure Rust (`quantum-share-core` crate)
- **WASM compilation**: wasm-bindgen with bulk-memory optimization
- **Memory security**: Zeroize for sensitive data cleanup
- **Dependencies**: RustCrypto ecosystem (`ml-kem 0.3.7`, `x25519-dalek 2.0`, `chacha20poly1305 0.10`)
- **No unsafe code**: Core crypto uses safe Rust only

### Server-Side Security

The server (Axum + Redis):
- **Never** receives plaintext data or encryption keys
- **Zero-knowledge**: Stores only ciphertext, metadata, and expiry timestamps
- **TTL enforcement**: Redis automatic expiration
- **Burn-after-read**: Atomic delete on first access for one-time secrets
- **No persistence**: Encrypted data exists only in memory (Redis)
- **API validation**: Strict type checking and size limits (10 MB max)

### Browser-Side Security

Client-side operations (WASM):
- **All encryption/decryption happens in-browser via WebAssembly**
- **Keys never leave the browser environment**
- **URL fragments not sent in HTTP requests**
- **No localStorage/sessionStorage of sensitive data**
- **Sandboxed execution**: WASM provides memory isolation
- **Constant-time operations**: RustCrypto implements timing-safe primitives

## Threat Model

### In Scope

✅ **Server compromise**: Attacker gains full access to the server
- Impact: Can see ciphertext and metadata, but not plaintext or keys
- Mitigation: End-to-end encryption with keys never server-side

✅ **Network eavesdropping**: Attacker intercepts network traffic
- Impact: Can see ciphertext only
- Mitigation: TLS + E2E encryption + keys in URL fragments

✅ **Quantum adversaries**: Future quantum computers (Shor's algorithm)
- Impact: Could break X25519 alone via Grover's algorithm
- Mitigation: ML-KEM-768 for quantum resistance (NIST-standardized)

✅ **Storage later, decrypt later**: Attacker stores encrypted data for future decryption
- Impact: If crypto is broken in future, old secrets could be decrypted
- Mitigation: Hybrid cryptography (requires breaking both classical and PQ)

✅ **Passive MitM**: Attacker records all traffic for later analysis
- Impact: Encrypted data remains protected even with quantum computer
- Mitigation: Post-quantum KEM prevents retrospective decryption

### Out of Scope

❌ **Endpoint compromise**: Attacker controls sender/recipient device  
❌ **Active MitM during key exchange**: Attacker modifies requests in real-time  
❌ **Social engineering**: Attacker tricks user into revealing secrets  
❌ **Physical access**: Attacker has physical access to devices  
❌ **Insider threats**: Malicious user with legitimate access  
❌ **Side-channel attacks**: Timing, power analysis, cache attacks (use hardened devices)  
❌ **Supply chain attacks**: Compromised dependencies (use `cargo audit` / `cargo deny`)

### Assumptions

We assume:
- TLS 1.3 is properly configured and not compromised
- Browser WebAssembly environment is trusted
- User devices are not compromised by malware
- Operating system RNG (`getrandom`) is secure
- RustCrypto implementations are correct (community-audited)
- Redis instance is secured with authentication

## Known Limitations

1. **URL-based secrets**: Classic mode puts keys in URLs, which may be logged
   - Risk: Browser history, proxy logs, server access logs
   - Mitigation: Use PQC recipient mode or passphrases; advise incognito/private mode

2. **Browser history**: URLs with keys may persist in history
   - Mitigation: Clear history after use; use private browsing

3. **Clipboard exposure**: Copy-paste may leave traces
   - Mitigation: Clear clipboard after use; use secure channels

4. **No sender authentication**: Anyone with the link can decrypt
   - Mitigation: Optional passphrase protection; share via authenticated channels

5. **Denial of Service**: Attacker could spam the API
   - Mitigation: Implement rate limiting, CAPTCHA, or IP blocking in production

6. **Redis persistence**: Data in Redis memory until TTL expires
   - Mitigation: Use shortest necessary TTL; Redis eviction policies

## Best Practices for Users

1. **Use HTTPS**: Always access Quantum Share over HTTPS
2. **Secure channels**: Share links via encrypted channels (Signal, Matrix, ProtonMail)
3. **Private mode**: Use incognito/private browsing for sensitive secrets
4. **Passphrases**: Add strong passphrases for extra security layer
5. **Verify recipients**: Ensure you're sending to the right person (out-of-band verification)
6. **Short expiry**: Use shortest necessary expiry time (1 hour vs 1 week)
7. **One-time links**: Enable burn-after-read when possible
8. **Clear clipboard**: Clear clipboard after pasting secrets
9. **Close tabs**: Close secret tabs after viewing
10. **Self-host**: For maximum control, self-host behind your firewall

## Security Updates

We monitor:
- RustCrypto security advisories
- `cargo audit` / `cargo deny` checks (CI enforced)
- Rust security announcements
- Redis security issues
- WASM security best practices

Security patches are released promptly. Subscribe to [GitHub Security Advisories](https://github.com/brainfish-ai/quantum-share/security/advisories).

## Cryptographic Library Audits

Our Rust dependencies:
- **RustCrypto** (`chacha20poly1305`, `hkdf`, `sha3`, `argon2`): Community-reviewed, widely used
- **ml-kem 0.3.7**: NIST FIPS 203 implementation, open-source
- **x25519-dalek**: Audited Curve25519 implementation
- **getrandom**: OS-level entropy, battle-tested

We do NOT implement our own cryptographic primitives. All crypto is from established, peer-reviewed libraries.

## Compliance

Quantum Share is designed with:
- **NIST Post-Quantum Cryptography** standards (FIPS 203 ML-KEM-768)
- **OWASP** security best practices
- **GDPR** principles (data minimization, right to erasure via TTL)
- **Zero-knowledge architecture**

However, **this software is provided as-is without warranty**. See [LICENSE](LICENSE) for details.

## Security Checklist for Self-Hosting

- [ ] Enable HTTPS with valid TLS 1.3 certificates (Let's Encrypt)
- [ ] Set strong Redis password (`requirepass` in redis.conf)
- [ ] Enable Redis TLS if remote
- [ ] Configure firewall rules (allow only 80/443)
- [ ] Implement rate limiting (nginx `limit_req_zone` or Cloudflare)
- [ ] Enable access logging and monitoring
- [ ] Keep Rust and dependencies updated (`cargo update`)
- [ ] Run `cargo audit` regularly
- [ ] Set proper CORS policies in production
- [ ] Review and harden nginx/reverse proxy configuration
- [ ] Consider DDoS protection (Cloudflare, AWS Shield)
- [ ] Implement intrusion detection (fail2ban, crowdsec)
- [ ] Disable Redis persistence if not needed (`save ""` in redis.conf)
- [ ] Use separate Redis instance (not shared with other apps)

## Acknowledgments

We thank the security research community and the Rust cryptography community for helping improve Quantum Share. Responsible disclosure is appreciated.

---

**Last updated**: December 2024  
**Cryptographic implementation**: Rust + RustCrypto + NIST FIPS 203  
**Contact**: security@brainfish.ai
