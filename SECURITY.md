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

Quantum Share uses a defense-in-depth approach:

#### Classic Mode
- **Symmetric encryption**: XChaCha20-Poly1305
- **Key generation**: 256-bit cryptographically secure random keys
- **Key storage**: URL fragment only (never sent to server)
- **Nonce**: Randomly generated per encryption
- **Authentication**: Poly1305 MAC

#### Post-Quantum Mode
- **Key encapsulation**: Hybrid X25519 + ML-KEM-768 (NIST FIPS 203)
- **Data encryption**: XChaCha20-Poly1305
- **Hybrid security**: Breaking requires compromising both X25519 AND ML-KEM
- **Forward secrecy**: Ephemeral key exchange

### Server-Side Security

The server:
- **Never** receives plaintext data or encryption keys
- Stores only ciphertext, metadata, and expiry timestamps
- Enforces TTL (time-to-live) on all secrets
- Implements burn-after-read for one-time secrets
- Uses Redis with optional authentication

### Browser-Side Security

Client-side operations:
- All encryption/decryption happens in-browser
- Keys never leave the browser environment
- URL fragments are not sent in HTTP requests
- Uses modern Web Crypto APIs where possible
- No localStorage/sessionStorage of sensitive data

## Threat Model

### In Scope

✅ **Server compromise**: Attacker gains access to the server
- Impact: Can see ciphertext and metadata, but not plaintext or keys
- Mitigation: End-to-end encryption

✅ **Network eavesdropping**: Attacker intercepts network traffic
- Impact: Can see ciphertext only
- Mitigation: TLS + E2E encryption + keys in URL fragments

✅ **Quantum adversaries**: Future quantum computers
- Impact: Could break classical crypto (RSA, ECC)
- Mitigation: ML-KEM-768 for quantum resistance

✅ **Storage later, decrypt later**: Attacker stores encrypted data for future decryption
- Impact: If crypto is broken in future, old secrets could be decrypted
- Mitigation: Post-quantum cryptography

### Out of Scope

❌ **Endpoint compromise**: Attacker controls sender/recipient device
❌ **Social engineering**: Attacker tricks user into revealing secrets
❌ **Physical access**: Attacker has physical access to devices
❌ **Insider threats**: Malicious user with legitimate access
❌ **Side-channel attacks**: Timing, power analysis, etc. (use hardened devices)

### Assumptions

We assume:
- TLS is properly configured and not compromised
- Browser JavaScript environment is trusted
- User devices are not compromised
- Random number generators are secure
- Cryptographic libraries are correctly implemented

## Known Limitations

1. **URL-based secrets**: Classic mode puts keys in URLs, which may be logged by browsers, proxies, or analytics
   - Mitigation: Use PQC mode or passphrases for high-security scenarios

2. **Browser history**: URLs with keys may appear in browser history
   - Mitigation: Advise users to use private/incognito mode for sensitive secrets

3. **Copy-paste**: Users must securely transmit URLs
   - Mitigation: Encourage secure channels (Signal, encrypted email)

4. **No authentication**: Anyone with the link can decrypt
   - Mitigation: Optional passphrase protection

5. **Denial of Service**: Attacker could spam the API
   - Mitigation: Implement rate limiting in production

## Best Practices for Users

1. **Use HTTPS**: Always access Quantum Share over HTTPS
2. **Secure channels**: Share links via encrypted channels (Signal, ProtonMail, etc.)
3. **Private mode**: Use incognito/private browsing for sensitive secrets
4. **Passphrases**: Add passphrases for extra security
5. **Verify recipients**: Ensure you're sending to the right person
6. **Short expiry**: Use shortest necessary expiry time
7. **One-time links**: Enable burn-after-read when possible
8. **Clear clipboard**: Clear clipboard after pasting secrets
9. **Close tabs**: Close secret tabs after viewing
10. **Self-host**: For maximum control, self-host the application

## Security Updates

We monitor:
- Cryptographic library vulnerabilities
- Dependency security advisories
- Node.js security releases
- Redis security issues

Updates are released promptly when security issues are discovered.

## Cryptographic Library Audits

Our dependencies:
- **@noble/ciphers**: Audited by Cure53
- **@noble/curves**: Audited by Cure53
- **pqc-kyber**: Open-source implementation, community reviewed

We do not implement our own cryptographic primitives.

## Compliance

Quantum Share is designed with the following in mind:
- NIST Post-Quantum Cryptography standards (FIPS 203)
- OWASP security best practices
- GDPR (data minimization, right to erasure)

However, **this software is provided as-is without warranty**. See LICENSE for details.

## Security Checklist for Self-Hosting

- [ ] Enable HTTPS with valid TLS certificates
- [ ] Set strong Redis password
- [ ] Enable Redis TLS if remote
- [ ] Configure firewall rules
- [ ] Implement rate limiting
- [ ] Enable logging and monitoring
- [ ] Keep dependencies updated
- [ ] Regularly backup Redis data (optional)
- [ ] Set proper CORS policies
- [ ] Review and harden nginx configuration
- [ ] Consider DDoS protection
- [ ] Implement intrusion detection

## Acknowledgments

We thank the security research community for helping improve Quantum Share. Responsible disclosure is appreciated.

---

Last updated: December 2026
