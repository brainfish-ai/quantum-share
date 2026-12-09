# Security Policy

## Dependency Security

This project uses post-quantum cryptography and takes dependency security seriously.

### Known Security Advisories

#### RUSTSEC-2026-0620: curve25519-dalek AVX-512 Backend Bug

**Status**: Not Applicable  
**Affected**: curve25519-dalek 4.1.3 (transitive dependency via x25519-dalek 2.0.1)  
**Impact**: None - this project only uses x25519-dalek for X25519 key exchange  
**Reason**: Per the advisory: "x-only multiplication used in x25519-dalek is unaffected"

The vulnerability only affects Edwards/Ristretto point operations when using the AVX-512 backend.
Our usage through x25519-dalek exclusively performs Montgomery curve (x-coordinate only) operations,
which are explicitly marked as unaffected in the advisory.

We will upgrade to x25519-dalek 2.1+ once released (which will transitively upgrade curve25519-dalek to 5.1+).

## Reporting a Vulnerability

If you discover a security vulnerability, please email security@brainfish.ai.
