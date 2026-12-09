# Quantum Share

> **Post-quantum secure secret sharing by [Brainfish](https://brainfish.ai)**

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/brainfish-ai/quantum-share/actions/workflows/ci.yml/badge.svg)](https://github.com/brainfish-ai/quantum-share/actions)

Quantum Share is an open-source, post-quantum alternative to [Yopass](https://yopass.se/) for sharing secrets (passwords, API keys, files) via one-time links. Built with Rust for security and performance, it uses modern cryptography to protect your secrets against both classical and quantum adversaries.

## 🔐 Features

- **End-to-end encryption**: All encryption happens in your browser via WebAssembly. The server never sees plaintext or keys.
- **Post-quantum cryptography**: Uses ML-KEM-768 (NIST FIPS 203, formerly CRYSTALS-Kyber) for quantum resistance.
- **Two encryption modes**:
  - **Classic mode**: XChaCha20-Poly1305 with 256-bit keys in URL fragments (quantum-resistant against passive attacks)
  - **PQC recipient mode**: Hybrid X25519 + ML-KEM-768 key encapsulation (quantum-resistant against active attacks)
- **One-time secrets**: Links expire after first view (burn-after-read)
- **Flexible expiry**: Choose 1 hour, 1 day, or 1 week expiration
- **Optional passphrase**: Add an extra authentication factor via Argon2id key derivation
- **File sharing**: Share encrypted files up to 10 MB
- **CLI tool**: Create and retrieve secrets from the terminal (`qshare`)
- **Self-hostable**: Easy deployment with Docker Compose
- **Zero-knowledge server**: Server stores only encrypted data with TTL

## 🏗️ Architecture

### Rust Workspace Structure

```
crates/
├── quantum-share-core/   # Core cryptography library (all tests passing ✅)
│   ├── classic.rs        # XChaCha20-Poly1305 symmetric encryption
│   ├── pqc.rs            # Hybrid X25519 + ML-KEM-768 implementation
│   ├── utils.rs          # Base64, HKDF, Argon2id, secure RNG
│   └── types.rs          # Encrypted data structures
├── quantum-share-wasm/   # WebAssembly bindings (wasm-bindgen)
├── quantum-share-api/    # Axum REST API server + Redis
└── quantum-share-cli/    # Clap CLI tool (qshare)
```

### Technology Stack

- **Crypto**: RustCrypto crates (`ml-kem 0.3.7`, `x25519-dalek 2.0`, `chacha20poly1305 0.10`, `hkdf 0.12`, `sha3 0.10`, `argon2 0.5`, `zeroize`)
  - Note: Some crypto deps pinned to 0.10/0.12 for WASM `getrandom` compatibility (0.11+ requires getrandom 0.4 which lacks WASM 'js' feature)
- **API**: Axum 0.8 + Tokio + Redis (`fred` client)
- **WASM**: wasm-bindgen + wasm-pack (target-specific getrandom override for WASM)
- **Frontend**: React + Vite + TypeScript
- **CLI**: Clap 4.x

### Cryptographic Design

#### Classic Mode
1. Generate random 256-bit symmetric key
2. Encrypt with XChaCha20-Poly1305 (24-byte nonce)
3. Optionally XOR key with Argon2id-derived passphrase key
4. Store encrypted payload on server, return key in URL fragment

#### PQC Recipient Mode
1. Recipient generates hybrid keypair (X25519 + ML-KEM-768)
2. Recipient shares public key via request URL
3. Sender encapsulates to recipient's public key:
   - Ephemeral X25519 key agreement
   - ML-KEM-768 encapsulation
   - HKDF-SHA3-256 to combine shared secrets
4. Encrypt data with derived 256-bit key via XChaCha20-Poly1305
5. Recipient decapsulates and decrypts

All operations use deterministic/byte-based RNG approach (via `getrandom`) to avoid `rand_core` version conflicts.

## 🚀 Quick Start

### Docker Compose (Recommended)

```bash
git clone https://github.com/brainfish-ai/quantum-share.git
cd quantum-share
docker-compose up -d
```

The app will be available at `http://localhost:8080`.

### Manual Setup

**Requirements**: Rust 1.83+, Redis, Node.js 20+ (for frontend build)

```bash
# Build Rust binaries
cargo build --release

# Build WASM
cd crates/quantum-share-wasm && wasm-pack build --target web

# Copy WASM to web
cp pkg/* ../../web/public/wasm/

# Build frontend
cd ../../web
npm install
npm run build

# Start Redis
redis-server

# Start API
REDIS_URL=redis://127.0.0.1:6379 PORT=3000 cargo run -p quantum-share-api

# Serve frontend (nginx or any static server)
npx serve -s web/dist -p 8080
```

Visit `http://localhost:8080`

## 🧪 Usage

### Web Interface

1. Visit the app URL
2. Choose **Classic** (share key with recipient) or **PQC Recipient** (recipient generates keypair first)
3. Enter your secret text or upload a file
4. Optionally set a passphrase
5. Click **Encrypt & Share**
6. Send the generated URL (+key for classic mode) to the recipient

### CLI Tool

#### Install

```bash
cargo install --path crates/quantum-share-cli
```

#### Create a classic secret

```bash
qshare create "My secret message" --api http://localhost:3000
# Or from a file:
qshare create /path/to/file --file --api http://localhost:3000
```

#### Create a PQC recipient request

```bash
qshare pqc-request --api http://localhost:3000
# Save the secret keys securely!
```

#### Send to a PQC recipient

```bash
qshare pqc-send REQUEST_ID "Secret for you" --api http://localhost:3000
```

#### Retrieve a secret

```bash
qshare get SECRET_ID --key YOUR_KEY --api http://localhost:3000
```

## 🔒 Security

See [SECURITY.md](SECURITY.md) for:
- Cryptographic algorithm details
- Threat model
- Security best practices
- Responsible disclosure policy

## 🧪 Development

### Run tests

```bash
cargo test --workspace
```

All 16 core library tests pass, covering:
- Classic encryption/decryption roundtrips
- PQC encryption/decryption roundtrips
- Passphrase protection
- Serialization
- Edge cases

### Linting

```bash
cargo clippy --workspace
cargo fmt --check
```

### Security audits

```bash
cargo install cargo-audit cargo-deny
cargo audit
cargo deny check
```

## 🤝 Contributing

Contributions welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md).

## 📜 License

MIT License - see [LICENSE](LICENSE)

## 🙏 Acknowledgments

- Inspired by [Yopass](https://yopass.se/)
- Built by [Brainfish](https://brainfish.ai) for the community
- Uses NIST-standardized ML-KEM-768 (FIPS 203)

## 📞 Support

- **Issues**: [GitHub Issues](https://github.com/brainfish-ai/quantum-share/issues)
- **Website**: [brainfish.ai](https://brainfish.ai)
