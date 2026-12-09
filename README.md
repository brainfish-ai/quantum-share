# Quantum Share

> **Post-quantum secure secret sharing by [Brainfish](https://brainfish.ai)**

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/brainfish-ai/quantum-share/actions/workflows/ci.yml/badge.svg)](https://github.com/brainfish-ai/quantum-share/actions)

Quantum Share is an open-source, post-quantum alternative to [Yopass](https://yopass.se/) for sharing secrets (passwords, API keys, files) via one-time links. It uses modern cryptography to protect your secrets against both classical and quantum adversaries.

## 🔐 Features

- **End-to-end encryption**: Encryption happens in your browser. The server never sees plaintext or keys.
- **Post-quantum cryptography**: Uses ML-KEM-768 (NIST FIPS 203, formerly CRYSTALS-Kyber) for quantum resistance.
- **Two encryption modes**:
  - **Classic mode**: XChaCha20-Poly1305 with 256-bit keys in URL fragments (already quantum-resistant against passive attacks)
  - **PQC mode**: Hybrid X25519 + ML-KEM-768 key encapsulation (quantum-resistant against active attacks)
- **One-time secrets**: Links expire after first view (burn-after-read)
- **Flexible expiry**: Choose 1 hour, 1 day, or 1 week expiration
- **Optional passphrase**: Add an extra authentication factor
- **File sharing**: Share encrypted files up to 10 MB
- **CLI tool**: Create and retrieve secrets from the terminal
- **Self-hostable**: Easy deployment with Docker Compose

## 🚀 Quick Start

### Docker Compose (Recommended)

```bash
git clone https://github.com/brainfish-ai/quantum-share.git
cd quantum-share
docker-compose up -d
```

The app will be available at `http://localhost`.

### Manual Setup

Requirements: Node.js 20+, Redis

```bash
# Install dependencies
npm install

# Start Redis
redis-server

# Start API
npm run dev -w api

# Start web UI (in another terminal)
npm run dev -w web
```

Visit `http://localhost:5173`

## 🧪 Usage

### Web Interface

1. Visit the app URL
2. Choose encryption mode (Classic or Post-Quantum)
3. Enter your secret
4. Optionally add a passphrase
5. Set expiry duration
6. Click "Create Secret Link"
7. Share the generated link

The recipient opens the link, the secret is decrypted in their browser, and then deleted from the server.

### CLI

Install globally:

```bash
npm install -g @quantum-share/cli
```

Create a secret:

```bash
# From text
quantum-share create --secret "my-api-key-12345"

# From file
quantum-share create --file ./secret.txt

# With passphrase and custom expiry
quantum-share create --secret "password123" --passphrase "extra-protection" --expiry 1h
```

Retrieve a secret:

```bash
quantum-share get "https://your-domain.com/s/abc123#key..."

# With passphrase
quantum-share get "https://your-domain.com/s/abc123#key..." --passphrase "extra-protection"
```

## 🔬 Cryptography & Threat Model

### Classic Mode

- **Algorithm**: XChaCha20-Poly1305 (authenticated encryption)
- **Key**: 256-bit random key stored in URL fragment
- **Security**: Quantum-resistant against passive adversaries (Grover's algorithm only provides quadratic speedup, so 256-bit keys remain secure)

### Post-Quantum Mode

- **Key Encapsulation**: Hybrid X25519 + ML-KEM-768 (NIST FIPS 203)
- **Data Encryption**: XChaCha20-Poly1305
- **Security**: Quantum-resistant against both passive and active adversaries
- **Hybrid construction**: Even if ML-KEM is broken, X25519 provides fallback security

### What We Protect Against

✅ Server compromise (server never sees plaintext or keys)  
✅ Network eavesdropping (end-to-end encryption)  
✅ Future quantum computers (post-quantum algorithms)  
✅ "Store now, decrypt later" attacks  

### What We Don't Protect Against

❌ Compromised sender or recipient devices  
❌ Man-in-the-middle attacks (use HTTPS!)  
❌ Weak passphrases (if used)  
❌ Social engineering

### Libraries Used

- **[@noble/ciphers](https://github.com/paulmillr/noble-ciphers)**: Audited cryptography library for XChaCha20-Poly1305
- **[@noble/curves](https://github.com/paulmillr/noble-curves)**: Audited elliptic curves (X25519)
- **[pqc-kyber](https://github.com/Dashlane/pqc-kyber)**: ML-KEM-768 implementation

## 📊 Comparison to Yopass

| Feature | Yopass | Quantum Share |
|---------|--------|---------------|
| Encryption | OpenPGP symmetric | XChaCha20-Poly1305 / ML-KEM-768 |
| Post-Quantum | ❌ No | ✅ Yes (NIST FIPS 203) |
| Key in URL | ✅ Yes | ✅ Yes (classic) / ❌ No (PQC) |
| One-time links | ✅ Yes | ✅ Yes |
| File sharing | ✅ Yes | ✅ Yes |
| CLI | ✅ Yes | ✅ Yes |
| Self-hosting | ✅ Yes | ✅ Yes |

## 🛠️ Development

```bash
# Install dependencies
npm install

# Run tests
npm test

# Type checking
npm run typecheck

# Lint
npm run lint

# Build all packages
npm run build
```

### Project Structure

```
quantum-share/
├── packages/crypto/    # Shared cryptography library
├── api/                # Hono API server
├── web/                # Vite + React frontend
├── cli/                # Command-line interface
├── Dockerfile.api      # API container
├── Dockerfile.web      # Web container
└── docker-compose.yml  # Full stack deployment
```

## 🌍 Deployment

### Environment Variables

**API** (`api/.env`):

```bash
PORT=3001
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_PASSWORD=
REDIS_DB=0
CORS_ORIGIN=http://localhost:5173
```

### Production Deployment

For production, use a reverse proxy (nginx, Caddy, Traefik) with HTTPS and configure:

1. Set `CORS_ORIGIN` to your frontend domain
2. Use strong Redis authentication
3. Enable TLS for Redis if remote
4. Set up proper firewall rules
5. Consider rate limiting

## 🤝 Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## 🔒 Security

For security issues, please see [SECURITY.md](SECURITY.md).

## 📄 License

MIT License - see [LICENSE](LICENSE) for details.

## 🐟 About Brainfish

Quantum Share is built by [Brainfish](https://brainfish.ai), a company focused on AI-powered solutions. We believe in building secure, privacy-respecting tools that protect users' data against future threats.

---

**Star this repo** if you find it useful! 🌟
