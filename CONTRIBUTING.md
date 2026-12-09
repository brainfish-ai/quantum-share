# Contributing to Quantum Share

Thank you for your interest in contributing to Quantum Share! This document provides guidelines and instructions for contributing.

## Code of Conduct

Be respectful, inclusive, and professional. We're all here to build secure software together.

## How to Contribute

### Reporting Bugs

1. Check existing [GitHub Issues](https://github.com/brainfish-ai/quantum-share/issues) first
2. Create a new issue with:
   - Clear title and description
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment details (OS, Node version, browser, etc.)
   - Screenshots if applicable

### Suggesting Features

1. Check existing issues and discussions
2. Open a new issue with:
   - Clear use case description
   - Why this feature is valuable
   - Proposed implementation (optional)
   - Security implications (if relevant)

### Security Vulnerabilities

**DO NOT** open public issues for security vulnerabilities. See [SECURITY.md](SECURITY.md) for responsible disclosure.

## Development Setup

### Prerequisites

- Node.js 20+
- Redis 7+
- Git

### Getting Started

```bash
# Clone the repository
git clone https://github.com/brainfish-ai/quantum-share.git
cd quantum-share

# Install dependencies
npm install

# Start Redis (in a separate terminal)
redis-server

# Start development servers
npm run dev
```

The API will be at `http://localhost:3001` and the web UI at `http://localhost:5173`.

### Project Structure

```
quantum-share/
├── packages/crypto/    # Shared cryptography library
│   ├── src/
│   │   ├── classic.ts     # Classic mode encryption
│   │   ├── pqc.ts         # Post-quantum encryption
│   │   ├── utils.ts       # Utility functions
│   │   └── types.ts       # TypeScript types
│   └── package.json
├── api/                # Hono API server
│   ├── src/
│   │   ├── index.ts       # Entry point
│   │   ├── routes.ts      # API routes
│   │   ├── redis.ts       # Redis operations
│   │   └── config.ts      # Configuration
│   └── package.json
├── web/                # React + Vite frontend
│   ├── src/
│   │   ├── components/    # React components
│   │   ├── pages/         # Page components
│   │   └── App.tsx        # Main app
│   └── package.json
└── cli/                # Command-line interface
    ├── src/
    │   └── index.ts       # CLI implementation
    └── package.json
```

## Development Workflow

### 1. Create a Branch

```bash
git checkout -b feature/your-feature-name
# or
git checkout -b fix/bug-description
```

### 2. Make Changes

- Write clear, self-documenting code
- Add comments for complex logic
- Follow existing code style
- Write tests for new features
- Update documentation as needed

### 3. Test Your Changes

```bash
# Run tests
npm test

# Type checking
npm run typecheck

# Lint
npm run lint

# Build
npm run build
```

### 4. Commit

We use conventional commits:

```bash
git commit -m "feat: add PQC recipient keypair generation"
git commit -m "fix: resolve decryption error with passphrases"
git commit -m "docs: update README with deployment guide"
git commit -m "test: add tests for classic mode encryption"
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation only
- `style`: Code style changes (formatting, etc.)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `chore`: Maintenance tasks

### 5. Push and Create Pull Request

```bash
git push origin feature/your-feature-name
```

Then open a pull request on GitHub with:
- Clear title and description
- Link to related issues
- Screenshots/videos if UI changes
- Test results
- Breaking changes (if any)

## Code Style

### TypeScript

- Use TypeScript for all new code
- Enable strict mode
- Avoid `any` types
- Use interfaces for public APIs
- Document complex types

### React

- Use functional components with hooks
- Use TypeScript for props
- Keep components small and focused
- Use meaningful component names
- Extract reusable logic to custom hooks

### General

- Use 2 spaces for indentation
- Use meaningful variable names
- Keep functions small (<50 lines preferred)
- Avoid nested callbacks (use async/await)
- Handle errors explicitly

## Testing

### Writing Tests

```typescript
import { describe, it, expect } from 'vitest';

describe('Feature Name', () => {
  it('should do something specific', async () => {
    // Arrange
    const input = 'test';
    
    // Act
    const result = await someFunction(input);
    
    // Assert
    expect(result).toBe('expected');
  });
});
```

### Test Coverage

- Aim for >80% coverage on crypto code
- Test edge cases and error conditions
- Test both success and failure paths
- Include integration tests for API endpoints

## Cryptography Guidelines

**IMPORTANT**: Do not implement your own cryptographic primitives.

- Use audited libraries (@noble/*, pqc-kyber)
- Follow NIST standards
- Document security assumptions
- Include test vectors where applicable
- Get security review for crypto changes

### Adding New Crypto Features

1. Research existing implementations
2. Choose audited, well-maintained libraries
3. Document threat model
4. Add comprehensive tests
5. Request security review
6. Update SECURITY.md

## Documentation

### Code Comments

```typescript
/**
 * Encrypt data in classic mode
 * 
 * @param data - Plaintext to encrypt
 * @param key - Optional 256-bit encryption key (generated if not provided)
 * @param passphrase - Optional passphrase for additional security
 * @returns Encrypted data and encryption key
 */
export async function encryptClassic(
  data: string | Uint8Array,
  key?: Uint8Array,
  passphrase?: string
): Promise<{ encrypted: ClassicEncrypted; key: Uint8Array }> {
  // Implementation
}
```

### README Updates

Update README.md when:
- Adding new features
- Changing configuration
- Modifying deployment steps
- Updating dependencies

### Changelog

Add entries to CHANGELOG.md (if exists) for:
- New features
- Bug fixes
- Breaking changes
- Security updates

## Pull Request Review Process

1. **Automated checks**: CI must pass (lint, tests, build)
2. **Code review**: At least one maintainer approval required
3. **Security review**: Required for crypto or security-related changes
4. **Documentation**: README/docs must be updated
5. **Testing**: Changes must include appropriate tests

### Review Checklist

- [ ] Code follows project style
- [ ] Tests pass and coverage is maintained
- [ ] Documentation is updated
- [ ] No security vulnerabilities introduced
- [ ] No breaking changes (or documented if necessary)
- [ ] Commits follow conventional format
- [ ] PR description is clear and complete

## Release Process

(For maintainers)

1. Update version in package.json files
2. Update CHANGELOG.md
3. Create git tag: `git tag -a v1.0.0 -m "Release 1.0.0"`
4. Push tag: `git push origin v1.0.0`
5. GitHub Actions will build and publish

## Community

- **GitHub Issues**: Bug reports and feature requests
- **GitHub Discussions**: General questions and discussions
- **Email**: contact@brainfish.ai for other inquiries

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for contributing to Quantum Share! 🔐🚀
