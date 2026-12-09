# Contributing

Bug reports and pull requests are welcome. For security problems, don't open an issue; follow
[SECURITY.md](SECURITY.md).

## Set up

You need Rust (stable), [wasm-pack](https://github.com/rustwasm/wasm-pack), Node.js 22 or later, and Redis.
The [README](README.md#from-source) shows how to run the API and the web app.

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit --deny warnings && cargo deny check

cd web
npm run wasm && npm run build
QSHARE_BIN=../target/debug/qshare npx playwright test
```

CI runs the same checks. A few rules for this codebase:

- **Crypto lives in `quantum-share-core`.** The web app and CLI call it (through WASM in the browser) and
  don't implement primitives themselves.
- **The server never sees plaintext, keys, passphrases or file names.** A change that sends any of them to
  the API won't be merged.
- **Don't silence advisories.** Fix `cargo audit` and `cargo deny` findings by upgrading or replacing the
  dependency. An unavoidable ignore is limited to one advisory ID and explained in `deny.toml`,
  the CI workflow and `SECURITY.md`.
- **Links and key files are a format.** If you change `/s/{id}#{key}`, `/r/{id}#{fingerprint}`, the file
  envelope or the key file JSON, keep the CLI and the web app in step and add an e2e test that crosses them.
- **UI changes** use the tokens in `web/src/styles.css`, keep body text at 4.5:1 contrast or better, and
  include Playwright coverage at both the desktop and the 375px mobile viewport.

## Commit messages

Use the [Conventional Commits](https://www.conventionalcommits.org/) prefixes (`feat`, `fix`, `docs`,
`ci`, and so on) and say what changed and why.
