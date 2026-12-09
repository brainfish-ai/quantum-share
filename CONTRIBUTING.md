# Contributing

Bug reports and pull requests are welcome. For security problems, don't open an issue; follow
[SECURITY.md](SECURITY.md).

## Set up

You need Rust (stable), [wasm-pack](https://github.com/rustwasm/wasm-pack), Node.js 22 or later, and Redis.
The [README](README.md#from-source) shows how to run the API and the web app. For the Cloudflare Worker you
also need `worker-build` (`cargo install worker-build --locked`); see
[docs/deploy-cloudflare.md](docs/deploy-cloudflare.md#local-development).

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p quantum-share-worker --target wasm32-unknown-unknown -- -D warnings
cargo test --workspace
cargo audit --deny warnings --ignore RUSTSEC-2026-0543 && cargo deny check

cd web
npm run wasm && npm run build
node e2e/mock-resend.mjs &
MOCK_RESEND_URL=http://127.0.0.1:4010/emails QSHARE_BIN=../target/debug/qshare npx playwright test
```

Start the API with `PUBLIC_URL=http://127.0.0.1:4173 RESEND_API_KEY=test
RESEND_API_URL=http://127.0.0.1:4010/emails RATE_LIMIT_CREATE_PER_MINUTE=0` so the email tests run. Run the
same suite against `wrangler dev` with `QS_WEB_URL=http://127.0.0.1:8787`.

CI runs the same checks. A few rules for this codebase:

- **Crypto lives in `quantum-share-core`.** The web app and CLI call it (through WASM in the browser) and
  don't implement primitives themselves.
- **The server never sees plaintext, keys, passphrases or file names.** A change that sends any of them to
  the API won't be merged. The one exception is a key the sender explicitly chooses to email.
- **Both backends behave the same.** API behaviour lives in `quantum-share-server`; the Redis server and the
  Worker only implement its `Backend` trait. Add tests there, and run the e2e suite against both.
- **Don't silence advisories.** Fix `cargo audit` and `cargo deny` findings by upgrading or replacing the
  dependency. An unavoidable ignore is limited to one advisory ID and explained in `deny.toml`,
  the CI workflow and `SECURITY.md`.
- **Links and key files are a format.** If you change `/s/{id}#{key}`, `/r/{id}#{fingerprint}`, the file
  envelope or the key file JSON, keep the CLI and the web app in step and add an e2e test that crosses them.
- **UI changes** use the tokens in `web/src/styles.css`, keep body text at 4.5:1 contrast or better, and
  include Playwright coverage at both the desktop and the 375px mobile viewport.

## Commit messages

Use the [Conventional Commits](https://www.conventionalcommits.org/) prefixes (`feat`, `fix`, `docs`,
`ci`, and so on) and say what changed and why. The prefixes set the next version and the changelog: `fix` is a patch, `feat` a minor
release and `feat!` or a `BREAKING CHANGE:` footer a major one. See [docs/releasing.md](docs/releasing.md).
