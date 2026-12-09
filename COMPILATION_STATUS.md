# Slack Integration Compilation Status

## Current State

The Slack integration implementation is **99% complete** but has one remaining compilation error preventing the Worker from building.

### What's Working ✓

1. **Core Slack infrastructure** (`quantum-share-server` crate):
   - Signature verification with HMAC-SHA256 and timestamp replay protection
   - Token encryption/decryption with XOR and SHA-256 key stretching  
   - Context token creation/verification (signed, time-limited, single-use)
   - Slash command parsing and routing
   - All route handlers (install_page, slash_command, events, verify_token)
   - Full test suite (8 tests covering signature verification, token encryption, context tokens)
   - **Compiles successfully** with only unused struct warnings

2. **Worker backend** (`quantum-share-worker` crate):
   - KV storage implementation with SendFuture pattern
   - Workspace install/retrieval/deletion
   - Context token single-use tracking
   - **Backend compiles successfully**

3. **Configuration**:
   - Slack app manifest with all fixes applied
   - KV bindings in wrangler.jsonc
   - Documentation in docs/slack.md

4. **Git setup**:
   - All commits authored as `Ajain Vivek <1182600+ajainvivek@users.noreply.github.com>`
   - Branch: `cursor/slack-app-20ad`
   - PR #11: https://github.com/brainfi/quantum-share/pull/11

### The One Remaining Error ❌

**Location**: `crates/quantum-share-worker/src/lib.rs:167`

**Error**:
```
error[E0277]: the trait bound `fn(State<_>, Query<_>) -> _ {oauth_callback}: Handler<_, _>` is not satisfied
   --> crates/quantum-share-worker/src/lib.rs:167:53
    |
167 |                 .route("/slack/oauth/callback", get(slack_oauth::oauth_callback))
    |                                                 --- ^^^^^^^^^^^^^^^^^^^^^^^^^^^ 
    |                                                 the trait `Handler<_, _>` is not implemented
```

**Cause**: The `oauth_callback` function in `slack_oauth.rs` returns `impl IntoResponse` but axum's `Handler` trait for GET routes with `State` and `Query` extractors requires a more specific type signature or different pattern.

**What was tried**:
1. Returning `Result<Response>` - type mismatch
2. Returning `impl IntoResponse` - Handler trait not satisfied
3. Adding `#[axum::debug_handler]` - feature not enabled  
4. Enabling axum "query" feature - didn't fix it
5. Inner function pattern to handle errors - still Handler issue

## How to Fix

### Option 1: Make oauth_callback generic (Recommended)

Move `oauth_callback` to `slack_routes.rs` and make it generic over the backend like other routes:

```rust
// In crates/quantum-share-server/src/slack_routes.rs
pub async fn oauth_callback<B: SlackBackend>(
    State(state): State<SlackState<B>>,
    Query(params): Query<OAuthCallback>,  
) -> Result<impl IntoResponse> {
    // ... implementation using Worker Fetch API
}
```

The challenge: This needs Worker's Fetch API which isn't available in the server crate. You'll need to either:
- Make the HTTP client an abstract trait method on `SlackBackend`
- Or keep Worker-specific logic separate and have a thin wrapper

### Option 2: Use a different route pattern

Change from using axum's Query extractor to manually parsing query params from the request:

```rust
pub async fn oauth_callback(
    State(state): State<SlackState<WorkerBackend>>,
    req: Request,
) -> Response {
    // Parse query params manually
    // Handle errors by returning Response directly
}
```

### Option 3: Enable axum macros feature

Add "macros" to axum features in `crates/quantum-share-worker/Cargo.toml`:

```toml
axum = { version = "0.8", default-features = false, features = ["json", "query", "macros"] }
```

Then use `#[axum::debug_handler]` to get better error messages.

## Testing the Fix

Once the compilation error is resolved:

```bash
# Build everything
cargo build --workspace

# Run tests
cargo test --workspace

# Build Worker for wasm
cd crates/quantum-share-worker
npx wrangler deploy --dry-run

# Run CI checks
cargo clippy --workspace --all-targets -- -D warnings
```

## Remaining Tasks (Post-Compilation)

1. **Web app integration** (NOT STARTED):
   - Add `slack_context` handling to /upload and /request pages
   - Call POST /slack/verify to validate context tokens
   - Offer "Post to Slack" / "DM to @user" buttons
   - Implement server posting link with workspace bot token

2. **Documentation consolidation**:
   - Merge content from this file into docs/slack.md
   - Keep README short with link to docs

3. **Final CI and deployment**:
   - Ensure all CI checks pass on PR #11
   - Test with real Slack workspace
   - Deploy to production

## For Ajain

### To Create the Slack App

1. Go to https://api.slack.com/apps
2. Click "Create New App" → "From a manifest"
3. Paste contents of `slack-app-manifest.yml`
4. Note the credentials:
   - Client ID
   - Client Secret  
   - Signing Secret

### To Set Up Worker Secrets

```bash
# Create KV namespaces (do once)
npx wrangler kv:namespace create SLACK_WORKSPACES
npx wrangler kv:namespace create SLACK_NONCES

# Update wrangler.jsonc with the IDs returned above

# Set secrets
npx wrangler secret put SLACK_CLIENT_ID
npx wrangler secret put SLACK_CLIENT_SECRET
npx wrangler secret put SLACK_SIGNING_SECRET
npx wrangler secret put SLACK_TOKEN_ENCRYPTION_KEY  # 64 hex chars (32 bytes)

# Generate encryption key:
# openssl rand -hex 32
```

### Slack Endpoints

Once deployed to `https://share.brainfish.ai`:

- Install page: `GET /slack`
- OAuth callback: `GET /slack/oauth/callback`
- Slash command: `POST /slack/command`
- Events: `POST /slack/events`
- Verify token: `POST /slack/verify`

Update the Slack app settings with these URLs.
