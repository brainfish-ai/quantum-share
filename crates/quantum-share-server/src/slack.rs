//! Slack integration: OAuth, slash commands, and message posting.
//!
//! Security requirements:
//! - Verifies Slack request signatures on every endpoint
//! - OAuth uses state parameters
//! - Context tokens are signed, short-lived and single-use
//! - Workspace bot tokens encrypted with XChaCha20-Poly1305 (authenticated encryption)
//! - No secrets in logs

use crate::error::ApiError;
use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, KeyInit as AeadKeyInit},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub use crate::backend::Result;

const SIGNATURE_VERSION: &str = "v0";

/// Seconds since the Unix epoch. `std::time::SystemTime` panics on wasm32-unknown-unknown, which
/// is what the Cloudflare Worker runs, so the Worker reads the JavaScript clock instead.
pub fn unix_now() -> Result<i64> {
    #[cfg(target_arch = "wasm32")]
    {
        Ok((js_sys::Date::now() / 1000.0) as i64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .map_err(|e| ApiError::internal(format!("time error: {e}")))
    }
}

/// Reject requests older than 5 minutes to prevent replay attacks
const MAX_TIMESTAMP_AGE_SECS: i64 = 300;
/// Context tokens expire after 5 minutes
const CONTEXT_TOKEN_TTL_SECS: i64 = 300;
/// OAuth state tokens expire after 10 minutes
pub const OAUTH_STATE_TTL_SECS: i64 = 600;

/// Configuration for the Slack app
#[derive(Debug, Clone)]
pub struct SlackConfig {
    pub client_id: String,
    pub client_secret: String,
    pub signing_secret: String,
    /// Encryption key for workspace tokens at rest (32 bytes, hex-encoded)
    pub token_encryption_key: String,
    /// Slack API base URL (default: https://slack.com/api, configurable for testing)
    pub api_base_url: String,
}

/// Stored metadata about an installed workspace
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceInstall {
    pub team_id: String,
    pub team_name: String,
    /// Encrypted bot token
    pub encrypted_bot_token: String,
    pub installed_at: i64,
    pub bot_user_id: String,
}

/// A signed, short-lived token for the share flow
#[derive(Debug, Serialize, Deserialize)]
pub struct ContextToken {
    pub workspace_id: String,
    pub user_id: String,
    pub target: Option<String>, // channel or user ID
    pub expires_at: i64,
    pub nonce: String,
    /// The slash command's response_url, encrypted with the token key (associated data: the
    /// nonce), so the link can be posted back into the conversation the command came from. That
    /// works in DMs and private channels, where the bot isn't a member and chat.postMessage fails.
    /// The browser carries it but can't read or use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
}

/// Purpose-bound token for request flow steps
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestTokenPurpose {
    Receive,
    Compose,
    Open,
}

/// A signed, single-use, purpose-bound token for request flow
#[derive(Debug, Serialize, Deserialize)]
pub struct RequestFlowToken {
    pub request_id: String,
    pub team_id: String,
    pub slack_user_id: String,
    pub purpose: RequestTokenPurpose,
    pub expires_at: i64,
    pub nonce: String,
}

/// OAuth callback parameters
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthCallback {
    pub code: String,
    pub state: String,
}

/// Slash command request from Slack
#[derive(Debug, Deserialize)]
pub struct SlashCommand {
    pub team_id: String,
    pub team_domain: String,
    pub channel_id: String,
    pub channel_name: String,
    pub user_id: String,
    pub user_name: String,
    pub command: String,
    pub text: String,
    pub response_url: String,
    pub trigger_id: String,
}

/// Response to a slash command
#[derive(Debug, Serialize)]
pub struct CommandResponse {
    response_type: String, // "ephemeral" or "in_channel"
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocks: Option<Vec<serde_json::Value>>,
}

impl CommandResponse {
    pub fn ephemeral(text: impl Into<String>) -> Self {
        Self {
            response_type: "ephemeral".to_string(),
            text: text.into(),
            blocks: None,
        }
    }

    pub fn with_button(mut self, text: &str, url: &str) -> Self {
        self.blocks = Some(vec![
            serde_json::json!({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": self.text
                }
            }),
            serde_json::json!({
                "type": "actions",
                "elements": [{
                    "type": "button",
                    "text": {
                        "type": "plain_text",
                        "text": text
                    },
                    "url": url,
                    "action_id": "open_composer"
                }]
            }),
        ]);
        self
    }

    /// The reply to a bare `/qshare`: one line and one button that opens the share page. The page
    /// explains what happens to the link, so the message doesn't repeat it.
    pub fn share(share_url: &str) -> Self {
        let text = "Share a secret securely";
        Self {
            response_type: "ephemeral".to_string(),
            text: text.to_string(),
            blocks: Some(vec![
                serde_json::json!({
                    "type": "section",
                    "text": { "type": "mrkdwn", "text": format!("*{text}*") }
                }),
                serde_json::json!({
                    "type": "actions",
                    "elements": [{
                        "type": "button",
                        "text": { "type": "plain_text", "text": "Open Quantum Share" },
                        "style": "primary",
                        "url": share_url,
                        "action_id": "open_quantum_share"
                    }]
                }),
                serde_json::json!({
                    "type": "context",
                    "elements": [{
                        "type": "mrkdwn",
                        "text": "Tip: `/qshare @user` to request a secret from someone."
                    }]
                }),
            ]),
        }
    }

    /// The text of the message, for tests.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The Block Kit blocks of the message, for tests and previews.
    pub fn blocks(&self) -> Option<&[serde_json::Value]> {
        self.blocks.as_deref()
    }
}

/// Verifies a Slack request signature
pub fn verify_slack_signature(
    signing_secret: &str,
    signature: &str,
    timestamp: &str,
    body: &[u8],
) -> Result<()> {
    // Check timestamp to prevent replay attacks
    let now = unix_now()?;
    let request_time = timestamp.parse::<i64>().map_err(|_| {
        ApiError::Forbidden(
            "invalid_signature",
            "request timestamp is not a valid number".into(),
        )
    })?;

    if (now - request_time).abs() > MAX_TIMESTAMP_AGE_SECS {
        return Err(ApiError::Forbidden(
            "invalid_signature",
            "request timestamp is too old".into(),
        ));
    }

    // Compute expected signature
    let sig_basestring = format!("{}:{}:", SIGNATURE_VERSION, timestamp);
    let sig_basestring = [sig_basestring.as_bytes(), body].concat();

    let mut mac = <HmacSha256 as Mac>::new_from_slice(signing_secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("HMAC error: {e}")))?;
    mac.update(&sig_basestring);
    let expected = encode_hex(&mac.finalize().into_bytes());
    let expected = format!("{}={}", SIGNATURE_VERSION, expected);

    // Constant-time comparison
    if signature.len() != expected.len() {
        return Err(ApiError::Forbidden(
            "invalid_signature",
            "request signature verification failed".into(),
        ));
    }

    let matches = signature
        .bytes()
        .zip(expected.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0;

    if matches {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "invalid_signature",
            "request signature verification failed".into(),
        ))
    }
}

const TOKEN_ENCRYPTION_VERSION: u8 = 1;

/// Encrypts a workspace bot token for storage with XChaCha20-Poly1305 authenticated encryption.
///
/// Format: version byte || 24-byte nonce || ciphertext+tag
/// The team_id is bound as associated data for domain separation.
pub fn encrypt_token(token: &str, team_id: &str, key_hex: &str) -> Result<String> {
    let key_bytes = decode_hex(key_hex)?;
    if key_bytes.len() != 32 {
        return Err(ApiError::internal("encryption key must be 32 bytes"));
    }

    // Generate fresh random nonce (24 bytes for XChaCha20)
    let mut nonce_bytes = [0u8; 24];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| ApiError::internal(format!("rng error: {e}")))?;
    let nonce = XNonce::from(nonce_bytes);

    // Encrypt with team_id as associated data
    let cipher = XChaCha20Poly1305::new((&key_bytes[..]).into());
    let ciphertext = cipher
        .encrypt(
            &nonce,
            chacha20poly1305::aead::Payload {
                msg: token.as_bytes(),
                aad: team_id.as_bytes(),
            },
        )
        .map_err(|e| ApiError::internal(format!("encryption failed: {e}")))?;

    // Store as: version || nonce || ciphertext
    let mut result = Vec::with_capacity(1 + 24 + ciphertext.len());
    result.push(TOKEN_ENCRYPTION_VERSION);
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);

    Ok(encode_hex(&result))
}

/// Decrypts a workspace bot token with authenticated encryption.
///
/// Returns an error (never panics) if:
/// - The ciphertext was tampered with
/// - The wrong team_id is provided
/// - The wrong key is used
/// - The format is invalid
pub fn decrypt_token(encrypted_hex: &str, team_id: &str, key_hex: &str) -> Result<String> {
    let key_bytes = decode_hex(key_hex)?;
    if key_bytes.len() != 32 {
        return Err(ApiError::internal("encryption key must be 32 bytes"));
    }

    let encrypted_bytes = decode_hex(encrypted_hex)?;

    // Parse: version || nonce || ciphertext
    if encrypted_bytes.len() < 1 + 24 + 16 {
        // 16 is the Poly1305 tag size
        return Err(ApiError::BadRequest(
            "invalid_token",
            "encrypted token is too short".into(),
        ));
    }

    let version = encrypted_bytes[0];
    if version != TOKEN_ENCRYPTION_VERSION {
        return Err(ApiError::BadRequest(
            "invalid_token",
            format!("unsupported token encryption version: {}", version),
        ));
    }

    let nonce = XNonce::from_slice(&encrypted_bytes[1..25]);
    let ciphertext = &encrypted_bytes[25..];

    // Decrypt and authenticate with team_id as associated data
    let cipher = XChaCha20Poly1305::new((&key_bytes[..]).into());
    let plaintext = cipher
        .decrypt(
            nonce,
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad: team_id.as_bytes(),
            },
        )
        .map_err(|_| {
            ApiError::Forbidden(
                "decryption_failed",
                "token decryption failed - tampered ciphertext, wrong team, or wrong key".into(),
            )
        })?;

    String::from_utf8(plaintext).map_err(|_| {
        ApiError::Forbidden(
            "decryption_failed",
            "decrypted token is not valid UTF-8".into(),
        )
    })
}

/// Creates a signed context token
pub fn create_context_token(
    config: &SlackConfig,
    workspace_id: &str,
    user_id: &str,
    target: Option<String>,
) -> Result<String> {
    create_context_token_with_reply(config, workspace_id, user_id, target, None)
}

/// A context token that also carries the slash command's response_url, encrypted (see
/// [`ContextToken::reply`]). A response_url that isn't Slack's is left out.
pub fn create_context_token_with_reply(
    config: &SlackConfig,
    workspace_id: &str,
    user_id: &str,
    target: Option<String>,
    response_url: Option<&str>,
) -> Result<String> {
    let now = unix_now()?;

    let nonce = quantum_share_core::utils::generate_id()?;
    let reply = match response_url.filter(|u| is_slack_response_url(u, &config.api_base_url)) {
        Some(url) => Some(encrypt_token(url, &nonce, &config.token_encryption_key)?),
        None => None,
    };
    let token = ContextToken {
        workspace_id: workspace_id.to_string(),
        user_id: user_id.to_string(),
        target,
        expires_at: now + CONTEXT_TOKEN_TTL_SECS,
        nonce,
        reply,
    };

    let json = serde_json::to_string(&token)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(config.signing_secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("HMAC error: {e}")))?;
    mac.update(json.as_bytes());
    let signature = encode_hex(&mac.finalize().into_bytes());

    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
    Ok(format!("{}.{}", encoded, signature))
}

/// Whether `url` is somewhere Slack sends slash command replies: https://hooks.slack.com/, or the
/// configured API host (a mock in tests). Anything else is never posted to.
pub fn is_slack_response_url(url: &str, api_base_url: &str) -> bool {
    fn origin(u: &str) -> Option<&str> {
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))?;
        let end = rest.find('/').unwrap_or(rest.len());
        Some(&u[..u.len() - rest.len() + end])
    }
    if url.starts_with("https://hooks.slack.com/") {
        return true;
    }
    match (origin(url), origin(api_base_url)) {
        (Some(a), Some(b)) => a == b && url.len() > a.len() && url.as_bytes()[a.len()] == b'/',
        _ => false,
    }
}

/// The response_url a context token carries, if any and if it still decrypts.
pub fn context_reply_url(config: &SlackConfig, context: &ContextToken) -> Option<String> {
    let enc = context.reply.as_deref()?;
    decrypt_token(enc, &context.nonce, &config.token_encryption_key)
        .ok()
        .filter(|u| is_slack_response_url(u, &config.api_base_url))
}

/// Generates a random OAuth state parameter
pub fn generate_oauth_state() -> Result<String> {
    Ok(quantum_share_core::utils::generate_id()?)
}

/// Verifies and decodes a context token
pub fn verify_context_token(config: &SlackConfig, token: &str) -> Result<ContextToken> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 2 {
        return Err(ApiError::BadRequest(
            "invalid_token",
            "context token format is invalid".into(),
        ));
    }

    let json_bytes = quantum_share_core::utils::base64_to_bytes(parts[0])
        .map_err(|_| ApiError::BadRequest("invalid_token", "token decode failed".into()))?;
    let json = String::from_utf8(json_bytes)
        .map_err(|_| ApiError::BadRequest("invalid_token", "token is not valid utf8".into()))?;

    // Verify signature
    let mut mac = <HmacSha256 as Mac>::new_from_slice(config.signing_secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("HMAC error: {e}")))?;
    mac.update(json.as_bytes());
    let expected_sig = encode_hex(&mac.finalize().into_bytes());

    if parts[1] != expected_sig {
        return Err(ApiError::Forbidden(
            "invalid_token",
            "token signature verification failed".into(),
        ));
    }

    let context: ContextToken = serde_json::from_str(&json)?;

    // Check expiry
    let now = unix_now()?;

    if now > context.expires_at {
        return Err(ApiError::Forbidden(
            "token_expired",
            "context token has expired".into(),
        ));
    }

    Ok(context)
}

/// Signs a request flow token with an expiry appropriate for the purpose
pub fn sign_request_flow_token(
    config: &SlackConfig,
    request_id: &str,
    team_id: &str,
    slack_user_id: &str,
    purpose: RequestTokenPurpose,
    expiry_secs: i64,
) -> Result<String> {
    let now = unix_now()?;

    let nonce = quantum_share_core::utils::generate_id()?;
    let token = RequestFlowToken {
        request_id: request_id.to_string(),
        team_id: team_id.to_string(),
        slack_user_id: slack_user_id.to_string(),
        purpose,
        expires_at: now + expiry_secs,
        nonce,
    };

    let json = serde_json::to_string(&token)?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(config.signing_secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("HMAC error: {e}")))?;
    mac.update(json.as_bytes());
    let signature = encode_hex(&mac.finalize().into_bytes());

    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
    Ok(format!("{}.{}", encoded, signature))
}

/// Verifies and decodes a request flow token
pub fn verify_request_flow_token(config: &SlackConfig, token: &str) -> Result<RequestFlowToken> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 2 {
        return Err(ApiError::BadRequest(
            "invalid_token",
            "request token format is invalid".into(),
        ));
    }

    let json_bytes = quantum_share_core::utils::base64_to_bytes(parts[0])
        .map_err(|_| ApiError::BadRequest("invalid_token", "token decode failed".into()))?;
    let json = String::from_utf8(json_bytes)
        .map_err(|_| ApiError::BadRequest("invalid_token", "token is not valid utf8".into()))?;

    // Verify signature
    let mut mac = <HmacSha256 as Mac>::new_from_slice(config.signing_secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("HMAC error: {e}")))?;
    mac.update(json.as_bytes());
    let expected_sig = encode_hex(&mac.finalize().into_bytes());

    if parts[1] != expected_sig {
        return Err(ApiError::Forbidden(
            "invalid_token",
            "token signature verification failed".into(),
        ));
    }

    let token: RequestFlowToken = serde_json::from_str(&json)?;

    // Check expiry
    let now = unix_now()?;

    if now > token.expires_at {
        return Err(ApiError::Forbidden(
            "token_expired",
            "request token has expired".into(),
        ));
    }

    Ok(token)
}

/// Generates help text for the /qshare command
pub fn help_text() -> &'static str {
    "*Quantum Share for Slack*\n\n\
     • `/qshare` — Share a secret. Opens Quantum Share, where your browser encrypts it, then post the one-time link here.\n\
     • `/qshare @user` — Ask someone to send you a secret. Their browser encrypts it to a key made in yours, so the key never passes through Slack or our server.\n\
     • `/qshare help` — Show this help.\n\n\
     *Good to know*\n\
     • Quantum Share stores only ciphertext, and each link opens once.\n\
     • When you post a link to Slack, the full link, key included, passes through Slack and our server on the way. We never store or log it. To avoid that, copy the link yourself or use `/qshare @user`.\n\
     • Don't paste secrets into the command itself: Slack would see them.\n\n\
     More at https://share.brainfish.ai/security"
}

pub fn encode_hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| ApiError::internal(format!("hex decode: {e}")))
        })
        .collect()
}

pub mod router_support {
    //! Helper traits to allow both the self-hosted and Worker backends to implement Slack storage

    use super::*;
    use std::future::Future;

    /// Backend operations for Slack integration
    pub trait SlackBackend: Clone + Send + Sync + 'static {
        /// Store workspace install metadata
        fn put_workspace_install(
            &self,
            install: &WorkspaceInstall,
        ) -> impl Future<Output = Result<()>> + Send;

        /// Get workspace install metadata by team_id
        fn get_workspace_install(
            &self,
            team_id: &str,
        ) -> impl Future<Output = Result<Option<WorkspaceInstall>>> + Send;

        /// Delete workspace install (for app_uninstalled events)
        fn delete_workspace_install(
            &self,
            team_id: &str,
        ) -> impl Future<Output = Result<()>> + Send;

        /// Mark a context token as used (single-use check)
        fn mark_context_token_used(&self, nonce: &str)
            -> impl Future<Output = Result<bool>> + Send;

        /// Store OAuth state parameter with TTL (for CSRF protection)
        fn put_oauth_state(
            &self,
            state: &str,
            ttl_secs: i64,
        ) -> impl Future<Output = Result<()>> + Send;

        /// Verify and consume OAuth state (single-use)
        fn verify_oauth_state(&self, state: &str) -> impl Future<Output = Result<bool>> + Send;
    }
}

#[cfg(test)]
#[path = "slack_tests.rs"]
mod slack_tests;
