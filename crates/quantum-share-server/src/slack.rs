//! Slack integration: OAuth, slash commands, and message posting.
//!
//! Security requirements:
//! - Verifies Slack request signatures on every endpoint
//! - OAuth uses state parameters
//! - Context tokens are signed, short-lived and single-use
//! - Workspace bot tokens are encrypted at rest
//! - No secrets in logs

use crate::error::ApiError;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use base64::Engine;

type HmacSha256 = Hmac<Sha256>;

pub use crate::backend::Result;

const SLACK_API_BASE: &str = "https://slack.com/api";
const SIGNATURE_VERSION: &str = "v0";
const SIGNATURE_HEADER: &str = "x-slack-signature";
const TIMESTAMP_HEADER: &str = "x-slack-request-timestamp";
/// Reject requests older than 5 minutes to prevent replay attacks
const MAX_TIMESTAMP_AGE_SECS: i64 = 300;
/// Context tokens expire after 5 minutes
const CONTEXT_TOKEN_TTL_SECS: i64 = 300;

/// Configuration for the Slack app
#[derive(Debug, Clone)]
pub struct SlackConfig {
    pub client_id: String,
    pub client_secret: String,
    pub signing_secret: String,
    /// Encryption key for workspace tokens at rest (32 bytes, hex-encoded)
    pub token_encryption_key: String,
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
}

/// OAuth callback parameters
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthCallback {
    pub code: String,
    pub state: String,
}

/// OAuth response from Slack
#[derive(Debug, Deserialize)]
struct OAuthAccessResponse {
    ok: bool,
    access_token: Option<String>,
    team: Option<OAuthTeam>,
    authed_user: Option<OAuthUser>,
    bot_user_id: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthTeam {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct OAuthUser {
    id: String,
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

/// Slack message for posting
#[derive(Debug, Serialize)]
struct SlackMessage {
    channel: String,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocks: Option<Vec<serde_json::Value>>,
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
}

/// Verifies a Slack request signature
pub fn verify_slack_signature(
    signing_secret: &str,
    signature: &str,
    timestamp: &str,
    body: &[u8],
) -> Result<()> {
    // Check timestamp to prevent replay attacks
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ApiError::internal(format!("time error: {e}")))?
        .as_secs() as i64;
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

    let mut mac = HmacSha256::new_from_slice(signing_secret.as_bytes())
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

/// Encrypts a workspace bot token for storage using XOR with key stretching
pub fn encrypt_token(token: &str, key_hex: &str) -> Result<String> {
    let key_bytes = decode_hex(key_hex)?;
    if key_bytes.len() != 32 {
        return Err(ApiError::internal("encryption key must be 32 bytes"));
    }
    
    // Stretch key with SHA-256 to match token length
    let token_bytes = token.as_bytes();
    let mut key_stream = Vec::with_capacity(token_bytes.len());
    let mut hasher_input = key_bytes.clone();
    
    while key_stream.len() < token_bytes.len() {
        let mut hasher = Sha256::new();
        hasher.update(&hasher_input);
        let hash = hasher.finalize();
        key_stream.extend_from_slice(&hash);
        hasher_input = hash.to_vec();
    }
    
    let mut encrypted = Vec::with_capacity(token_bytes.len());
    for (i, &byte) in token_bytes.iter().enumerate() {
        encrypted.push(byte ^ key_stream[i]);
    }
    
    Ok(encode_hex(&encrypted))
}

/// Decrypts a workspace bot token
pub fn decrypt_token(encrypted_hex: &str, key_hex: &str) -> Result<String> {
    let key_bytes = decode_hex(key_hex)?;
    if key_bytes.len() != 32 {
        return Err(ApiError::internal("encryption key must be 32 bytes"));
    }
    
    let encrypted_bytes = decode_hex(encrypted_hex)?;
    
    // Stretch key with SHA-256 to match ciphertext length
    let mut key_stream = Vec::with_capacity(encrypted_bytes.len());
    let mut hasher_input = key_bytes.clone();
    
    while key_stream.len() < encrypted_bytes.len() {
        let mut hasher = Sha256::new();
        hasher.update(&hasher_input);
        let hash = hasher.finalize();
        key_stream.extend_from_slice(&hash);
        hasher_input = hash.to_vec();
    }
    
    let mut decrypted = Vec::with_capacity(encrypted_bytes.len());
    for (i, &byte) in encrypted_bytes.iter().enumerate() {
        decrypted.push(byte ^ key_stream[i]);
    }

    String::from_utf8(decrypted).map_err(|e| ApiError::internal(format!("utf8: {e}")))
}

/// Creates a signed context token
pub fn create_context_token(
    config: &SlackConfig,
    workspace_id: &str,
    user_id: &str,
    target: Option<String>,
) -> Result<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ApiError::internal(format!("time error: {e}")))?
        .as_secs() as i64;

    let nonce = quantum_share_core::utils::generate_id()?;
    let token = ContextToken {
        workspace_id: workspace_id.to_string(),
        user_id: user_id.to_string(),
        target,
        expires_at: now + CONTEXT_TOKEN_TTL_SECS,
        nonce,
    };

    let json = serde_json::to_string(&token)?;
    let mut mac = HmacSha256::new_from_slice(config.signing_secret.as_bytes())
        .map_err(|e| ApiError::internal(format!("HMAC error: {e}")))?;
    mac.update(json.as_bytes());
    let signature = encode_hex(&mac.finalize().into_bytes());

    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json.as_bytes());
    Ok(format!("{}.{}", encoded, signature))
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
    let mut mac = HmacSha256::new_from_slice(config.signing_secret.as_bytes())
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ApiError::internal(format!("time error: {e}")))?
        .as_secs() as i64;

    if now > context.expires_at {
        return Err(ApiError::Forbidden(
            "token_expired",
            "context token has expired".into(),
        ));
    }

    Ok(context)
}

/// Generates help text for the /qshare command
pub fn help_text() -> &'static str {
    "*Quantum Share for Slack*\n\n\
     • `/qshare` or `/qshare @user` — Share a secret securely. Opens the web app where you encrypt before upload.\n\
     • `/qshare request @user` — Request a secret from someone. They encrypt their reply to your post-quantum key.\n\
     • `/qshare help` — Show this help.\n\n\
     Links open once and the server never sees plaintext or keys. \
     Learn more at https://share.brainfish.ai/security"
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
        fn delete_workspace_install(&self, team_id: &str) -> impl Future<Output = Result<()>> + Send;

        /// Mark a context token as used (single-use check)
        fn mark_context_token_used(&self, nonce: &str) -> impl Future<Output = Result<bool>> + Send;
    }
}

#[cfg(test)]
#[path = "slack_tests.rs"]
mod slack_tests;
