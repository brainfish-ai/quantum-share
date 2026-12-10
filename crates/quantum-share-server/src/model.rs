use quantum_share_core::types::{EncryptedData, EncryptionMode, RecipientRequest, SecretMetadata};
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct CreateSecretRequest {
    /// Chosen by the client, because the ciphertext binds it: 16 random bytes, base64url.
    #[serde(default)]
    pub id: Option<String>,
    /// Hash of the retrieval token derived from the link key.
    #[serde(default)]
    pub retrieval_token_hash: Option<String>,
    pub encrypted_data: EncryptedData,
    pub expiration: i64,
    #[serde(default = "default_true")]
    pub one_time: bool,
    #[serde(default)]
    pub is_file: bool,
    /// Whether this secret is being created for posting to Slack (from Slack compose flow).
    /// Server will mark it as requiring human verification (Turnstile) to open.
    #[serde(default)]
    pub slack_post_intended: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateSecretResponse {
    pub id: String,
    pub expires_at: i64,
    pub one_time: bool,
}

/// The body returned by `POST /api/secrets/{id}/open`, stored as-is by each backend.
#[derive(Debug, Serialize, Deserialize)]
pub struct StoredSecret {
    pub encrypted_data: EncryptedData,
    pub metadata: SecretMetadata,
}

/// What a recipient can learn about a secret before opening it.
#[derive(Debug, Serialize, Deserialize)]
pub struct SecretStatus {
    pub mode: EncryptionMode,
    pub has_passphrase: bool,
    pub one_time: bool,
    pub is_file: bool,
    pub expires_at: i64,
    #[serde(default)]
    pub requires_human_check: bool,
}

impl From<&SecretMetadata> for SecretStatus {
    fn from(m: &SecretMetadata) -> Self {
        Self {
            mode: m.mode,
            has_passphrase: m.has_passphrase,
            one_time: m.one_time,
            is_file: m.is_file,
            expires_at: m.expires_at,
            requires_human_check: m.requires_human_check,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateRequestRequest {
    /// Format version of the key. Clients from before format v2 send none.
    #[serde(default)]
    pub v: Option<u8>,
    /// Base64url X-Wing public key (ML-KEM-768 || X25519)
    pub public_key: String,
    /// Hash of the collect token derived from the request's private key.
    #[serde(default)]
    pub collect_token_hash: Option<String>,
    pub expiration: i64,
    /// Where to send a notice when someone replies. Deleted once the notice is sent.
    #[serde(default)]
    pub notify_email: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateRequestResponse {
    pub id: String,
    pub expires_at: i64,
}

fn format_v1() -> u8 {
    quantum_share_core::FORMAT_V1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRequest {
    pub request: RecipientRequest,
    /// Requests from before format v2 have none.
    #[serde(default = "format_v1")]
    pub v: u8,
    /// v1: the plaintext collect token the server issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// v2: hash of the token the requester collects and revokes with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collect_token_hash: Option<String>,
    /// v2: hash of the token derived from the link's fingerprint, needed to see and answer it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_token_hash: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetRequestResponse {
    pub public_key: String,
    pub expires_at: i64,
    pub fulfilled: bool,
    /// Whether the reply needs a passphrase. False until fulfilled.
    pub has_passphrase: bool,
    /// Whether the reply requires human verification. False until fulfilled.
    #[serde(default)]
    pub requires_human_check: bool,
}

#[derive(Debug, Deserialize)]
pub struct ReplyRequest {
    pub encrypted_data: EncryptedData,
    #[serde(default)]
    pub is_file: bool,
}

/// The body returned by `POST /api/requests/{id}/collect`, stored as-is by each backend.
#[derive(Debug, Serialize, Deserialize)]
pub struct StoredReply {
    pub encrypted_data: EncryptedData,
    pub is_file: bool,
    pub has_passphrase: bool,
    pub created_at: i64,
    /// Whether this reply requires human verification (Turnstile) to collect.
    /// Set for replies via Slack request flow to prevent automated collection.
    #[serde(default)]
    pub requires_human_check: bool,
}

/// What the server tracks about a reply besides its ciphertext.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ReplyInfo {
    pub has_passphrase: bool,
    #[serde(default)]
    pub requires_human_check: bool,
}

#[derive(Debug, Deserialize)]
pub struct EmailSecretRequest {
    pub to: String,
    /// The link's key fragment. Only sent when the sender chose to put the key in the email.
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ConfigResponse {
    pub email: bool,
    pub turnstile_site_key: Option<String>,
    pub max_body_bytes: usize,
    /// Where this server's links point, from `PUBLIC_URL`.
    pub public_url: Option<String>,
}
