use quantum_share_core::types::{EncryptedData, EncryptionMode, RecipientRequest, SecretMetadata};
use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct CreateSecretRequest {
    pub encrypted_data: EncryptedData,
    pub expiration: i64,
    #[serde(default = "default_true")]
    pub one_time: bool,
    #[serde(default)]
    pub is_file: bool,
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
}

impl From<&SecretMetadata> for SecretStatus {
    fn from(m: &SecretMetadata) -> Self {
        Self {
            mode: m.mode,
            has_passphrase: m.has_passphrase,
            one_time: m.one_time,
            is_file: m.is_file,
            expires_at: m.expires_at,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateRequestRequest {
    /// Base64url hybrid public key (X25519 || ML-KEM-768)
    pub public_key: String,
    pub expiration: i64,
    /// Where to send a notice when someone replies. Deleted once the notice is sent.
    #[serde(default)]
    pub notify_email: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateRequestResponse {
    pub id: String,
    /// Needed to collect or revoke the request. Kept by the recipient only.
    pub token: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredRequest {
    pub request: RecipientRequest,
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetRequestResponse {
    pub public_key: String,
    pub expires_at: i64,
    pub fulfilled: bool,
    /// Whether the reply needs a passphrase. False until fulfilled.
    pub has_passphrase: bool,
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
}

/// What the server tracks about a reply besides its ciphertext.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ReplyInfo {
    pub has_passphrase: bool,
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
