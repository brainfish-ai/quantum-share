use serde::{Deserialize, Serialize};

/// The first format: no associated data, passphrase key XORed into the link key, and request
/// mode combining X25519 and ML-KEM-768 with plain HKDF. Only ever decrypted now.
pub const FORMAT_V1: u8 = 1;
/// The current format: associated data, HKDF-combined keys and X-Wing for requests.
pub const FORMAT_V2: u8 = 2;

/// Largest plaintext a client should encrypt, text or file. The server's 15 MiB body limit fits
/// it after encryption and base64; the web app's `MAX_FILE_BYTES` is the same number.
pub const MAX_PLAINTEXT_BYTES: usize = 10 * 1024 * 1024;

fn format_v1() -> u8 {
    FORMAT_V1
}

/// Encryption mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionMode {
    Classic,
    Pqc,
}

/// A secret encrypted under the random key in its link.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassicEncrypted {
    /// Format version. Envelopes from before versioning have none and are v1.
    #[serde(default = "format_v1")]
    pub v: u8,
    pub ciphertext: String, // base64url
    pub nonce: String,      // base64url
    pub algorithm: String,
    /// Argon2id salt, when a passphrase is also needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}

/// A reply encrypted to a request's public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcEncrypted {
    #[serde(default = "format_v1")]
    pub v: u8,
    pub ciphertext: String, // base64url
    pub nonce: String,      // base64url
    /// v2: the X-Wing ciphertext, ML-KEM-768 (1088 bytes) then X25519 (32 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ciphertext: Option<String>,
    /// v1: the ML-KEM-768 ciphertext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_kem_ciphertext: Option<String>,
    /// v1: the sender's ephemeral X25519 public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_x25519_public: Option<String>,
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
}

/// Either kind of envelope, told apart by its `mode` field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum EncryptedData {
    Classic(ClassicEncrypted),
    Pqc(PqcEncrypted),
}

impl EncryptedData {
    pub fn mode(&self) -> EncryptionMode {
        match self {
            EncryptedData::Classic(_) => EncryptionMode::Classic,
            EncryptedData::Pqc(_) => EncryptionMode::Pqc,
        }
    }

    pub fn version(&self) -> u8 {
        match self {
            EncryptedData::Classic(c) => c.v,
            EncryptedData::Pqc(p) => p.v,
        }
    }

    pub fn has_passphrase(&self) -> bool {
        match self {
            EncryptedData::Classic(c) => c.salt.is_some(),
            EncryptedData::Pqc(p) => p.salt.is_some(),
        }
    }
}

/// Secret metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub id: String,
    pub mode: EncryptionMode,
    pub has_passphrase: bool,
    pub expires_at: i64,
    pub one_time: bool,
    pub is_file: bool,
    pub file_name: Option<String>,
    pub file_size: Option<usize>,
    pub created_at: i64,
    /// Hash of the retrieval token. Secrets stored before tokens existed have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval_token_hash: Option<String>,
    /// Whether this secret requires human verification (Turnstile) to open.
    /// Set for secrets created via Slack to prevent automated unfurling.
    #[serde(default)]
    pub requires_human_check: bool,
}

/// Recipient request for PQC mode
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientRequest {
    pub request_id: String,
    /// v2: X-Wing encapsulation key (ML-KEM-768 then X25519). v1: X25519 then ML-KEM-768.
    pub public_key: String,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Slack request flow state for tracking DM-based secret exchanges
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackRequestFlow {
    /// Links to RecipientRequest.request_id
    pub request_id: String,
    pub team_id: String,
    pub sender_slack_user_id: String,
    pub recipient_slack_user_id: String,
    /// DM channel ID where we sent the initial message to the recipient
    pub recipient_dm_channel: Option<String>,
    /// Message timestamp for threading replies
    pub recipient_dm_ts: Option<String>,
    /// DM channel ID for sender notifications
    pub sender_dm_channel: Option<String>,
    /// Message timestamp for threading sender notifications
    pub sender_dm_ts: Option<String>,
    /// Current state of the flow
    pub state: SlackRequestState,
    /// When to send a nudge (if not yet nudged)
    pub nudge_due_at: Option<i64>,
    /// Whether we've already sent the one reminder
    pub nudged: bool,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlackRequestState {
    /// Initial state: recipient hasn't clicked "Receive securely"
    Created,
    /// Recipient generated keys and registered the request
    RecipientReady,
    /// Sender encrypted and uploaded the secret
    SecretReady,
    /// Recipient opened the secret
    Opened,
    /// Expired without being opened
    Expired,
}
