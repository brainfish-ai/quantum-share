use serde::{Deserialize, Serialize};

/// Encryption mode
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionMode {
    Classic,
    Pqc,
}

/// Classic mode encrypted data (symmetric encryption with key in URL fragment)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassicEncrypted {
    pub mode: EncryptionMode,
    pub ciphertext: String, // base64
    pub nonce: String,      // base64
    pub algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>, // base64 - for passphrase-based encryption
}

/// PQC mode encrypted data (ML-KEM-768 hybrid encryption)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcEncrypted {
    pub mode: EncryptionMode,
    pub ciphertext: String,              // base64
    pub nonce: String,                   // base64
    pub ml_kem_ciphertext: String,       // base64 - ML-KEM-768 encapsulated key
    pub ephemeral_x25519_public: String, // base64 - X25519 public key
    pub algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>, // base64 - for passphrase-based encryption
}

/// Union type for encrypted data
///
/// `Pqc` must stay first: untagged deserialization tries variants in order and ignores
/// unknown fields, so PQC JSON would otherwise match `Classic` and drop its KEM fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EncryptedData {
    Pqc(PqcEncrypted),
    Classic(ClassicEncrypted),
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
}

/// Recipient request for PQC mode
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientRequest {
    pub request_id: String,
    pub public_key: String, // base64 encoded hybrid public key (X25519 || ML-KEM-768)
    pub created_at: i64,
    pub expires_at: i64,
}
