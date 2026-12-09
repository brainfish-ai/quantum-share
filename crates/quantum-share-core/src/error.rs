use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Encryption error: {0}")]
    Encryption(String),

    #[error("Decryption error: {0}")]
    Decryption(String),

    #[error("Invalid key size: expected {expected}, got {got}")]
    InvalidKeySize { expected: usize, got: usize },

    #[error("Invalid ciphertext")]
    InvalidCiphertext,

    #[error("Invalid nonce size")]
    InvalidNonce,

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Base64 decode error: {0}")]
    Base64Decode(#[from] base64::DecodeError),

    #[error("Random number generation error")]
    Random,

    #[error("Passphrase derivation error")]
    PassphraseDerivation,

    #[error("This secret needs a passphrase")]
    PassphraseRequired,

    #[error("Unsupported format version {0}")]
    UnsupportedVersion(u8),

    #[error("Invalid public key")]
    InvalidPublicKey,

    #[error("Key exchange produced an all-zero shared secret")]
    NonContributory,

    #[error("Invalid fingerprint")]
    InvalidFingerprint,

    #[error("Invalid identifier")]
    InvalidId,

    #[error("This key file does not match the reply's format")]
    KeyMismatch,
}
