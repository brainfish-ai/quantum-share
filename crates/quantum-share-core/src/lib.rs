//! Quantum Share core cryptography.
//!
//! Link mode encrypts with XChaCha20-Poly1305 under a random key kept in the URL fragment.
//! Request mode encrypts replies to an X-Wing (ML-KEM-768 + X25519) public key. Both bind the
//! secret's metadata as associated data. See `docs/threat-model.md` for the design.

pub mod aad;
pub mod classic;
pub mod error;
pub mod kdf;
pub mod legacy;
pub mod pqc;
pub mod types;
pub mod utils;

pub use aad::{validate_id, ReplyContext, SecretContext};
pub use classic::*;
pub use error::{Error, Result};
pub use kdf::{
    collect_token, fingerprint, format_fingerprint, is_legacy_fingerprint, normalize_fingerprint,
    reply_token, reply_token_for_public_key, retrieval_token, token_hash, token_matches,
};
pub use legacy::LegacyRequestKey;
pub use pqc::*;
pub use types::*;
pub use utils::*;

#[cfg(test)]
mod tests;
