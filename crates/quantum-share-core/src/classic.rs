//! Link mode: a secret encrypted under a random 256-bit key that lives in the link fragment.
//!
//! v2 encrypts with XChaCha20-Poly1305 under `HKDF-SHA3-256(link key || Argon2id key)` and binds
//! the secret's id, flags and expiry as associated data. The server never sees the link key; it
//! gets the hash of a retrieval token derived from it.

use crate::{
    aad::{secret_aad, SecretContext},
    kdf::{aead_key, retrieval_token, token_hash},
    legacy,
    types::{ClassicEncrypted, FORMAT_V1, FORMAT_V2},
    utils::*,
    Error, Result,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use zeroize::Zeroizing;

pub const CLASSIC_ALGORITHM: &str = "xchacha20-poly1305";
const NONCE_SIZE: usize = 24;

/// A freshly encrypted secret and what the sender needs to share and upload it.
pub struct SealedSecret {
    pub encrypted: ClassicEncrypted,
    /// Goes in the link fragment and nowhere else.
    pub link_key: Zeroizing<[u8; 32]>,
    /// Sent as a bearer token to view, open, burn or email the secret.
    pub retrieval_token: String,
    /// Uploaded with the secret; the server stores only this.
    pub retrieval_token_hash: String,
}

/// Encrypt a secret with a fresh link key, nonce and salt.
pub fn encrypt_secret(
    data: &[u8],
    ctx: &SecretContext,
    passphrase: Option<&str>,
) -> Result<SealedSecret> {
    let link_key = generate_key()?;
    let nonce = random_array::<NONCE_SIZE>()?;
    let salt = random_array::<SALT_SIZE>()?;
    encrypt_secret_deterministic(data, ctx, &link_key, &nonce, &salt, passphrase)
}

/// Encrypt with caller-chosen randomness. Only for known-answer tests: reusing a nonce under
/// the same key breaks XChaCha20-Poly1305.
#[doc(hidden)]
pub fn encrypt_secret_deterministic(
    data: &[u8],
    ctx: &SecretContext,
    link_key: &[u8; 32],
    nonce: &[u8; NONCE_SIZE],
    salt: &[u8; SALT_SIZE],
    passphrase: Option<&str>,
) -> Result<SealedSecret> {
    let passphrase_key = passphrase
        .map(|p| derive_key_from_passphrase(p, salt))
        .transpose()?;
    let key = aead_key(link_key, passphrase_key.as_deref());
    let aad = secret_aad(ctx, passphrase.is_some())?;
    let ciphertext = aead_seal(&key, nonce, data, &aad)?;

    let token = retrieval_token(link_key);
    let token_hash = token_hash(&token)?;
    Ok(SealedSecret {
        encrypted: ClassicEncrypted {
            v: FORMAT_V2,
            ciphertext: bytes_to_base64(&ciphertext),
            nonce: bytes_to_base64(nonce),
            algorithm: CLASSIC_ALGORITHM.to_string(),
            salt: passphrase.map(|_| bytes_to_base64(salt)),
        },
        link_key: Zeroizing::new(*link_key),
        retrieval_token: token,
        retrieval_token_hash: token_hash,
    })
}

/// Decrypt a secret. `ctx` comes from the server's metadata; v1 secrets ignore it.
pub fn decrypt_secret(
    encrypted: &ClassicEncrypted,
    link_key: &[u8; 32],
    ctx: &SecretContext,
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    match encrypted.v {
        FORMAT_V1 => legacy::decrypt_secret_v1(encrypted, link_key, passphrase),
        FORMAT_V2 => decrypt_secret_v2(encrypted, link_key, ctx, passphrase),
        v => Err(Error::UnsupportedVersion(v)),
    }
}

fn decrypt_secret_v2(
    encrypted: &ClassicEncrypted,
    link_key: &[u8; 32],
    ctx: &SecretContext,
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    if encrypted.algorithm != CLASSIC_ALGORITHM {
        return Err(Error::InvalidCiphertext);
    }
    let passphrase_key = match &encrypted.salt {
        None => None,
        Some(salt) => {
            let pass = passphrase.ok_or(Error::PassphraseRequired)?;
            Some(derive_key_from_passphrase(pass, &base64_to_bytes(salt)?)?)
        }
    };
    let key = aead_key(link_key, passphrase_key.as_deref());
    let aad = secret_aad(ctx, encrypted.salt.is_some())?;
    aead_open(&key, &encrypted.nonce, &encrypted.ciphertext, &aad)
}

pub(crate) fn aead_open(
    key: &[u8; 32],
    nonce: &str,
    ciphertext: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = base64_to_bytes(nonce)?;
    if nonce.len() != NONCE_SIZE {
        return Err(Error::InvalidNonce);
    }
    let ciphertext = base64_to_bytes(ciphertext)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|e| Error::Decryption(e.to_string()))
}

pub(crate) fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_SIZE],
    data: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(nonce), Payload { msg: data, aad })
        .map_err(|e| Error::Encryption(e.to_string()))
}

/// Decrypt a text secret.
pub fn decrypt_secret_string(
    encrypted: &ClassicEncrypted,
    link_key: &[u8; 32],
    ctx: &SecretContext,
    passphrase: Option<&str>,
) -> Result<String> {
    utf8(decrypt_secret(encrypted, link_key, ctx, passphrase)?)
}
