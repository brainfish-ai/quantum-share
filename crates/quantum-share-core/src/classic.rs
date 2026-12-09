//! Classic mode: Symmetric encryption with XChaCha20-Poly1305
//!
//! Uses XChaCha20-Poly1305 for authenticated encryption with 256-bit keys.
//! Key is generated randomly and stored in the URL fragment (never sent to server).
//!
//! This provides post-quantum security against passive adversaries since
//! Grover's algorithm only provides quadratic speedup (256-bit keys remain secure).

use crate::{
    types::{ClassicEncrypted, EncryptionMode},
    utils::*,
    Error, Result,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use zeroize::Zeroizing;

const NONCE_SIZE: usize = 24; // XChaCha20 uses 192-bit nonces

/// Encrypt data in classic mode
pub fn encrypt_classic(
    data: &[u8],
    key: Option<&[u8; 32]>,
    passphrase: Option<&str>,
) -> Result<(ClassicEncrypted, [u8; 32])> {
    // Generate or use provided key
    let encryption_key = match key {
        Some(k) => *k,
        None => generate_key()?,
    };

    // Apply passphrase if provided
    let (final_key, salt) = if let Some(pass) = passphrase {
        let salt = generate_random_bytes(16)?;
        let passphrase_key = derive_key_from_passphrase(pass, &salt)?;
        (
            xor_keys(&encryption_key, &passphrase_key),
            Some(bytes_to_base64(&salt)),
        )
    } else {
        (encryption_key, None)
    };

    // Generate nonce
    let nonce_bytes = generate_random_bytes(NONCE_SIZE)?;
    let nonce = XNonce::from_slice(&nonce_bytes);

    // Encrypt
    let cipher = XChaCha20Poly1305::new(&final_key.into());
    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|e| Error::Encryption(e.to_string()))?;

    Ok((
        ClassicEncrypted {
            mode: EncryptionMode::Classic,
            ciphertext: bytes_to_base64(&ciphertext),
            nonce: bytes_to_base64(&nonce_bytes),
            algorithm: "xchacha20-poly1305".to_string(),
            salt,
        },
        encryption_key,
    ))
}

/// Decrypt data in classic mode
pub fn decrypt_classic(
    encrypted: &ClassicEncrypted,
    key: &[u8; 32],
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    // Apply passphrase if provided
    let final_key = if let Some(pass) = passphrase {
        let salt = encrypted.salt.as_ref().ok_or(Error::Decryption(
            "Missing salt for passphrase-protected data".into(),
        ))?;
        let salt_bytes = base64_to_bytes(salt)?;
        let passphrase_key = derive_key_from_passphrase(pass, &salt_bytes)?;
        xor_keys(key, &passphrase_key)
    } else {
        *key
    };

    // Decode from base64
    let ciphertext = base64_to_bytes(&encrypted.ciphertext)?;
    let nonce_bytes = base64_to_bytes(&encrypted.nonce)?;

    if nonce_bytes.len() != NONCE_SIZE {
        return Err(Error::InvalidNonce);
    }

    let nonce = XNonce::from_slice(&nonce_bytes);

    // Decrypt
    let cipher = XChaCha20Poly1305::new(&final_key.into());
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|e| Error::Decryption(e.to_string()))?;

    Ok(Zeroizing::new(plaintext))
}

/// Encrypt a string in classic mode
pub fn encrypt_string_classic(
    text: &str,
    key: Option<&[u8; 32]>,
    passphrase: Option<&str>,
) -> Result<(ClassicEncrypted, [u8; 32])> {
    encrypt_classic(text.as_bytes(), key, passphrase)
}

/// Decrypt to string in classic mode
pub fn decrypt_string_classic(
    encrypted: &ClassicEncrypted,
    key: &[u8; 32],
    passphrase: Option<&str>,
) -> Result<String> {
    let decrypted = decrypt_classic(encrypted, key, passphrase)?;
    String::from_utf8(decrypted.to_vec()).map_err(|_| Error::Decryption("Invalid UTF-8".into()))
}
