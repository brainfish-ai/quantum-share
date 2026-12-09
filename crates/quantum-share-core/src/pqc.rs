//! Post-Quantum Cryptography mode
//!
//! Uses hybrid X25519 + ML-KEM-768 (NIST FIPS 203) for key encapsulation,
//! then XChaCha20-Poly1305 for data encryption.
//!
//! Security against both classical and quantum adversaries:
//! - ML-KEM-768 for quantum resistance
//! - X25519 for classical security and performance
//! - Hybrid construction: even if ML-KEM is broken, X25519 provides fallback

use crate::{
    types::{EncryptionMode, PqcEncrypted},
    utils::*,
    Error, Result,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ml_kem::{kem::Encapsulate, Decapsulate, EncodedSizeUser, KemCore, MlKem768};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const NONCE_SIZE: usize = 24;

/// Hybrid public key (X25519 || ML-KEM-768)
pub struct HybridPublicKey {
    pub x25519: X25519PublicKey,
    pub ml_kem: ml_kem::EncapsulationKey<MlKem768>,
}

/// Hybrid secret key
pub struct HybridSecretKey {
    pub x25519: StaticSecret,
    pub ml_kem: ml_kem::DecapsulationKey<MlKem768>,
}

impl HybridPublicKey {
    /// Encode to bytes (X25519 || ML-KEM-768)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.x25519.as_bytes());
        bytes.extend_from_slice(&self.ml_kem.as_bytes());
        bytes
    }

    /// Decode from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 + MlKem768::EncapsulationKeySize::USIZE {
            return Err(Error::InvalidKeySize {
                expected: 32 + MlKem768::EncapsulationKeySize::USIZE,
                got: bytes.len(),
            });
        }

        let x25519 = X25519PublicKey::from(<[u8; 32]>::try_from(&bytes[..32]).unwrap());
        let ml_kem =
            ml_kem::EncapsulationKey::from_bytes(bytes[32..].try_into().map_err(|_| {
                Error::InvalidKeySize {
                    expected: MlKem768::EncapsulationKeySize::USIZE,
                    got: bytes.len() - 32,
                }
            })?);

        Ok(Self { x25519, ml_kem })
    }
}

impl Zeroize for HybridSecretKey {
    fn zeroize(&mut self) {
        self.x25519.zeroize();
    }
}

/// Generate hybrid keypair (X25519 + ML-KEM-768)
pub fn generate_hybrid_keypair() -> Result<(HybridPublicKey, HybridSecretKey)> {
    // Generate X25519 keypair
    let x25519_secret = StaticSecret::random_from_rng(rand::thread_rng());
    let x25519_public = X25519PublicKey::from(&x25519_secret);

    // Generate ML-KEM-768 keypair
    let (ml_kem_dk, ml_kem_ek) = MlKem768::generate(&mut rand::thread_rng());

    Ok((
        HybridPublicKey {
            x25519: x25519_public,
            ml_kem: ml_kem_ek,
        },
        HybridSecretKey {
            x25519: x25519_secret,
            ml_kem: ml_kem_dk,
        },
    ))
}

/// Encrypt data in PQC mode (hybrid X25519 + ML-KEM-768)
pub fn encrypt_pqc(
    data: &[u8],
    recipient_public_key: &HybridPublicKey,
    passphrase: Option<&str>,
) -> Result<PqcEncrypted> {
    // Generate ephemeral X25519 keypair
    let ephemeral_secret = EphemeralSecret::random_from_rng(rand::thread_rng());
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);

    // X25519 key exchange
    let x25519_shared = ephemeral_secret.diffie_hellman(&recipient_public_key.x25519);

    // ML-KEM-768 encapsulation
    let (ml_kem_ciphertext, ml_kem_shared) = recipient_public_key
        .ml_kem
        .encapsulate(&mut rand::thread_rng())
        .map_err(|e| Error::Encryption(format!("ML-KEM encapsulation failed: {}", e)))?;

    // Combine shared secrets using HKDF
    let encryption_key = combine_keys(x25519_shared.as_bytes(), &ml_kem_shared)?;

    // Apply passphrase if provided
    let final_key = if let Some(pass) = passphrase {
        let salt = generate_random_bytes(16)?;
        let passphrase_key = derive_key_from_passphrase(pass, &salt)?;
        xor_keys(&encryption_key, &passphrase_key)
    } else {
        encryption_key
    };

    // Generate nonce
    let nonce_bytes = generate_random_bytes(NONCE_SIZE)?;
    let nonce = XNonce::from_slice(&nonce_bytes);

    // Encrypt with XChaCha20-Poly1305
    let cipher = XChaCha20Poly1305::new(&final_key.into());
    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|e| Error::Encryption(e.to_string()))?;

    Ok(PqcEncrypted {
        mode: EncryptionMode::Pqc,
        ciphertext: bytes_to_base64(&ciphertext),
        nonce: bytes_to_base64(&nonce_bytes),
        ml_kem_ciphertext: bytes_to_base64(&ml_kem_ciphertext),
        ephemeral_x25519_public: bytes_to_base64(ephemeral_public.as_bytes()),
        algorithm: "hybrid-x25519-mlkem768".to_string(),
    })
}

/// Decrypt data in PQC mode
pub fn decrypt_pqc(
    encrypted: &PqcEncrypted,
    secret_key: &HybridSecretKey,
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    // Decode ephemeral X25519 public key
    let ephemeral_public_bytes = base64_to_bytes(&encrypted.ephemeral_x25519_public)?;
    let ephemeral_public = X25519PublicKey::from(
        <[u8; 32]>::try_from(ephemeral_public_bytes.as_slice())
            .map_err(|_| Error::InvalidKeySize {
                expected: 32,
                got: ephemeral_public_bytes.len(),
            })?,
    );

    // X25519 key exchange
    let x25519_shared = secret_key.x25519.diffie_hellman(&ephemeral_public);

    // ML-KEM-768 decapsulation
    let ml_kem_ciphertext_bytes = base64_to_bytes(&encrypted.ml_kem_ciphertext)?;
    let ml_kem_ciphertext: ml_kem::CiphertextSize<MlKem768> = ml_kem_ciphertext_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidCiphertext)?;
    
    let ml_kem_shared = secret_key
        .ml_kem
        .decapsulate(&ml_kem_ciphertext)
        .map_err(|e| Error::Decryption(format!("ML-KEM decapsulation failed: {}", e)))?;

    // Combine shared secrets
    let encryption_key = combine_keys(x25519_shared.as_bytes(), &ml_kem_shared)?;

    // Apply passphrase if provided
    let final_key = if let Some(pass) = passphrase {
        let salt = generate_random_bytes(16)?;
        let passphrase_key = derive_key_from_passphrase(pass, &salt)?;
        xor_keys(&encryption_key, &passphrase_key)
    } else {
        encryption_key
    };

    // Decode ciphertext and nonce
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

/// Encrypt string in PQC mode
pub fn encrypt_string_pqc(
    text: &str,
    recipient_public_key: &HybridPublicKey,
    passphrase: Option<&str>,
) -> Result<PqcEncrypted> {
    encrypt_pqc(text.as_bytes(), recipient_public_key, passphrase)
}

/// Decrypt to string in PQC mode
pub fn decrypt_string_pqc(
    encrypted: &PqcEncrypted,
    secret_key: &HybridSecretKey,
    passphrase: Option<&str>,
) -> Result<String> {
    let decrypted = decrypt_pqc(encrypted, secret_key, passphrase)?;
    String::from_utf8(decrypted.to_vec())
        .map_err(|_| Error::Decryption("Invalid UTF-8".into()))
}
