//! Post-Quantum Cryptography mode
//!
//! Uses hybrid X25519 + ML-KEM-768 (NIST FIPS 203) for key encapsulation,
//! then XChaCha20-Poly1305 for data encryption.

use crate::{
    types::{EncryptionMode, PqcEncrypted},
    utils::*,
    Error, Result,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ml_kem::{Decapsulate, Encapsulate, KeyExport, MlKem768};
use rand_core;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const NONCE_SIZE: usize = 24;
const ML_KEM_PK_SIZE: usize = 1184; // ML-KEM-768 public key size
const ML_KEM_CT_SIZE: usize = 1088; // ML-KEM-768 ciphertext size
const ML_KEM_SEED_SIZE: usize = 64; // ML-KEM-768 seed size

/// Hybrid public key (X25519 || ML-KEM-768)
#[derive(Clone)]
pub struct HybridPublicKey {
    pub x25519: X25519PublicKey,
    pub ml_kem: Vec<u8>, // Store as bytes for simplicity
}

/// Hybrid secret key
pub struct HybridSecretKey {
    pub x25519: StaticSecret,
    pub ml_kem_seed: [u8; ML_KEM_SEED_SIZE], // Store seed for key generation
}

impl HybridPublicKey {
    /// Encode to bytes (X25519 || ML-KEM-768)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.x25519.as_bytes());
        bytes.extend_from_slice(&self.ml_kem);
        bytes
    }

    /// Decode from bytes
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 + ML_KEM_PK_SIZE {
            return Err(Error::InvalidKeySize {
                expected: 32 + ML_KEM_PK_SIZE,
                got: bytes.len(),
            });
        }

        let x25519 = X25519PublicKey::from(<[u8; 32]>::try_from(&bytes[..32]).unwrap());
        let ml_kem = bytes[32..].to_vec();

        Ok(Self { x25519, ml_kem })
    }
}

impl Zeroize for HybridSecretKey {
    fn zeroize(&mut self) {
        self.x25519.zeroize();
        self.ml_kem_seed.zeroize();
    }
}

/// Generate hybrid keypair (X25519 + ML-KEM-768)
pub fn generate_hybrid_keypair() -> Result<(HybridPublicKey, HybridSecretKey)> {
    // Generate X25519 keypair
    let x25519_secret = StaticSecret::random_from_rng(rand::thread_rng());
    let x25519_public = X25519PublicKey::from(&x25519_secret);

    // Generate ML-KEM-768 seed and keypair
    let ml_kem_seed: [u8; ML_KEM_SEED_SIZE] = generate_random_bytes(ML_KEM_SEED_SIZE)?
        .try_into()
        .unwrap();
    let seed_array: ml_kem::Seed = ml_kem_seed.into();
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed_array);
    let ek = dk.encapsulation_key();

    Ok((
        HybridPublicKey {
            x25519: x25519_public,
            ml_kem: ek.to_bytes().to_vec(),
        },
        HybridSecretKey {
            x25519: x25519_secret,
            ml_kem_seed,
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
    let ek_bytes: &[u8; ML_KEM_PK_SIZE] = recipient_public_key
        .ml_kem
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidKeySize {
            expected: ML_KEM_PK_SIZE,
            got: recipient_public_key.ml_kem.len(),
        })?;
    
    // Convert to ml_kem's internal array type
    use ml_kem::kem::crypto_common::generic_array::GenericArray;
    let ek = ml_kem::EncapsulationKey::<MlKem768>::from(GenericArray::from(*ek_bytes));
    let (ct, ss) = ek.encapsulate_with_rng(&mut rand_core::OsRng);

    // Combine shared secrets using HKDF
    let encryption_key = combine_keys(x25519_shared.as_bytes(), ss.as_ref())?;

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
        ml_kem_ciphertext: bytes_to_base64(ct.as_ref()),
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
    let ct_bytes: &[u8; ML_KEM_CT_SIZE] = ml_kem_ciphertext_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidCiphertext)?;
    
    use ml_kem::kem::crypto_common::generic_array::GenericArray;
    let ct = ml_kem::Ciphertext::<MlKem768>::from(GenericArray::from(*ct_bytes));
    let seed_array: ml_kem::Seed = secret_key.ml_kem_seed.into();
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed_array);
    let ss = dk.decapsulate(&ct);

    // Combine shared secrets
    let encryption_key = combine_keys(x25519_shared.as_bytes(), ss.as_ref())?;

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
