//! Post-Quantum Cryptography mode

use crate::{
    types::{EncryptionMode, PqcEncrypted},
    utils::*,
    Error, Result,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hybrid_array::Array;
use ml_kem::{Decapsulate, KeyExport, MlKem768};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const NONCE_SIZE: usize = 24;
const ML_KEM_PK_SIZE: usize = 1184;
const ML_KEM_CT_SIZE: usize = 1088;
const ML_KEM_SEED_SIZE: usize = 64;

#[derive(Clone)]
pub struct HybridPublicKey {
    pub x25519: X25519PublicKey,
    pub ml_kem: Vec<u8>,
}

pub struct HybridSecretKey {
    pub x25519: StaticSecret,
    pub ml_kem_seed: [u8; ML_KEM_SEED_SIZE],
}

impl HybridPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.x25519.as_bytes());
        bytes.extend_from_slice(&self.ml_kem);
        bytes
    }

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
        // StaticSecret zeroizes itself on drop, so replacing it wipes the old value.
        self.x25519 = StaticSecret::from([0u8; 32]);
        self.ml_kem_seed.zeroize();
    }
}

pub fn generate_hybrid_keypair() -> Result<(HybridPublicKey, HybridSecretKey)> {
    // Generate X25519 keypair from random bytes
    let mut x25519_bytes = [0u8; 32];
    getrandom::getrandom(&mut x25519_bytes)
        .map_err(|_| Error::Encryption("Failed to generate random bytes".into()))?;
    let x25519_secret = StaticSecret::from(x25519_bytes);
    let x25519_public = X25519PublicKey::from(&x25519_secret);

    // Generate ML-KEM-768 keypair from random seed
    let ml_kem_seed: [u8; ML_KEM_SEED_SIZE] =
        generate_random_bytes(ML_KEM_SEED_SIZE)?.try_into().unwrap();
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(ml_kem_seed.into());
    let ek = dk.encapsulation_key();
    let ek_bytes = ek.to_bytes();

    Ok((
        HybridPublicKey {
            x25519: x25519_public,
            ml_kem: ek_bytes.to_vec(),
        },
        HybridSecretKey {
            x25519: x25519_secret,
            ml_kem_seed,
        },
    ))
}

pub fn encrypt_pqc(
    data: &[u8],
    recipient_public_key: &HybridPublicKey,
    passphrase: Option<&str>,
) -> Result<PqcEncrypted> {
    // Generate ephemeral X25519 keypair from random bytes
    let mut ephemeral_bytes = [0u8; 32];
    getrandom::getrandom(&mut ephemeral_bytes)
        .map_err(|_| Error::Encryption("Failed to generate random bytes".into()))?;
    let ephemeral_secret = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
    let x25519_shared = ephemeral_secret.diffie_hellman(&recipient_public_key.x25519);

    // ML-KEM-768 encapsulation using deterministic API
    let ek_bytes: &[u8; ML_KEM_PK_SIZE] = recipient_public_key
        .ml_kem
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidKeySize {
            expected: ML_KEM_PK_SIZE,
            got: recipient_public_key.ml_kem.len(),
        })?;

    // Create EncapsulationKey by converting to Array and using new
    let ek_array: Array<u8, _> = (*ek_bytes).into();
    let ek = ml_kem::EncapsulationKey::<MlKem768>::new(&ek_array).map_err(|_| {
        Error::InvalidKeySize {
            expected: ML_KEM_PK_SIZE,
            got: ek_bytes.len(),
        }
    })?;

    // Generate random bytes for deterministic encapsulation
    let mut encap_rand = [0u8; 32];
    getrandom::getrandom(&mut encap_rand)
        .map_err(|_| Error::Encryption("Failed to generate random bytes".into()))?;
    let encap_rand_array: Array<u8, _> = encap_rand.into();
    let (ct, ss) = ek.encapsulate_deterministic(&encap_rand_array);

    let encryption_key = combine_keys(x25519_shared.as_bytes(), ss.as_ref())?;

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

    let nonce_bytes = generate_random_bytes(NONCE_SIZE)?;
    let nonce = XNonce::from_slice(&nonce_bytes);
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
        salt,
    })
}

pub fn decrypt_pqc(
    encrypted: &PqcEncrypted,
    secret_key: &HybridSecretKey,
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    let ephemeral_public_bytes = base64_to_bytes(&encrypted.ephemeral_x25519_public)?;
    let ephemeral_public = X25519PublicKey::from(
        <[u8; 32]>::try_from(ephemeral_public_bytes.as_slice()).map_err(|_| {
            Error::InvalidKeySize {
                expected: 32,
                got: ephemeral_public_bytes.len(),
            }
        })?,
    );

    let x25519_shared = secret_key.x25519.diffie_hellman(&ephemeral_public);

    let ml_kem_ciphertext_bytes = base64_to_bytes(&encrypted.ml_kem_ciphertext)?;
    let ct_bytes: &[u8; ML_KEM_CT_SIZE] = ml_kem_ciphertext_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidCiphertext)?;

    let ct_array: Array<u8, _> = (*ct_bytes).into();
    let ct = ml_kem::Ciphertext::<MlKem768>::from(ct_array);
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(secret_key.ml_kem_seed.into());
    let ss = dk.decapsulate(&ct);

    let encryption_key = combine_keys(x25519_shared.as_bytes(), ss.as_ref())?;

    let final_key = if let Some(pass) = passphrase {
        let salt = encrypted.salt.as_ref().ok_or(Error::Decryption(
            "Missing salt for passphrase-protected data".into(),
        ))?;
        let salt_bytes = base64_to_bytes(salt)?;
        let passphrase_key = derive_key_from_passphrase(pass, &salt_bytes)?;
        xor_keys(&encryption_key, &passphrase_key)
    } else {
        encryption_key
    };

    let ciphertext = base64_to_bytes(&encrypted.ciphertext)?;
    let nonce_bytes = base64_to_bytes(&encrypted.nonce)?;

    if nonce_bytes.len() != NONCE_SIZE {
        return Err(Error::InvalidNonce);
    }

    let nonce = XNonce::from_slice(&nonce_bytes);
    let cipher = XChaCha20Poly1305::new(&final_key.into());
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|e| Error::Decryption(e.to_string()))?;

    Ok(Zeroizing::new(plaintext))
}

pub fn encrypt_string_pqc(
    text: &str,
    recipient_public_key: &HybridPublicKey,
    passphrase: Option<&str>,
) -> Result<PqcEncrypted> {
    encrypt_pqc(text.as_bytes(), recipient_public_key, passphrase)
}

pub fn decrypt_string_pqc(
    encrypted: &PqcEncrypted,
    secret_key: &HybridSecretKey,
    passphrase: Option<&str>,
) -> Result<String> {
    let decrypted = decrypt_pqc(encrypted, secret_key, passphrase)?;
    String::from_utf8(decrypted.to_vec()).map_err(|_| Error::Decryption("Invalid UTF-8".into()))
}
