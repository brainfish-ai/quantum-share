//! Format v1, decrypt only.
//!
//! Links and replies made before format v2 keep opening until they expire. Nothing here can
//! create a v1 envelope: the server refuses new ones.
//!
//! v1 differences: no associated data; the passphrase key is XORed into the link key; request
//! mode concatenates X25519 and ML-KEM-768 keys and combines the two shared secrets with
//! HKDF-SHA3-256 under the label `quantum-share-hybrid-kem`.

use crate::{
    types::{ClassicEncrypted, PqcEncrypted},
    utils::*,
    Error, Result,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use hybrid_array::Array;
use ml_kem::{Decapsulate, MlKem768};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

const NONCE_SIZE: usize = 24;
const ML_KEM_CT_SIZE: usize = 1088;

/// The private half of a v1 request, as v1 key files store it.
pub struct LegacyRequestKey {
    pub ml_kem_seed: Zeroizing<[u8; 64]>,
    pub x25519_secret: Zeroizing<[u8; 32]>,
}

impl LegacyRequestKey {
    pub fn from_base64(ml_kem_seed: &str, x25519_secret: &str) -> Result<Self> {
        Ok(Self {
            ml_kem_seed: base64_to_array::<64>(ml_kem_seed)?,
            x25519_secret: base64_to_array::<32>(x25519_secret)?,
        })
    }
}

fn xor_keys(a: &[u8; 32], b: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn apply_passphrase(
    key: &[u8; 32],
    salt: Option<&String>,
    passphrase: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>> {
    match salt {
        None => Ok(Zeroizing::new(*key)),
        Some(salt) => {
            let pass = passphrase.ok_or(Error::PassphraseRequired)?;
            let pk = derive_key_from_passphrase(pass, &base64_to_bytes(salt)?)?;
            Ok(xor_keys(key, &pk))
        }
    }
}

fn open(key: &[u8; 32], nonce: &str, ciphertext: &str) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = base64_to_bytes(nonce)?;
    if nonce.len() != NONCE_SIZE {
        return Err(Error::InvalidNonce);
    }
    let ciphertext = base64_to_bytes(ciphertext)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(&nonce), ciphertext.as_ref())
        .map(Zeroizing::new)
        .map_err(|e| Error::Decryption(e.to_string()))
}

pub(crate) fn decrypt_secret_v1(
    encrypted: &ClassicEncrypted,
    link_key: &[u8; 32],
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    let key = apply_passphrase(link_key, encrypted.salt.as_ref(), passphrase)?;
    open(&key, &encrypted.nonce, &encrypted.ciphertext)
}

pub(crate) fn decrypt_reply_v1(
    encrypted: &PqcEncrypted,
    key: &LegacyRequestKey,
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    let eph = base64_to_array::<32>(
        encrypted
            .ephemeral_x25519_public
            .as_deref()
            .ok_or(Error::InvalidCiphertext)?,
    )?;
    let secret = StaticSecret::from(*key.x25519_secret);
    let x_ss = secret.diffie_hellman(&X25519PublicKey::from(*eph));
    if !x_ss.was_contributory() {
        return Err(Error::NonContributory);
    }

    let ct_bytes = base64_to_bytes(
        encrypted
            .ml_kem_ciphertext
            .as_deref()
            .ok_or(Error::InvalidCiphertext)?,
    )?;
    let ct: [u8; ML_KEM_CT_SIZE] = ct_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::InvalidCiphertext)?;
    let ct = ml_kem::Ciphertext::<MlKem768>::from(Array::from(ct));
    let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed((*key.ml_kem_seed).into());
    let m_ss = Zeroizing::new(<[u8; 32]>::from(dk.decapsulate(&ct)));

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x_ss.as_bytes());
    ikm[32..].copy_from_slice(m_ss.as_ref());
    let mut combined = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha3_256>::new(None, ikm.as_ref())
        .expand(b"quantum-share-hybrid-kem", combined.as_mut())
        .map_err(|_| Error::Decryption("HKDF expansion failed".into()))?;

    let key = apply_passphrase(&combined, encrypted.salt.as_ref(), passphrase)?;
    open(&key, &encrypted.nonce, &encrypted.ciphertext)
}
