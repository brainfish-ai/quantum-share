use crate::{Error, Result};
use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Algorithm, Argon2, Params, Version,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

/// Generate cryptographically secure random bytes
pub fn generate_random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| Error::Encryption("Failed to generate random bytes".into()))?;
    Ok(bytes)
}

/// Generate a random 256-bit key
pub fn generate_key() -> Result<[u8; 32]> {
    let bytes = generate_random_bytes(32)?;
    Ok(bytes.try_into().unwrap())
}

/// Generate a random ID
pub fn generate_id() -> Result<String> {
    let bytes = generate_random_bytes(16)?;
    Ok(bytes_to_base64(&bytes))
}

/// Convert bytes to base64url
pub fn bytes_to_base64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Convert base64url to bytes
pub fn base64_to_bytes(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(Error::from)
}

/// Derive a key from a passphrase using Argon2id
pub fn derive_key_from_passphrase(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let params = Params::new(65536, 3, 4, Some(32)).map_err(|_| Error::PassphraseDerivation)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let salt_string = SaltString::encode_b64(salt).map_err(|_| Error::PassphraseDerivation)?;

    let hash = argon2
        .hash_password(passphrase.as_bytes(), &salt_string)
        .map_err(|_| Error::PassphraseDerivation)?;

    let hash_bytes = hash.hash.ok_or(Error::PassphraseDerivation)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(hash_bytes.as_bytes());
    Ok(key)
}

/// XOR two byte arrays for key combination
pub fn xor_keys(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut result = [0u8; 32];
    for i in 0..32 {
        result[i] = a[i] ^ b[i];
    }
    result
}

/// Short fingerprint of a public key: the first 8 bytes of SHA3-256, as 16 lowercase hex digits.
///
/// Request links carry it in the URL fragment so the sender can detect a public key
/// that was swapped on the server.
pub fn public_key_fingerprint(public_key: &[u8]) -> String {
    use sha3::{Digest, Sha3_256};

    Sha3_256::digest(public_key)[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Securely combine two keys using HKDF
pub fn combine_keys(key1: &[u8], key2: &[u8]) -> Result<[u8; 32]> {
    use hkdf::Hkdf;
    use sha3::Sha3_256;

    let hk = Hkdf::<Sha3_256>::new(None, &[key1, key2].concat());
    let mut okm = [0u8; 32];
    hk.expand(b"quantum-share-hybrid-kem", &mut okm)
        .map_err(|_| Error::Encryption("HKDF expansion failed".into()))?;
    Ok(okm)
}
