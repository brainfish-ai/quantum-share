use crate::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use zeroize::Zeroizing;

/// Argon2id cost: 64 MiB, 3 passes, 4 lanes. Shared by v1 and v2.
pub const ARGON2_MEMORY_KIB: u32 = 65536;
pub const ARGON2_ITERATIONS: u32 = 3;
pub const ARGON2_LANES: u32 = 4;
pub const SALT_SIZE: usize = 16;

/// Generate cryptographically secure random bytes
pub fn generate_random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}

/// Fill a fixed-size buffer with random bytes.
pub fn random_array<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::getrandom(out.as_mut()).map_err(|_| Error::Random)?;
    Ok(out)
}

/// Generate a random 256-bit key
pub fn generate_key() -> Result<Zeroizing<[u8; 32]>> {
    random_array::<32>()
}

/// Generate a random 128-bit identifier, as 22 base64url characters.
pub fn generate_id() -> Result<String> {
    Ok(bytes_to_base64(random_array::<16>()?.as_ref()))
}

/// Convert bytes to base64url
pub fn bytes_to_base64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Convert base64url to bytes
pub fn base64_to_bytes(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).map_err(Error::from)
}

/// Decode base64url into exactly `N` bytes.
pub fn base64_to_array<const N: usize>(s: &str) -> Result<Zeroizing<[u8; N]>> {
    let bytes = Zeroizing::new(base64_to_bytes(s)?);
    let mut out = Zeroizing::new([0u8; N]);
    if bytes.len() != N {
        return Err(Error::InvalidKeySize {
            expected: N,
            got: bytes.len(),
        });
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Derive a 256-bit key from a passphrase with Argon2id (RFC 9106), v1.3.
pub fn derive_key_from_passphrase(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_LANES, Some(32))
        .map_err(|_| Error::PassphraseDerivation)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|_| Error::PassphraseDerivation)?;
    Ok(key)
}

pub(crate) fn utf8(bytes: Zeroizing<Vec<u8>>) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::Decryption("Invalid UTF-8".into()))
}
