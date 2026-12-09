//! Key derivation, tokens and fingerprints for format v2.
//!
//! Every derived value has its own label, so a key for one purpose never doubles as another.

use crate::{utils::*, Error, Result};
use hkdf::Hkdf;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

pub const LABEL_AEAD_KEY: &[u8] = b"quantum-share/v2/aead-key";
pub const LABEL_RETRIEVAL_TOKEN: &[u8] = b"quantum-share/v2/retrieval-token";
pub const LABEL_COLLECT_TOKEN: &[u8] = b"quantum-share/v2/collect-token";
pub const LABEL_REPLY_TOKEN: &[u8] = b"quantum-share/v2/reply-token";
pub const LABEL_TOKEN_HASH: &[u8] = b"quantum-share/v2/token-hash";
pub const LABEL_FINGERPRINT: &[u8] = b"quantum-share/v2/fingerprint";

/// Bytes in a token: 256 bits, sent as 43 base64url characters.
pub const TOKEN_SIZE: usize = 32;
/// Bytes of SHA3-256 kept in a fingerprint: 160 bits.
pub const FINGERPRINT_SIZE: usize = 20;
/// Characters in an encoded fingerprint.
pub const FINGERPRINT_CHARS: usize = 32;

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// HKDF-SHA3-256 (RFC 5869 with SHA3-256 from FIPS 202), no salt, 32 bytes out.
pub fn hkdf_sha3(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha3_256>::new(None, ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .expect("32 bytes is a valid HKDF-SHA3-256 output length");
    okm
}

/// The AEAD key: HKDF over the base key (link key or X-Wing shared secret), followed by the
/// Argon2id key when there is a passphrase. Both parts are 32 bytes, so the input is unambiguous.
pub fn aead_key(base: &[u8; 32], passphrase_key: Option<&[u8; 32]>) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(base);
    if let Some(p) = passphrase_key {
        ikm.extend_from_slice(p);
    }
    hkdf_sha3(&ikm, LABEL_AEAD_KEY)
}

/// The retrieval token for a secret, derived from its link key. The server stores only its hash
/// and wants the token before it shows, opens, burns or emails the secret.
pub fn retrieval_token(link_key: &[u8; 32]) -> String {
    bytes_to_base64(hkdf_sha3(link_key, LABEL_RETRIEVAL_TOKEN).as_ref())
}

/// The token a requester collects replies with, derived from the request's X-Wing seed.
pub fn collect_token(seed: &[u8; 32]) -> String {
    bytes_to_base64(hkdf_sha3(seed, LABEL_COLLECT_TOKEN).as_ref())
}

/// The token a sender needs to see a request and reply to it, derived from the fingerprint in
/// the request link. Anyone who has only the request id, without the fragment, gets nothing.
pub fn reply_token(fingerprint: &str) -> Result<String> {
    let raw = decode_fingerprint(fingerprint)?;
    Ok(bytes_to_base64(hkdf_sha3(&raw, LABEL_REPLY_TOKEN).as_ref()))
}

/// The reply token for a public key, as the server derives it when the request is created.
pub fn reply_token_for_public_key(public_key: &[u8]) -> String {
    let raw = fingerprint_bytes(public_key);
    bytes_to_base64(hkdf_sha3(&raw, LABEL_REPLY_TOKEN).as_ref())
}

/// The stored form of a token: a domain-separated SHA3-256, base64url. Fails on anything that is
/// not a well-formed token, so a malformed header never matches.
pub fn token_hash(token: &str) -> Result<String> {
    let raw = Zeroizing::new(base64_to_bytes(token)?);
    if raw.len() != TOKEN_SIZE {
        return Err(Error::InvalidKeySize {
            expected: TOKEN_SIZE,
            got: raw.len(),
        });
    }
    let mut h = Sha3_256::new();
    h.update(LABEL_TOKEN_HASH);
    h.update(raw.as_slice());
    Ok(bytes_to_base64(&h.finalize()))
}

/// Whether `token` hashes to `stored_hash`, compared in constant time.
pub fn token_matches(token: &str, stored_hash: &str) -> bool {
    match token_hash(token) {
        Ok(h) => constant_time_eq(h.as_bytes(), stored_hash.as_bytes()),
        Err(_) => false,
    }
}

/// Constant-time equality for equal-length inputs; different lengths compare unequal.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn fingerprint_bytes(public_key: &[u8]) -> [u8; FINGERPRINT_SIZE] {
    let mut h = Sha3_256::new();
    h.update(LABEL_FINGERPRINT);
    h.update(public_key);
    let digest = h.finalize();
    let mut out = [0u8; FINGERPRINT_SIZE];
    out.copy_from_slice(&digest[..FINGERPRINT_SIZE]);
    out
}

/// Fingerprint of a request public key: 160 bits of a labelled SHA3-256, as 32 lowercase
/// RFC 4648 base32 characters. Request links carry it so the sender can detect a swapped key.
pub fn fingerprint(public_key: &[u8]) -> String {
    base32_encode(&fingerprint_bytes(public_key))
}

/// The fingerprint in groups of four characters, for reading aloud or comparing by eye.
pub fn format_fingerprint(fingerprint: &str) -> String {
    fingerprint
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Normalises a fingerprint typed or pasted by a person: drops spaces and dashes, lowercases.
pub fn normalize_fingerprint(input: &str) -> Result<String> {
    let s: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    decode_fingerprint(&s)?;
    Ok(s)
}

/// A fingerprint from before format v2: 16 hex digits (64 bits). Only recognised so the sender
/// can be told to ask for a new link.
pub fn is_legacy_fingerprint(input: &str) -> bool {
    input.len() == 16 && input.bytes().all(|b| b.is_ascii_hexdigit())
}

fn decode_fingerprint(s: &str) -> Result<[u8; FINGERPRINT_SIZE]> {
    if s.len() != FINGERPRINT_CHARS {
        return Err(Error::InvalidFingerprint);
    }
    let mut out = [0u8; FINGERPRINT_SIZE];
    let mut acc: u64 = 0;
    let mut bits = 0;
    let mut i = 0;
    for b in s.bytes() {
        let v = BASE32
            .iter()
            .position(|&c| c == b)
            .ok_or(Error::InvalidFingerprint)? as u64;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[i] = (acc >> bits) as u8;
            i += 1;
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut acc: u64 = 0;
    let mut bits = 0;
    for &b in bytes {
        acc = (acc << 8) | b as u64;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(BASE32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc4648_vectors() {
        // RFC 4648 §10, lowercased and without padding.
        assert_eq!(base32_encode(b"f"), "my");
        assert_eq!(base32_encode(b"fooba"), "mzxw6ytb");
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn fingerprint_round_trips() {
        let fp = fingerprint(b"public key");
        assert_eq!(fp.len(), FINGERPRINT_CHARS);
        assert_eq!(base32_encode(&decode_fingerprint(&fp).unwrap()), fp);
        let spaced = format_fingerprint(&fp).to_uppercase();
        assert_eq!(normalize_fingerprint(&spaced).unwrap(), fp);
        assert!(normalize_fingerprint("abcd").is_err());
        assert!(!is_legacy_fingerprint(&fp));
        assert!(is_legacy_fingerprint("0123456789abcdef"));
    }

    #[test]
    fn reply_token_matches_server_derivation() {
        let pk = b"some request public key";
        assert_eq!(
            reply_token(&fingerprint(pk)).unwrap(),
            reply_token_for_public_key(pk)
        );
    }

    #[test]
    fn token_hash_checks_shape() {
        let token = retrieval_token(&[7u8; 32]);
        let hash = token_hash(&token).unwrap();
        assert!(token_matches(&token, &hash));
        assert!(!token_matches(&collect_token(&[7u8; 32]), &hash));
        assert!(token_hash("short").is_err());
        assert!(!token_matches("!!!", &hash));
    }

    #[test]
    fn labels_separate_outputs() {
        let k = [1u8; 32];
        let outputs = [
            retrieval_token(&k),
            collect_token(&k),
            bytes_to_base64(aead_key(&k, None).as_ref()),
            bytes_to_base64(aead_key(&k, Some(&[0u8; 32])).as_ref()),
        ];
        for (i, a) in outputs.iter().enumerate() {
            for b in &outputs[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
