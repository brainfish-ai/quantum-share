//! Request mode: replies encrypted to a requester's X-Wing public key.
//!
//! X-Wing (draft-connolly-cfrg-xwing-kem-06) combines ML-KEM-768 (FIPS 203) and X25519
//! (RFC 7748) as `SHA3-256(ss_M || ss_X || ct_X || pk_X || label)`, so a reply stays private
//! while either component holds. The 32-byte shared secret then goes through the same HKDF and
//! XChaCha20-Poly1305 construction as link mode, with the request id as associated data.

use crate::{
    aad::{reply_aad, ReplyContext},
    classic::{aead_open, aead_seal},
    kdf::{aead_key, collect_token},
    legacy::{self, LegacyRequestKey},
    types::{PqcEncrypted, FORMAT_V1, FORMAT_V2},
    utils::*,
    Error, Result,
};
use hybrid_array::Array;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use x_wing::{
    Decapsulator, DecapsulationKeyRejectNonContrib, EncapsulationKey, KeyExport, TryDecapsulate,
    TryKeyInit, CIPHERTEXT_SIZE, DECAPSULATION_KEY_SIZE, ENCAPSULATION_KEY_SIZE,
    ENCAPSULATION_RANDOMNESS_SIZE,
};
use zeroize::Zeroizing;

pub const XWING_ALGORITHM: &str = "x-wing-xchacha20-poly1305";
pub const LEGACY_PQC_ALGORITHM: &str = "hybrid-x25519-mlkem768";
pub const PUBLIC_KEY_SIZE: usize = ENCAPSULATION_KEY_SIZE;
pub const SEED_SIZE: usize = DECAPSULATION_KEY_SIZE;

const NONCE_SIZE: usize = 24;
const ML_KEM_PK_SIZE: usize = 1184;

/// A request's private key: the 32-byte X-Wing seed everything else expands from.
pub struct RequestKey {
    seed: Zeroizing<[u8; SEED_SIZE]>,
}

impl RequestKey {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            seed: random_array::<SEED_SIZE>()?,
        })
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed: [u8; SEED_SIZE] = seed.try_into().map_err(|_| Error::InvalidKeySize {
            expected: SEED_SIZE,
            got: seed.len(),
        })?;
        Ok(Self {
            seed: Zeroizing::new(seed),
        })
    }

    pub fn from_base64(seed: &str) -> Result<Self> {
        Ok(Self {
            seed: base64_to_array::<SEED_SIZE>(seed)?,
        })
    }

    pub fn seed(&self) -> &[u8; SEED_SIZE] {
        &self.seed
    }

    fn decapsulation_key(&self) -> DecapsulationKeyRejectNonContrib {
        DecapsulationKeyRejectNonContrib::from(*self.seed)
    }

    /// The X-Wing encapsulation key: ML-KEM-768 (1184 bytes) then X25519 (32 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        self.decapsulation_key()
            .encapsulation_key()
            .to_bytes()
            .to_vec()
    }

    /// The token this requester collects replies with.
    pub fn collect_token(&self) -> String {
        collect_token(&self.seed)
    }
}

/// Parse and check a request public key: right size, a valid ML-KEM-768 encapsulation key
/// (FIPS 203 §7.2 modulus check) and an X25519 point that gives a contributory shared secret.
pub fn validate_request_public_key(public_key: &[u8]) -> Result<EncapsulationKey> {
    if public_key.len() != PUBLIC_KEY_SIZE {
        return Err(Error::InvalidKeySize {
            expected: PUBLIC_KEY_SIZE,
            got: public_key.len(),
        });
    }
    let ek = EncapsulationKey::new_from_slice(public_key).map_err(|_| Error::InvalidPublicKey)?;

    // A low-order X25519 point makes every Diffie-Hellman output zero, whatever our scalar.
    let pk_x: [u8; 32] = public_key[ML_KEM_PK_SIZE..].try_into().unwrap();
    let probe = StaticSecret::from(*random_array::<32>()?);
    if !probe
        .diffie_hellman(&X25519PublicKey::from(pk_x))
        .was_contributory()
    {
        return Err(Error::NonContributory);
    }
    Ok(ek)
}

/// Encrypt a reply to a request's public key.
pub fn encrypt_reply(
    data: &[u8],
    public_key: &[u8],
    ctx: &ReplyContext,
    passphrase: Option<&str>,
) -> Result<PqcEncrypted> {
    let eseed = random_array::<ENCAPSULATION_RANDOMNESS_SIZE>()?;
    let nonce = random_array::<NONCE_SIZE>()?;
    let salt = random_array::<SALT_SIZE>()?;
    encrypt_reply_deterministic(data, public_key, ctx, &eseed, &nonce, &salt, passphrase)
}

/// Encrypt with caller-chosen randomness. Only for known-answer tests.
#[doc(hidden)]
pub fn encrypt_reply_deterministic(
    data: &[u8],
    public_key: &[u8],
    ctx: &ReplyContext,
    eseed: &[u8; ENCAPSULATION_RANDOMNESS_SIZE],
    nonce: &[u8; NONCE_SIZE],
    salt: &[u8; SALT_SIZE],
    passphrase: Option<&str>,
) -> Result<PqcEncrypted> {
    let ek = validate_request_public_key(public_key)?;
    let (ct, ss) = ek.encapsulate_deterministic(&Array::from(*eseed));
    let ss = Zeroizing::new(<[u8; 32]>::from(ss));

    let passphrase_key = passphrase
        .map(|p| derive_key_from_passphrase(p, salt))
        .transpose()?;
    let key = aead_key(&ss, passphrase_key.as_deref());
    let aad = reply_aad(ctx, passphrase.is_some())?;
    let ciphertext = aead_seal(&key, nonce, data, &aad)?;

    Ok(PqcEncrypted {
        v: FORMAT_V2,
        ciphertext: bytes_to_base64(&ciphertext),
        nonce: bytes_to_base64(nonce),
        kem_ciphertext: Some(bytes_to_base64(ct.as_slice())),
        ml_kem_ciphertext: None,
        ephemeral_x25519_public: None,
        algorithm: XWING_ALGORITHM.to_string(),
        salt: passphrase.map(|_| bytes_to_base64(salt)),
    })
}

/// The key a reply is decrypted with: an X-Wing seed, or a v1 key file's two private keys.
pub enum ReplyKey<'a> {
    XWing(&'a RequestKey),
    Legacy(&'a LegacyRequestKey),
}

/// Decrypt a reply. v1 replies need a v1 key; `ctx` only applies to v2.
pub fn decrypt_reply(
    encrypted: &PqcEncrypted,
    key: ReplyKey,
    ctx: &ReplyContext,
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    match (encrypted.v, key) {
        (FORMAT_V1, ReplyKey::Legacy(k)) => legacy::decrypt_reply_v1(encrypted, k, passphrase),
        (FORMAT_V2, ReplyKey::XWing(k)) => decrypt_reply_v2(encrypted, k, ctx, passphrase),
        (FORMAT_V1 | FORMAT_V2, _) => Err(Error::KeyMismatch),
        (v, _) => Err(Error::UnsupportedVersion(v)),
    }
}

fn decrypt_reply_v2(
    encrypted: &PqcEncrypted,
    key: &RequestKey,
    ctx: &ReplyContext,
    passphrase: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>> {
    if encrypted.algorithm != XWING_ALGORITHM {
        return Err(Error::InvalidCiphertext);
    }
    let ct_bytes = base64_to_bytes(
        encrypted
            .kem_ciphertext
            .as_deref()
            .ok_or(Error::InvalidCiphertext)?,
    )?;
    if ct_bytes.len() != CIPHERTEXT_SIZE {
        return Err(Error::InvalidCiphertext);
    }
    let ct = x_wing::Ciphertext::try_from(ct_bytes.as_slice())
        .map_err(|_| Error::InvalidCiphertext)?;
    let ss = key
        .decapsulation_key()
        .try_decapsulate(&ct)
        .map_err(|_| Error::NonContributory)?;
    let ss = Zeroizing::new(<[u8; 32]>::from(ss));

    let passphrase_key = match &encrypted.salt {
        None => None,
        Some(salt) => {
            let pass = passphrase.ok_or(Error::PassphraseRequired)?;
            Some(derive_key_from_passphrase(pass, &base64_to_bytes(salt)?)?)
        }
    };
    let key = aead_key(&ss, passphrase_key.as_deref());
    let aad = reply_aad(ctx, encrypted.salt.is_some())?;
    aead_open(&key, &encrypted.nonce, &encrypted.ciphertext, &aad)
}
