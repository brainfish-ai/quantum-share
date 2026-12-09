use crate::*;

const ID: &str = "Zm9yLXRlc3RzLW9ubHkhIQ";

fn ctx() -> SecretContext<'static> {
    SecretContext {
        id: ID,
        ttl_seconds: 3600,
        one_time: true,
        is_file: false,
    }
}

fn reply_ctx() -> ReplyContext<'static> {
    ReplyContext {
        request_id: ID,
        is_file: false,
    }
}

#[test]
fn secret_round_trips() {
    let sealed = encrypt_secret("Hello, Quantum World! 🔐 中文".as_bytes(), &ctx(), None).unwrap();
    assert_eq!(sealed.encrypted.v, FORMAT_V2);
    assert!(sealed.encrypted.salt.is_none());
    let text = decrypt_secret_string(&sealed.encrypted, &sealed.link_key, &ctx(), None).unwrap();
    assert_eq!(text, "Hello, Quantum World! 🔐 中文");
    assert_eq!(sealed.retrieval_token, retrieval_token(&sealed.link_key));
    assert!(token_matches(
        &sealed.retrieval_token,
        &sealed.retrieval_token_hash
    ));
}

#[test]
fn secret_with_passphrase() {
    let sealed = encrypt_secret(b"Secret", &ctx(), Some("my-strong-passphrase")).unwrap();
    assert!(sealed.encrypted.salt.is_some());
    let opened = decrypt_secret(
        &sealed.encrypted,
        &sealed.link_key,
        &ctx(),
        Some("my-strong-passphrase"),
    )
    .unwrap();
    assert_eq!(opened.as_slice(), b"Secret");
    assert!(matches!(
        decrypt_secret(&sealed.encrypted, &sealed.link_key, &ctx(), None),
        Err(Error::PassphraseRequired)
    ));
    assert!(decrypt_secret(&sealed.encrypted, &sealed.link_key, &ctx(), Some("wrong")).is_err());
}

#[test]
fn secret_rejects_wrong_key() {
    let sealed = encrypt_secret(b"Secret", &ctx(), None).unwrap();
    let wrong = generate_key().unwrap();
    assert!(decrypt_secret(&sealed.encrypted, &wrong, &ctx(), None).is_err());
}

#[test]
fn secret_metadata_is_authenticated() {
    let sealed = encrypt_secret(b"bound", &ctx(), None).unwrap();
    let other_id = "b3RoZXItaWQtZm9yLXRlcw";
    let tampered = [
        SecretContext {
            id: other_id,
            ..ctx()
        },
        SecretContext {
            ttl_seconds: 7 * 86_400,
            ..ctx()
        },
        SecretContext {
            one_time: false,
            ..ctx()
        },
        SecretContext {
            is_file: true,
            ..ctx()
        },
    ];
    for c in tampered {
        assert!(
            decrypt_secret(&sealed.encrypted, &sealed.link_key, &c, None).is_err(),
            "{c:?} should not decrypt"
        );
    }

    // Removing the passphrase salt changes the associated data too.
    let sealed = encrypt_secret(b"bound", &ctx(), Some("pass")).unwrap();
    let mut stripped = sealed.encrypted.clone();
    stripped.salt = None;
    assert!(decrypt_secret(&stripped, &sealed.link_key, &ctx(), None).is_err());
}

#[test]
fn nonces_are_fresh() {
    let a = encrypt_secret(b"Test", &ctx(), None).unwrap();
    let b = encrypt_secret(b"Test", &ctx(), None).unwrap();
    assert_ne!(a.encrypted.nonce, b.encrypted.nonce);
    assert_ne!(a.link_key.as_ref(), b.link_key.as_ref());
}

#[test]
fn unknown_versions_are_refused() {
    let mut sealed = encrypt_secret(b"x", &ctx(), None).unwrap();
    sealed.encrypted.v = 3;
    assert!(matches!(
        decrypt_secret(&sealed.encrypted, &sealed.link_key, &ctx(), None),
        Err(Error::UnsupportedVersion(3))
    ));
}

#[test]
fn reply_round_trips() {
    let key = RequestKey::generate().unwrap();
    let pk = key.public_key();
    assert_eq!(pk.len(), PUBLIC_KEY_SIZE);
    let data = vec![255u8; 1000];
    let env = encrypt_reply(&data, &pk, &reply_ctx(), None).unwrap();
    assert_eq!(env.v, FORMAT_V2);
    assert_eq!(env.algorithm, XWING_ALGORITHM);
    let opened = decrypt_reply(&env, ReplyKey::XWing(&key), &reply_ctx(), None).unwrap();
    assert_eq!(opened.as_slice(), data.as_slice());
}

#[test]
fn reply_with_passphrase_and_binding() {
    let key = RequestKey::generate().unwrap();
    let env = encrypt_reply(b"pw", &key.public_key(), &reply_ctx(), Some("quantum-safe")).unwrap();
    let opened = decrypt_reply(
        &env,
        ReplyKey::XWing(&key),
        &reply_ctx(),
        Some("quantum-safe"),
    )
    .unwrap();
    assert_eq!(opened.as_slice(), b"pw");
    assert!(decrypt_reply(&env, ReplyKey::XWing(&key), &reply_ctx(), None).is_err());

    let moved = ReplyContext {
        request_id: "b3RoZXItaWQtZm9yLXRlcw",
        is_file: false,
    };
    assert!(decrypt_reply(&env, ReplyKey::XWing(&key), &moved, Some("quantum-safe")).is_err());
    let as_file = ReplyContext {
        is_file: true,
        ..reply_ctx()
    };
    assert!(decrypt_reply(&env, ReplyKey::XWing(&key), &as_file, Some("quantum-safe")).is_err());
}

#[test]
fn reply_needs_the_right_key() {
    let key = RequestKey::generate().unwrap();
    let other = RequestKey::generate().unwrap();
    let env = encrypt_reply(b"x", &key.public_key(), &reply_ctx(), None).unwrap();
    assert!(decrypt_reply(&env, ReplyKey::XWing(&other), &reply_ctx(), None).is_err());

    let legacy = LegacyRequestKey {
        ml_kem_seed: zeroize::Zeroizing::new([1u8; 64]),
        x25519_secret: zeroize::Zeroizing::new([2u8; 32]),
    };
    assert!(matches!(
        decrypt_reply(&env, ReplyKey::Legacy(&legacy), &reply_ctx(), None),
        Err(Error::KeyMismatch)
    ));
}

#[test]
fn low_order_x25519_keys_are_refused() {
    let mut pk = RequestKey::generate().unwrap().public_key();
    let n = pk.len();
    pk[n - 32..].fill(0);
    assert!(matches!(
        validate_request_public_key(&pk),
        Err(Error::NonContributory)
    ));
    assert!(encrypt_reply(b"x", &pk, &reply_ctx(), None).is_err());

    // A bad ML-KEM key (coefficient >= q) fails the FIPS 203 modulus check.
    let mut pk = RequestKey::generate().unwrap().public_key();
    pk[0] = 0xff;
    pk[1] = 0xff;
    assert!(validate_request_public_key(&pk).is_err());
    assert!(validate_request_public_key(&pk[..100]).is_err());
}

#[test]
fn zero_x25519_ciphertext_is_refused_on_decapsulation() {
    let key = RequestKey::generate().unwrap();
    let mut env = encrypt_reply(b"x", &key.public_key(), &reply_ctx(), None).unwrap();
    let mut ct = base64_to_bytes(env.kem_ciphertext.as_ref().unwrap()).unwrap();
    let n = ct.len();
    ct[n - 32..].fill(0);
    env.kem_ciphertext = Some(bytes_to_base64(&ct));
    assert!(matches!(
        decrypt_reply(&env, ReplyKey::XWing(&key), &reply_ctx(), None),
        Err(Error::NonContributory)
    ));
}

#[test]
fn request_key_is_deterministic_from_seed() {
    let key = RequestKey::generate().unwrap();
    let again = RequestKey::from_base64(&bytes_to_base64(key.seed())).unwrap();
    assert_eq!(key.public_key(), again.public_key());
    assert_eq!(key.collect_token(), again.collect_token());
    assert_ne!(
        fingerprint(&key.public_key()),
        fingerprint(&RequestKey::generate().unwrap().public_key())
    );
}

#[test]
fn envelopes_are_tagged_by_mode() {
    let sealed = encrypt_secret(b"x", &ctx(), None).unwrap();
    let json = serde_json::to_value(EncryptedData::Classic(sealed.encrypted)).unwrap();
    assert_eq!(json["mode"], "classic");
    assert_eq!(json["v"], 2);
    assert!(matches!(
        serde_json::from_value::<EncryptedData>(json).unwrap(),
        EncryptedData::Classic(_)
    ));

    let key = RequestKey::generate().unwrap();
    let env = encrypt_reply(b"x", &key.public_key(), &reply_ctx(), None).unwrap();
    let json = serde_json::to_value(EncryptedData::Pqc(env)).unwrap();
    assert_eq!(json["mode"], "pqc");
    let back: EncryptedData = serde_json::from_value(json).unwrap();
    assert_eq!(back.version(), FORMAT_V2);
    assert!(!back.has_passphrase());
}

#[test]
fn passphrase_derivation_is_stable() {
    let salt = generate_random_bytes(16).unwrap();
    let a = derive_key_from_passphrase("my-passphrase", &salt).unwrap();
    let b = derive_key_from_passphrase("my-passphrase", &salt).unwrap();
    assert_eq!(a.as_ref(), b.as_ref());
}

#[test]
fn ids_are_random_and_valid() {
    let a = generate_id().unwrap();
    assert_ne!(a, generate_id().unwrap());
    validate_id(&a).unwrap();
}
