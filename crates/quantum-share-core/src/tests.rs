//! Comprehensive tests for quantum-share-core

use crate::*;

#[test]
fn test_classic_encrypt_decrypt() {
    let plaintext = "Hello, Quantum World!";
    let (encrypted, key) = encrypt_string_classic(plaintext, None, None).unwrap();
    let decrypted = decrypt_string_classic(&encrypted, &key, None).unwrap();
    assert_eq!(plaintext, decrypted);
}

#[test]
fn test_classic_with_passphrase() {
    let plaintext = "Secret message";
    let passphrase = "my-strong-passphrase";
    let (encrypted, key) = encrypt_string_classic(plaintext, None, Some(passphrase)).unwrap();
    let decrypted = decrypt_string_classic(&encrypted, &key, Some(passphrase)).unwrap();
    assert_eq!(plaintext, decrypted);
}

#[test]
fn test_classic_wrong_key_fails() {
    let plaintext = "Secret";
    let (encrypted, _) = encrypt_string_classic(plaintext, None, None).unwrap();
    let wrong_key = generate_key().unwrap();
    assert!(decrypt_string_classic(&encrypted, &wrong_key, None).is_err());
}

#[test]
fn test_classic_binary_data() {
    let data = vec![0u8, 1, 2, 3, 4, 255];
    let (encrypted, key) = encrypt_classic(&data, None, None).unwrap();
    let decrypted = decrypt_classic(&encrypted, &key, None).unwrap();
    assert_eq!(data.as_slice(), decrypted.as_slice());
}

#[test]
fn test_classic_unicode() {
    let plaintext = "🔐 Quantum encryption with émojis! 中文";
    let (encrypted, key) = encrypt_string_classic(plaintext, None, None).unwrap();
    let decrypted = decrypt_string_classic(&encrypted, &key, None).unwrap();
    assert_eq!(plaintext, decrypted);
}

#[test]
fn test_classic_deterministic_key() {
    let plaintext = "Test";
    let key = generate_key().unwrap();
    let (encrypted1, _) = encrypt_string_classic(plaintext, Some(&key), None).unwrap();
    let (encrypted2, _) = encrypt_string_classic(plaintext, Some(&key), None).unwrap();

    // Different nonces should produce different ciphertexts
    assert_ne!(encrypted1.ciphertext, encrypted2.ciphertext);
    assert_ne!(encrypted1.nonce, encrypted2.nonce);

    // Both should decrypt correctly
    let decrypted1 = decrypt_string_classic(&encrypted1, &key, None).unwrap();
    let decrypted2 = decrypt_string_classic(&encrypted2, &key, None).unwrap();
    assert_eq!(plaintext, decrypted1);
    assert_eq!(plaintext, decrypted2);
}

#[test]
fn test_pqc_encrypt_decrypt() {
    let plaintext = "PQC secured message";
    let (public_key, secret_key) = generate_hybrid_keypair().unwrap();

    let encrypted = encrypt_string_pqc(plaintext, &public_key, None).unwrap();
    let decrypted = decrypt_string_pqc(&encrypted, &secret_key, None).unwrap();

    assert_eq!(plaintext, decrypted);
}

#[test]
fn test_pqc_with_passphrase() {
    let plaintext = "PQC with passphrase";
    let passphrase = "quantum-safe";
    let (public_key, secret_key) = generate_hybrid_keypair().unwrap();

    let encrypted = encrypt_string_pqc(plaintext, &public_key, Some(passphrase)).unwrap();
    let decrypted = decrypt_string_pqc(&encrypted, &secret_key, Some(passphrase)).unwrap();

    assert_eq!(plaintext, decrypted);
}

#[test]
fn test_pqc_binary_data() {
    let data = vec![255u8; 1000];
    let (public_key, secret_key) = generate_hybrid_keypair().unwrap();

    let encrypted = encrypt_pqc(&data, &public_key, None).unwrap();
    let decrypted = decrypt_pqc(&encrypted, &secret_key, None).unwrap();

    assert_eq!(data.as_slice(), decrypted.as_slice());
}

#[test]
fn test_pqc_unicode() {
    let plaintext = "🛡️ Post-quantum security! 安全";
    let (public_key, secret_key) = generate_hybrid_keypair().unwrap();

    let encrypted = encrypt_string_pqc(plaintext, &public_key, None).unwrap();
    let decrypted = decrypt_string_pqc(&encrypted, &secret_key, None).unwrap();

    assert_eq!(plaintext, decrypted);
}

#[test]
fn test_hybrid_keypair_serialization() {
    let (public_key, _) = generate_hybrid_keypair().unwrap();
    let bytes = public_key.to_bytes();
    let decoded = HybridPublicKey::from_bytes(&bytes).unwrap();

    assert_eq!(public_key.to_bytes(), decoded.to_bytes());
}

#[test]
fn test_utils_generate_id() {
    let id1 = generate_id().unwrap();
    let id2 = generate_id().unwrap();
    assert_ne!(id1, id2);
    assert!(!id1.is_empty());
}

#[test]
fn test_utils_base64_roundtrip() {
    let data = b"test data";
    let encoded = bytes_to_base64(data);
    let decoded = base64_to_bytes(&encoded).unwrap();
    assert_eq!(data, decoded.as_slice());
}

#[test]
fn test_passphrase_derivation() {
    let passphrase = "my-passphrase";
    let salt = generate_random_bytes(16).unwrap();

    let key1 = derive_key_from_passphrase(passphrase, &salt).unwrap();
    let key2 = derive_key_from_passphrase(passphrase, &salt).unwrap();

    // Same passphrase and salt should produce same key
    assert_eq!(key1, key2);
}

#[test]
fn test_serialization_classic() {
    let plaintext = "Test serialization";
    let (encrypted, _) = encrypt_string_classic(plaintext, None, None).unwrap();

    let json = serde_json::to_string(&encrypted).unwrap();
    let deserialized: ClassicEncrypted = serde_json::from_str(&json).unwrap();

    assert_eq!(encrypted.ciphertext, deserialized.ciphertext);
    assert_eq!(encrypted.nonce, deserialized.nonce);
}

#[test]
fn test_serialization_pqc() {
    let plaintext = "Test PQC serialization";
    let (public_key, _) = generate_hybrid_keypair().unwrap();
    let encrypted = encrypt_string_pqc(plaintext, &public_key, None).unwrap();

    let json = serde_json::to_string(&encrypted).unwrap();
    let deserialized: PqcEncrypted = serde_json::from_str(&json).unwrap();

    assert_eq!(encrypted.ciphertext, deserialized.ciphertext);
    assert_eq!(encrypted.ml_kem_ciphertext, deserialized.ml_kem_ciphertext);
}

#[test]
fn test_public_key_fingerprint() {
    // SHA3-256("") = a7ffc6f8bf1ed766...
    assert_eq!(public_key_fingerprint(b""), "a7ffc6f8bf1ed766");

    let (a, _) = generate_hybrid_keypair().unwrap();
    let (b, _) = generate_hybrid_keypair().unwrap();
    let fa = public_key_fingerprint(&a.to_bytes());
    assert_eq!(fa.len(), 16);
    assert_eq!(fa, public_key_fingerprint(&a.to_bytes()));
    assert_ne!(fa, public_key_fingerprint(&b.to_bytes()));
}

#[test]
fn test_encrypted_data_variant_detection() {
    let (pk, _) = generate_hybrid_keypair().unwrap();
    let pqc_json = serde_json::to_string(&encrypt_string_pqc("x", &pk, None).unwrap()).unwrap();
    assert!(matches!(
        serde_json::from_str::<EncryptedData>(&pqc_json).unwrap(),
        EncryptedData::Pqc(_)
    ));

    let (classic, _) = encrypt_string_classic("x", None, None).unwrap();
    let classic_json = serde_json::to_string(&classic).unwrap();
    assert!(matches!(
        serde_json::from_str::<EncryptedData>(&classic_json).unwrap(),
        EncryptedData::Classic(_)
    ));
}
