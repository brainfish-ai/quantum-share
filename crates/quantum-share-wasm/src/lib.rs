//! WebAssembly bindings for Quantum Share cryptography
//!
//! This crate exposes the quantum-share-core functionality to JavaScript/TypeScript
//! via WebAssembly, allowing client-side encryption and decryption in the browser.

use quantum_share_core::{classic, pqc, types, utils};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Initialize WASM module
#[wasm_bindgen(start)]
pub fn init() {
    // Note: console_error_panic_hook can be enabled as an optional feature for better browser debugging
}

/// Classic mode encryption result
#[wasm_bindgen]
#[derive(Serialize, Deserialize)]
pub struct ClassicEncryptResult {
    encrypted: String,
    key: String,
}

#[wasm_bindgen]
impl ClassicEncryptResult {
    #[wasm_bindgen(getter)]
    pub fn encrypted(&self) -> String {
        self.encrypted.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn key(&self) -> String {
        self.key.clone()
    }
}

/// Encrypt data in classic mode
#[wasm_bindgen(js_name = encryptClassic)]
pub fn encrypt_classic_js(
    data: &[u8],
    key: Option<String>,
    passphrase: Option<String>,
) -> Result<JsValue, JsValue> {
    let key_array = key
        .as_ref()
        .map(|k| {
            let bytes = utils::base64_to_bytes(k)
                .map_err(|e| JsValue::from_str(&format!("Invalid key: {}", e)))?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| JsValue::from_str("Invalid key length (expected 32 bytes)"))?;
            Ok::<[u8; 32], JsValue>(arr)
        })
        .transpose()?;

    let (encrypted, encryption_key) =
        classic::encrypt_classic(data, key_array.as_ref(), passphrase.as_deref())
            .map_err(|e| JsValue::from_str(&format!("Encryption failed: {}", e)))?;

    let encrypted_json = serde_json::to_string(&encrypted)
        .map_err(|e| JsValue::from_str(&format!("Serialization failed: {}", e)))?;

    let key_b64 = utils::bytes_to_base64(&encryption_key);

    let result = ClassicEncryptResult {
        encrypted: encrypted_json,
        key: key_b64,
    };

    serde_wasm_bindgen::to_value(&result)
        .map_err(|e| JsValue::from_str(&format!("Failed to convert result: {}", e)))
}

/// Decrypt data in classic mode
#[wasm_bindgen(js_name = decryptClassic)]
pub fn decrypt_classic_js(
    encrypted_json: &str,
    key: &str,
    passphrase: Option<String>,
) -> Result<Vec<u8>, JsValue> {
    let encrypted: types::ClassicEncrypted = serde_json::from_str(encrypted_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid encrypted data: {}", e)))?;

    let key_bytes = utils::base64_to_bytes(key)
        .map_err(|e| JsValue::from_str(&format!("Invalid key: {}", e)))?;

    let key_array: [u8; 32] = key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| JsValue::from_str("Invalid key length (expected 32 bytes)"))?;

    let decrypted = classic::decrypt_classic(&encrypted, &key_array, passphrase.as_deref())
        .map_err(|e| JsValue::from_str(&format!("Decryption failed: {}", e)))?;

    Ok(decrypted.to_vec())
}

/// Generate a hybrid keypair for PQC mode
#[wasm_bindgen(js_name = generateHybridKeypair)]
pub fn generate_hybrid_keypair_wasm() -> Result<JsValue, JsValue> {
    let (public_key, secret_key) = pqc::generate_hybrid_keypair()
        .map_err(|e| JsValue::from_str(&format!("Keygen failed: {}", e)))?;

    let result = serde_json::json!({
        "publicKey": utils::bytes_to_base64(&public_key.to_bytes()),
        "secretKey": utils::bytes_to_base64(&secret_key.ml_kem_seed),
        "x25519Secret": utils::bytes_to_base64(secret_key.x25519.to_bytes().as_ref()),
    });

    serde_wasm_bindgen::to_value(&result)
        .map_err(|e| JsValue::from_str(&format!("Failed to convert result: {}", e)))
}

/// Encrypt data in PQC mode
#[wasm_bindgen(js_name = encryptPqc)]
pub fn encrypt_pqc_wasm(
    data: &[u8],
    public_key_b64: &str,
    passphrase: Option<String>,
) -> Result<String, JsValue> {
    let public_key_bytes = utils::base64_to_bytes(public_key_b64)
        .map_err(|e| JsValue::from_str(&format!("Invalid public key: {}", e)))?;

    let public_key = pqc::HybridPublicKey::from_bytes(&public_key_bytes)
        .map_err(|e| JsValue::from_str(&format!("Invalid public key format: {}", e)))?;

    let encrypted = pqc::encrypt_pqc(data, &public_key, passphrase.as_deref())
        .map_err(|e| JsValue::from_str(&format!("Encryption failed: {}", e)))?;

    serde_json::to_string(&encrypted)
        .map_err(|e| JsValue::from_str(&format!("Serialization failed: {}", e)))
}

/// Decrypt data in PQC mode
#[wasm_bindgen(js_name = decryptPqc)]
pub fn decrypt_pqc_wasm(
    encrypted_json: &str,
    ml_kem_seed_b64: &str,
    x25519_secret_b64: &str,
    passphrase: Option<String>,
) -> Result<Vec<u8>, JsValue> {
    let encrypted: types::PqcEncrypted = serde_json::from_str(encrypted_json)
        .map_err(|e| JsValue::from_str(&format!("Invalid encrypted data: {}", e)))?;

    let ml_kem_seed_bytes = utils::base64_to_bytes(ml_kem_seed_b64)
        .map_err(|e| JsValue::from_str(&format!("Invalid ML-KEM seed: {}", e)))?;

    let x25519_secret_bytes = utils::base64_to_bytes(x25519_secret_b64)
        .map_err(|e| JsValue::from_str(&format!("Invalid X25519 secret: {}", e)))?;

    let ml_kem_seed: [u8; 64] = ml_kem_seed_bytes
        .as_slice()
        .try_into()
        .map_err(|_| JsValue::from_str("Invalid ML-KEM seed length"))?;

    let x25519_secret_array: [u8; 32] = x25519_secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| JsValue::from_str("Invalid X25519 secret length"))?;

    use x25519_dalek::StaticSecret;
    let secret_key = pqc::HybridSecretKey {
        x25519: StaticSecret::from(x25519_secret_array),
        ml_kem_seed,
    };

    let decrypted = pqc::decrypt_pqc(&encrypted, &secret_key, passphrase.as_deref())
        .map_err(|e| JsValue::from_str(&format!("Decryption failed: {}", e)))?;

    Ok(decrypted.to_vec())
}

/// Short fingerprint of a base64url hybrid public key (16 hex digits)
#[wasm_bindgen(js_name = publicKeyFingerprint)]
pub fn public_key_fingerprint_wasm(public_key_b64: &str) -> Result<String, JsValue> {
    let bytes = utils::base64_to_bytes(public_key_b64)
        .map_err(|e| JsValue::from_str(&format!("Invalid public key: {}", e)))?;
    Ok(utils::public_key_fingerprint(&bytes))
}

/// Generate a random ID
#[wasm_bindgen(js_name = generateId)]
pub fn generate_id_wasm() -> Result<String, JsValue> {
    utils::generate_id().map_err(|e| JsValue::from_str(&format!("ID generation failed: {}", e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    #[wasm_bindgen_test]
    fn test_classic_roundtrip() {
        let data = b"Hello, WASM!";
        let _result = encrypt_classic_js(data, None, None).unwrap();
        // Full test would need deserialization and decryption
    }

    #[wasm_bindgen_test]
    fn test_pqc_roundtrip() {
        let _keypair = generate_hybrid_keypair_wasm().unwrap();
        // Full test would need key extraction and encryption roundtrip
    }
}
