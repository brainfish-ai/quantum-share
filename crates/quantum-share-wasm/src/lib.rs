//! WebAssembly bindings for Quantum Share cryptography
//!
//! This crate exposes the Rust crypto library to JavaScript for browser use.

use quantum_share_core::*;
use wasm_bindgen::prelude::*;

#[wasm_bindgen(start)]
pub fn init() {
    console_error_panic_hook::set_once();
}

// === Classic Mode ===

#[wasm_bindgen]
pub struct ClassicEncryptResult {
    encrypted_json: String,
    key: Vec<u8>,
}

#[wasm_bindgen]
impl ClassicEncryptResult {
    #[wasm_bindgen(getter)]
    pub fn encrypted_json(&self) -> String {
        self.encrypted_json.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.key.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn key_base64(&self) -> String {
        bytes_to_base64(&self.key)
    }
}

#[wasm_bindgen]
pub fn encrypt_classic_string(
    text: &str,
    passphrase: Option<String>,
) -> Result<ClassicEncryptResult, JsValue> {
    let (encrypted, key) = encrypt_string_classic(text, None, passphrase.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let encrypted_json =
        serde_json::to_string(&encrypted).map_err(|e| JsValue::from_str(&e.to_string()))?;

    Ok(ClassicEncryptResult {
        encrypted_json,
        key: key.to_vec(),
    })
}

#[wasm_bindgen]
pub fn decrypt_classic_string(
    encrypted_json: &str,
    key_bytes: &[u8],
    passphrase: Option<String>,
) -> Result<String, JsValue> {
    let encrypted: ClassicEncrypted =
        serde_json::from_str(encrypted_json).map_err(|e| JsValue::from_str(&e.to_string()))?;

    let key: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| JsValue::from_str("Invalid key size"))?;

    decrypt_string_classic(&encrypted, &key, passphrase.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

// === PQC Mode ===

#[wasm_bindgen]
pub struct HybridKeypair {
    public_key_bytes: Vec<u8>,
    secret_key_bytes: Vec<u8>,
}

#[wasm_bindgen]
impl HybridKeypair {
    #[wasm_bindgen(getter)]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key_bytes.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn public_key_base64(&self) -> String {
        bytes_to_base64(&self.public_key_bytes)
    }

    #[wasm_bindgen(getter)]
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        self.secret_key_bytes.clone()
    }
}

#[wasm_bindgen]
pub fn generate_pqc_keypair() -> Result<HybridKeypair, JsValue> {
    let (public_key, secret_key) =
        generate_hybrid_keypair().map_err(|e| JsValue::from_str(&e.to_string()))?;

    // Serialize keys (this is simplified - in production you'd want proper serialization)
    let public_key_bytes = public_key.to_bytes();
    
    // For secret key, we need to serialize both parts
    let mut secret_key_bytes = Vec::new();
    secret_key_bytes.extend_from_slice(secret_key.x25519.as_bytes());
    secret_key_bytes.extend_from_slice(&secret_key.ml_kem.as_bytes());

    Ok(HybridKeypair {
        public_key_bytes,
        secret_key_bytes,
    })
}

#[wasm_bindgen]
pub fn encrypt_pqc_string(
    text: &str,
    recipient_public_key_bytes: &[u8],
    passphrase: Option<String>,
) -> Result<String, JsValue> {
    let public_key = HybridPublicKey::from_bytes(recipient_public_key_bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let encrypted = encrypt_string_pqc(text, &public_key, passphrase.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    serde_json::to_string(&encrypted).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn decrypt_pqc_string(
    encrypted_json: &str,
    secret_key_bytes: &[u8],
    passphrase: Option<String>,
) -> Result<String, JsValue> {
    let encrypted: PqcEncrypted =
        serde_json::from_str(encrypted_json).map_err(|e| JsValue::from_str(&e.to_string()))?;

    // Deserialize secret key
    if secret_key_bytes.len() < 32 {
        return Err(JsValue::from_str("Invalid secret key size"));
    }

    let x25519_bytes: [u8; 32] = secret_key_bytes[..32]
        .try_into()
        .map_err(|_| JsValue::from_str("Invalid X25519 key"))?;
    let x25519_secret = x25519_dalek::StaticSecret::from(x25519_bytes);

    let ml_kem_bytes = &secret_key_bytes[32..];
    let ml_kem_secret: ml_kem::DecapsulationKey<ml_kem::MlKem768> =
        ml_kem::DecapsulationKey::from_bytes(
            ml_kem_bytes
                .try_into()
                .map_err(|_| JsValue::from_str("Invalid ML-KEM key"))?,
        );

    let secret_key = HybridSecretKey {
        x25519: x25519_secret,
        ml_kem: ml_kem_secret,
    };

    decrypt_string_pqc(&encrypted, &secret_key, passphrase.as_deref())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

// === Utility Functions ===

#[wasm_bindgen]
pub fn generate_random_key() -> Result<Vec<u8>, JsValue> {
    generate_key()
        .map(|k| k.to_vec())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn generate_random_id() -> Result<String, JsValue> {
    generate_id().map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn bytes_to_base64_url(bytes: &[u8]) -> String {
    bytes_to_base64(bytes)
}

#[wasm_bindgen]
pub fn base64_url_to_bytes(s: &str) -> Result<Vec<u8>, JsValue> {
    base64_to_bytes(s).map_err(|e| JsValue::from_str(&e.to_string()))
}
