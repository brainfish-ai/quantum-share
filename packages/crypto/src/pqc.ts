/**
 * Post-Quantum Cryptography mode
 * Uses hybrid X25519 + ML-KEM-768 (Kyber) for key encapsulation
 * Then XChaCha20-Poly1305 for data encryption
 * 
 * This provides security against both classical and quantum adversaries:
 * - ML-KEM-768 (NIST FIPS 203) for quantum resistance
 * - X25519 for classical security and performance
 * - Hybrid construction: even if ML-KEM is broken, X25519 provides fallback
 */

import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { randomBytes } from '@noble/hashes/utils';
import { x25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import {
  generateMlKem768KeyPair,
  createMlKem768Encapsulator,
  createMlKem768Decapsulator,
} from 'mlkem';
import {
  bytesToBase64,
  base64ToBytes,
  stringToBytes,
  bytesToString,
  deriveKey,
} from './utils.js';
import type { PQCEncrypted, MLKEMKeyPair } from './types.js';

const NONCE_LENGTH = 24;

/**
 * Generate ML-KEM-768 keypair
 */
export async function generateMLKEMKeyPair(): Promise<MLKEMKeyPair> {
  const [publicKey, secretKey] = await generateMlKem768KeyPair();
  return {
    publicKey,
    secretKey,
  };
}

/**
 * Generate hybrid keypair (X25519 + ML-KEM-768)
 */
export async function generateHybridKeyPair(): Promise<{
  x25519Private: Uint8Array;
  x25519Public: Uint8Array;
  mlkem: MLKEMKeyPair;
}> {
  // Generate X25519 keypair
  const x25519Private = randomBytes(32);
  const x25519Public = x25519.getPublicKey(x25519Private);

  // Generate ML-KEM keypair
  const mlkem = await generateMLKEMKeyPair();

  return { x25519Private, x25519Public, mlkem };
}

/**
 * Encrypt data in PQC mode (hybrid X25519 + ML-KEM-768)
 */
export async function encryptPQC(
  data: string | Uint8Array,
  recipientPublicKey: Uint8Array,
  passphrase?: string
): Promise<PQCEncrypted> {
  // Split recipient public key (assumes concatenated X25519 || ML-KEM)
  // X25519 public key is 32 bytes, ML-KEM-768 public key is 1184 bytes
  const x25519PubKey = recipientPublicKey.slice(0, 32);
  const mlkemPubKey = recipientPublicKey.slice(32);

  // Generate ephemeral X25519 keypair
  const ephemeralPrivate = randomBytes(32);
  const ephemeralPublic = x25519.getPublicKey(ephemeralPrivate);

  // X25519 key exchange
  const x25519Secret = x25519.getSharedSecret(ephemeralPrivate, x25519PubKey);

  // ML-KEM-768 encapsulation
  const encapsulator = await createMlKem768Encapsulator(mlkemPubKey);
  const [mlkemCiphertext, mlkemSecret] = await encapsulator.encap();

  // Combine secrets (hybrid construction)
  // Use KDF to derive final key from both secrets
  const combinedSecret = new Uint8Array(x25519Secret.length + mlkemSecret.length);
  combinedSecret.set(x25519Secret);
  combinedSecret.set(mlkemSecret, x25519Secret.length);
  let encryptionKey = sha256(combinedSecret);

  // Apply passphrase if provided
  if (passphrase) {
    const salt = randomBytes(16);
    const passphraseKey = await deriveKey(passphrase, salt);
    const finalKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      finalKey[i] = encryptionKey[i] ^ passphraseKey[i];
    }
    encryptionKey = finalKey;
  }

  // Convert data to bytes
  const plaintext = typeof data === 'string' ? stringToBytes(data) : data;

  // Generate nonce
  const nonce = randomBytes(NONCE_LENGTH);

  // Encrypt with XChaCha20-Poly1305
  const cipher = xchacha20poly1305(encryptionKey, nonce);
  const ciphertext = cipher.encrypt(plaintext);

  return {
    mode: 'pqc',
    ciphertext: bytesToBase64(ciphertext),
    nonce: bytesToBase64(nonce),
    mlKemCiphertext: bytesToBase64(mlkemCiphertext),
    algorithm: 'hybrid-x25519-mlkem768',
  };
}

/**
 * Decrypt data in PQC mode
 */
export async function decryptPQC(
  encrypted: PQCEncrypted,
  x25519Private: Uint8Array,
  mlkemSecretKey: Uint8Array,
  ephemeralX25519Public: Uint8Array,
  passphrase?: string
): Promise<Uint8Array> {
  // X25519 key exchange
  const x25519Secret = x25519.getSharedSecret(x25519Private, ephemeralX25519Public);

  // ML-KEM-768 decapsulation
  const mlkemCiphertext = base64ToBytes(encrypted.mlKemCiphertext);
  const decapsulator = await createMlKem768Decapsulator(mlkemSecretKey);
  const mlkemSecret = await decapsulator.decap(mlkemCiphertext);

  // Combine secrets
  const combinedSecret = new Uint8Array(x25519Secret.length + mlkemSecret.length);
  combinedSecret.set(x25519Secret);
  combinedSecret.set(mlkemSecret, x25519Secret.length);
  let encryptionKey = sha256(combinedSecret);

  // Apply passphrase if provided
  if (passphrase) {
    const salt = randomBytes(16);
    const passphraseKey = await deriveKey(passphrase, salt);
    const finalKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      finalKey[i] = encryptionKey[i] ^ passphraseKey[i];
    }
    encryptionKey = finalKey;
  }

  const ciphertext = base64ToBytes(encrypted.ciphertext);
  const nonce = base64ToBytes(encrypted.nonce);

  const cipher = xchacha20poly1305(encryptionKey, nonce);
  return cipher.decrypt(ciphertext);
}

/**
 * Encrypt string in PQC mode
 */
export async function encryptStringPQC(
  text: string,
  recipientPublicKey: Uint8Array,
  passphrase?: string
): Promise<PQCEncrypted> {
  return encryptPQC(text, recipientPublicKey, passphrase);
}

/**
 * Decrypt to string in PQC mode
 */
export async function decryptStringPQC(
  encrypted: PQCEncrypted,
  x25519Private: Uint8Array,
  mlkemSecretKey: Uint8Array,
  ephemeralX25519Public: Uint8Array,
  passphrase?: string
): Promise<string> {
  const decrypted = await decryptPQC(
    encrypted,
    x25519Private,
    mlkemSecretKey,
    ephemeralX25519Public,
    passphrase
  );
  return bytesToString(decrypted);
}
