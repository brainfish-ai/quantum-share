/**
 * Classic mode: Symmetric encryption with key in URL fragment
 * Uses XChaCha20-Poly1305 for authenticated encryption
 * Key is 256-bit, never sent to server, stays in URL fragment
 * 
 * This provides post-quantum security against passive adversaries
 * (Grover's algorithm only provides quadratic speedup, so 256-bit keys remain secure)
 */

import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { randomBytes } from '@noble/hashes/utils';
import {
  bytesToBase64,
  base64ToBytes,
  stringToBytes,
  bytesToString,
  deriveKey,
  generateKey,
} from './utils.js';
import type { ClassicEncrypted } from './types.js';

const NONCE_LENGTH = 24; // XChaCha20 uses 192-bit nonces

/**
 * Encrypt data in classic mode (symmetric key)
 */
export async function encryptClassic(
  data: string | Uint8Array,
  key?: Uint8Array,
  passphrase?: string
): Promise<{ encrypted: ClassicEncrypted; key: Uint8Array }> {
  // Generate key if not provided
  const encryptionKey = key || generateKey(32);

  // Apply passphrase if provided
  let finalKey = encryptionKey;
  if (passphrase) {
    const salt = randomBytes(16);
    const passphraseKey = await deriveKey(passphrase, salt);
    // XOR the passphrase-derived key with the main key
    finalKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      finalKey[i] = encryptionKey[i] ^ passphraseKey[i];
    }
  }

  // Convert data to bytes if string
  const plaintext = typeof data === 'string' ? stringToBytes(data) : data;

  // Generate nonce
  const nonce = randomBytes(NONCE_LENGTH);

  // Encrypt
  const cipher = xchacha20poly1305(finalKey, nonce);
  const ciphertext = cipher.encrypt(plaintext);

  return {
    encrypted: {
      mode: 'classic',
      ciphertext: bytesToBase64(ciphertext),
      nonce: bytesToBase64(nonce),
      algorithm: 'xchacha20-poly1305',
    },
    key: encryptionKey,
  };
}

/**
 * Decrypt data in classic mode
 */
export async function decryptClassic(
  encrypted: ClassicEncrypted,
  key: Uint8Array,
  passphrase?: string
): Promise<Uint8Array> {
  // Apply passphrase if provided
  let finalKey = key;
  if (passphrase) {
    const salt = randomBytes(16);
    const passphraseKey = await deriveKey(passphrase, salt);
    finalKey = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      finalKey[i] = key[i] ^ passphraseKey[i];
    }
  }

  const ciphertext = base64ToBytes(encrypted.ciphertext);
  const nonce = base64ToBytes(encrypted.nonce);

  const cipher = xchacha20poly1305(finalKey, nonce);
  return cipher.decrypt(ciphertext);
}

/**
 * Encrypt a string in classic mode
 */
export async function encryptString(
  text: string,
  key?: Uint8Array,
  passphrase?: string
): Promise<{ encrypted: ClassicEncrypted; key: Uint8Array }> {
  return encryptClassic(text, key, passphrase);
}

/**
 * Decrypt to string in classic mode
 */
export async function decryptString(
  encrypted: ClassicEncrypted,
  key: Uint8Array,
  passphrase?: string
): Promise<string> {
  const decrypted = await decryptClassic(encrypted, key, passphrase);
  return bytesToString(decrypted);
}
