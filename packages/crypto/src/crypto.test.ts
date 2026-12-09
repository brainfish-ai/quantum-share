import { describe, it, expect } from 'vitest';
import {
  encryptClassic,
  decryptClassic,
  encryptString,
  decryptString,
} from './classic.js';
import { generateKey, bytesToString } from './utils.js';

describe('Classic Mode Encryption', () => {
  it('should encrypt and decrypt text successfully', async () => {
    const plaintext = 'Hello, Quantum World!';
    const key = generateKey(32);

    const { encrypted } = await encryptString(plaintext, key);
    const decrypted = await decryptString(encrypted, key);

    expect(decrypted).toBe(plaintext);
  });

  it('should encrypt and decrypt binary data', async () => {
    const data = new Uint8Array([1, 2, 3, 4, 5]);
    const key = generateKey(32);

    const { encrypted } = await encryptClassic(data, key);
    const decrypted = await decryptClassic(encrypted, key);

    expect(decrypted).toEqual(data);
  });

  it('should generate random key if not provided', async () => {
    const plaintext = 'Test secret';
    const { encrypted, key } = await encryptString(plaintext);

    expect(key).toHaveLength(32);

    const decrypted = await decryptString(encrypted, key);
    expect(decrypted).toBe(plaintext);
  });

  it('should fail with wrong key', async () => {
    const plaintext = 'Secret message';
    const { encrypted, key } = await encryptString(plaintext);
    const wrongKey = generateKey(32);

    await expect(decryptString(encrypted, wrongKey)).rejects.toThrow();
  });

  it('should handle empty strings', async () => {
    const plaintext = '';
    const { encrypted, key } = await encryptString(plaintext);
    const decrypted = await decryptString(encrypted, key);

    expect(decrypted).toBe(plaintext);
  });

  it('should handle unicode text', async () => {
    const plaintext = '🔐 Quantum encryption with émojis! 中文';
    const { encrypted, key } = await encryptString(plaintext);
    const decrypted = await decryptString(encrypted, key);

    expect(decrypted).toBe(plaintext);
  });

  it('should produce different ciphertexts for same plaintext', async () => {
    const plaintext = 'Same message';
    const key = generateKey(32);

    const { encrypted: encrypted1 } = await encryptString(plaintext, key);
    const { encrypted: encrypted2 } = await encryptString(plaintext, key);

    // Different nonces should produce different ciphertexts
    expect(encrypted1.ciphertext).not.toBe(encrypted2.ciphertext);
    expect(encrypted1.nonce).not.toBe(encrypted2.nonce);

    // Both should decrypt correctly
    const decrypted1 = await decryptString(encrypted1, key);
    const decrypted2 = await decryptString(encrypted2, key);
    expect(decrypted1).toBe(plaintext);
    expect(decrypted2).toBe(plaintext);
  });
});
