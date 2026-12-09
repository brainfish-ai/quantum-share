/**
 * Encryption mode types
 */
export type EncryptionMode = 'classic' | 'pqc';

/**
 * Classic mode encrypted data (symmetric encryption with key in URL fragment)
 */
export interface ClassicEncrypted {
  mode: 'classic';
  ciphertext: string; // base64
  nonce: string; // base64
  algorithm: 'xchacha20-poly1305';
}

/**
 * PQC mode encrypted data (ML-KEM-768 hybrid encryption)
 */
export interface PQCEncrypted {
  mode: 'pqc';
  ciphertext: string; // base64
  nonce: string; // base64
  mlKemCiphertext: string; // base64 - ML-KEM-768 encapsulated key
  algorithm: 'hybrid-x25519-mlkem768';
}

/**
 * Union type for encrypted data
 */
export type EncryptedData = ClassicEncrypted | PQCEncrypted;

/**
 * ML-KEM-768 keypair
 */
export interface MLKEMKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/**
 * Recipient request for PQC mode
 */
export interface RecipientRequest {
  requestId: string;
  publicKey: string; // base64 encoded ML-KEM-768 public key
  createdAt: number;
  expiresAt: number;
}

/**
 * Secret metadata
 */
export interface SecretMetadata {
  id: string;
  mode: EncryptionMode;
  hasPassphrase: boolean;
  expiresAt: number;
  oneTime: boolean;
  isFile: boolean;
  fileName?: string;
  fileSize?: number;
  createdAt: number;
}
