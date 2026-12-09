// WASM crypto wrapper
let wasmModule: any = null;

export async function initCrypto() {
  if (!wasmModule) {
    // @ts-ignore - WASM module loaded via script tag
    wasmModule = await import('../wasm/quantum_share_wasm.js');
    await wasmModule.default();
  }
  return wasmModule;
}

export interface ClassicEncryptResult {
  encrypted: string;
  key: string;
}

export interface HybridKeypair {
  publicKey: string;
  secretKey: string;
  x25519Secret: string;
}

export async function encryptClassic(
  data: Uint8Array,
  key?: string,
  passphrase?: string
): Promise<ClassicEncryptResult> {
  const wasm = await initCrypto();
  return wasm.encryptClassic(data, key, passphrase);
}

export async function decryptClassic(
  encrypted: string,
  key: string,
  passphrase?: string
): Promise<Uint8Array> {
  const wasm = await initCrypto();
  return wasm.decryptClassic(encrypted, key, passphrase);
}

export async function generateHybridKeypair(): Promise<HybridKeypair> {
  const wasm = await initCrypto();
  return wasm.generateHybridKeypair();
}

export async function encryptPqc(
  data: Uint8Array,
  publicKey: string,
  passphrase?: string
): Promise<string> {
  const wasm = await initCrypto();
  return wasm.encryptPqc(data, publicKey, passphrase);
}

export async function decryptPqc(
  encrypted: string,
  mlKemSeed: string,
  x25519Secret: string,
  passphrase?: string
): Promise<Uint8Array> {
  const wasm = await initCrypto();
  return wasm.decryptPqc(encrypted, mlKemSeed, x25519Secret, passphrase);
}

export async function generateId(): Promise<string> {
  const wasm = await initCrypto();
  return wasm.generateId();
}
