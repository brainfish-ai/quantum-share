/**
 * All encryption runs in a worker so Argon2id (64 MiB, 3 passes) never blocks the page.
 * The WASM module is the same Rust code the CLI uses.
 */

export type WorkerRequest =
  | { op: 'encryptClassic'; data: Uint8Array; passphrase?: string }
  | { op: 'decryptClassic'; encrypted: string; key: string; passphrase?: string }
  | { op: 'generateKeypair' }
  | { op: 'encryptPqc'; data: Uint8Array; publicKey: string; passphrase?: string }
  | {
      op: 'decryptPqc';
      encrypted: string;
      mlKemSeed: string;
      x25519Secret: string;
      passphrase?: string;
    }
  | { op: 'fingerprint'; publicKey: string };

export type WorkerResponse =
  | { id: number; ok: true; value: unknown }
  | { id: number; ok: false; error: string };

export interface Keypair {
  publicKey: string;
  /** ML-KEM-768 seed, base64url */
  secretKey: string;
  x25519Secret: string;
}

let worker: Worker | undefined;
let nextId = 0;
const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();

function call<T>(req: WorkerRequest): Promise<T> {
  if (!worker) {
    worker = new Worker(new URL('./crypto.worker.ts', import.meta.url), { type: 'module' });
    worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      const msg = event.data;
      const p = pending.get(msg.id);
      if (!p) return;
      pending.delete(msg.id);
      if (msg.ok) p.resolve(msg.value);
      else p.reject(new CryptoError(msg.error));
    };
    worker.onerror = () => {
      for (const p of pending.values()) p.reject(new CryptoError('The encryption module failed to load.'));
      pending.clear();
      worker = undefined;
    };
  }
  const id = nextId++;
  return new Promise<T>((resolve, reject) => {
    pending.set(id, { resolve: resolve as (v: unknown) => void, reject });
    worker!.postMessage({ id, req });
  });
}

export class CryptoError extends Error {}

export const crypto = {
  encryptClassic: (data: Uint8Array, passphrase?: string) =>
    call<{ encrypted: string; key: string }>({ op: 'encryptClassic', data, passphrase }),
  decryptClassic: (encrypted: string, key: string, passphrase?: string) =>
    call<Uint8Array>({ op: 'decryptClassic', encrypted, key, passphrase }),
  generateKeypair: () => call<Keypair>({ op: 'generateKeypair' }),
  encryptPqc: (data: Uint8Array, publicKey: string, passphrase?: string) =>
    call<string>({ op: 'encryptPqc', data, publicKey, passphrase }),
  decryptPqc: (encrypted: string, mlKemSeed: string, x25519Secret: string, passphrase?: string) =>
    call<Uint8Array>({ op: 'decryptPqc', encrypted, mlKemSeed, x25519Secret, passphrase }),
  fingerprint: (publicKey: string) => call<string>({ op: 'fingerprint', publicKey }),
};
