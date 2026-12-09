/**
 * All encryption runs in a worker so Argon2id (64 MiB, 3 passes) never blocks the page.
 * The WASM module is the same Rust code the CLI uses.
 */

/** What the ciphertext of a link secret is bound to. All of it comes back in the metadata. */
export interface SecretContext {
  id: string;
  ttl: number;
  oneTime: boolean;
  isFile: boolean;
}

export type WorkerRequest =
  | { op: 'encryptSecret'; data: Uint8Array; ctx: SecretContext; passphrase?: string }
  | { op: 'decryptSecret'; encrypted: string; key: string; ctx: SecretContext; passphrase?: string }
  | { op: 'retrievalToken'; key: string }
  | { op: 'generateId' }
  | { op: 'generateRequestKey' }
  | { op: 'requestKeyInfo'; seed: string }
  | {
      op: 'encryptReply';
      data: Uint8Array;
      publicKey: string;
      requestId: string;
      isFile: boolean;
      passphrase?: string;
    }
  | {
      op: 'decryptReply';
      encrypted: string;
      key: ReplyKey;
      requestId: string;
      isFile: boolean;
      passphrase?: string;
    }
  | { op: 'fingerprint'; publicKey: string }
  | { op: 'formatFingerprint'; fingerprint: string }
  | { op: 'normalizeFingerprint'; input: string }
  | { op: 'isLegacyFingerprint'; input: string }
  | { op: 'replyToken'; fingerprint: string };

export type WorkerResponse =
  | { id: number; ok: true; value: unknown }
  | { id: number; ok: false; error: string };

export interface SealedSecret {
  /** `EncryptedData` JSON to upload. */
  encrypted: string;
  /** The link key. Goes in the fragment and nowhere else. */
  key: string;
  token: string;
  tokenHash: string;
}

export interface RequestKeyInfo {
  seed: string;
  publicKey: string;
  fingerprint: string;
  collectToken: string;
  collectTokenHash: string;
}

/** The private half of a request: an X-Wing seed, or the two keys of a v1 request. */
export type ReplyKey = { seed: string } | { ml_kem_seed: string; x25519_secret: string };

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
  encryptSecret: (data: Uint8Array, ctx: SecretContext, passphrase?: string) =>
    call<SealedSecret>({ op: 'encryptSecret', data, ctx, passphrase }),
  decryptSecret: (encrypted: string, key: string, ctx: SecretContext, passphrase?: string) =>
    call<Uint8Array>({ op: 'decryptSecret', encrypted, key, ctx, passphrase }),
  retrievalToken: (key: string) => call<string>({ op: 'retrievalToken', key }),
  generateId: () => call<string>({ op: 'generateId' }),
  generateRequestKey: () => call<RequestKeyInfo>({ op: 'generateRequestKey' }),
  requestKeyInfo: (seed: string) => call<RequestKeyInfo>({ op: 'requestKeyInfo', seed }),
  encryptReply: (data: Uint8Array, publicKey: string, requestId: string, isFile: boolean, passphrase?: string) =>
    call<string>({ op: 'encryptReply', data, publicKey, requestId, isFile, passphrase }),
  decryptReply: (encrypted: string, key: ReplyKey, requestId: string, isFile: boolean, passphrase?: string) =>
    call<Uint8Array>({ op: 'decryptReply', encrypted, key, requestId, isFile, passphrase }),
  fingerprint: (publicKey: string) => call<string>({ op: 'fingerprint', publicKey }),
  formatFingerprint: (fingerprint: string) => call<string>({ op: 'formatFingerprint', fingerprint }),
  normalizeFingerprint: (input: string) => call<string>({ op: 'normalizeFingerprint', input }),
  isLegacyFingerprint: (input: string) => call<boolean>({ op: 'isLegacyFingerprint', input }),
  replyToken: (fingerprint: string) => call<string>({ op: 'replyToken', fingerprint }),
};
