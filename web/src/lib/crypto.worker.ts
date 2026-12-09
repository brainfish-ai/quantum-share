/// <reference lib="webworker" />
import init, {
  decryptClassic,
  decryptPqc,
  encryptClassic,
  encryptPqc,
  generateHybridKeypair,
  publicKeyFingerprint,
} from '../wasm/quantum_share_wasm.js';

import type { WorkerRequest, WorkerResponse } from './crypto';

const ready = init();

function plain<T>(value: unknown): T {
  return (value instanceof Map ? Object.fromEntries(value) : value) as T;
}

async function run(req: WorkerRequest): Promise<unknown> {
  await ready;
  switch (req.op) {
    case 'encryptClassic': {
      const r = plain<{ encrypted: string; key: string }>(
        encryptClassic(req.data, null, req.passphrase || null),
      );
      return { encrypted: r.encrypted, key: r.key };
    }
    case 'decryptClassic':
      return decryptClassic(req.encrypted, req.key, req.passphrase || null);
    case 'generateKeypair':
      return plain(generateHybridKeypair());
    case 'encryptPqc':
      return encryptPqc(req.data, req.publicKey, req.passphrase || null);
    case 'decryptPqc':
      return decryptPqc(req.encrypted, req.mlKemSeed, req.x25519Secret, req.passphrase || null);
    case 'fingerprint':
      return publicKeyFingerprint(req.publicKey);
  }
}

self.onmessage = async (event: MessageEvent<{ id: number; req: WorkerRequest }>) => {
  const { id, req } = event.data;
  let response: WorkerResponse;
  try {
    response = { id, ok: true, value: await run(req) };
  } catch (err) {
    response = { id, ok: false, error: err instanceof Error ? err.message : String(err) };
  }
  self.postMessage(response);
};
