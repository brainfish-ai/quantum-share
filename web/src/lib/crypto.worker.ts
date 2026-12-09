/// <reference lib="webworker" />
import init, {
  decryptReply,
  decryptSecret,
  encryptReply,
  encryptSecret,
  fingerprint,
  formatFingerprint,
  generateId,
  generateRequestKey,
  isLegacyFingerprint,
  normalizeFingerprint,
  replyToken,
  requestKeyInfo,
  retrievalToken,
} from '../wasm/quantum_share_wasm.js';

import type { WorkerRequest, WorkerResponse } from './crypto';

const ready = init();

function plain<T>(value: unknown): T {
  return (value instanceof Map ? Object.fromEntries(value) : value) as T;
}

async function run(req: WorkerRequest): Promise<unknown> {
  await ready;
  switch (req.op) {
    case 'encryptSecret': {
      const { id, ttl, oneTime, isFile } = req.ctx;
      try {
        return plain(encryptSecret(req.data, id, ttl, oneTime, isFile, req.passphrase || null));
      } finally {
        req.data.fill(0);
      }
    }
    case 'decryptSecret': {
      const { id, ttl, oneTime, isFile } = req.ctx;
      return decryptSecret(req.encrypted, req.key, id, ttl, oneTime, isFile, req.passphrase || null);
    }
    case 'retrievalToken':
      return retrievalToken(req.key);
    case 'generateId':
      return generateId();
    case 'generateRequestKey':
      return plain(generateRequestKey());
    case 'requestKeyInfo':
      return plain(requestKeyInfo(req.seed));
    case 'encryptReply':
      try {
        return encryptReply(req.data, req.publicKey, req.requestId, req.isFile, req.passphrase || null);
      } finally {
        req.data.fill(0);
      }
    case 'decryptReply':
      return decryptReply(
        req.encrypted,
        JSON.stringify(req.key),
        req.requestId,
        req.isFile,
        req.passphrase || null,
      );
    case 'fingerprint':
      return fingerprint(req.publicKey);
    case 'formatFingerprint':
      return formatFingerprint(req.fingerprint);
    case 'normalizeFingerprint':
      return normalizeFingerprint(req.input);
    case 'isLegacyFingerprint':
      return isLegacyFingerprint(req.input);
    case 'replyToken':
      return replyToken(req.fingerprint);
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
