/**
 * Requests created in this browser, with their private keys. The format matches the key
 * file written by `qshare request`, so a key file can move between the CLI and the browser.
 */

export interface KeyFile {
  server: string;
  id: string;
  token: string;
  public_key: string;
  ml_kem_seed: string;
  x25519_secret: string;
  expires_at: number;
}

export interface StoredRequest extends KeyFile {
  created_at: number;
  collected?: boolean;
  /** A collected reply that hasn't been decrypted yet. Still encrypted to this request's key. */
  reply?: { encrypted_data: unknown; is_file: boolean; has_passphrase: boolean };
}

const STORAGE_KEY = 'quantum-share.requests';

export function loadRequests(): StoredRequest[] {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '[]');
    return Array.isArray(raw) ? (raw.filter(isKeyFile) as StoredRequest[]) : [];
  } catch {
    return [];
  }
}

function save(list: StoredRequest[]) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
}

export function addRequest(req: StoredRequest) {
  save([req, ...loadRequests().filter((r) => r.id !== req.id)]);
}

export function updateRequest(id: string, patch: Partial<StoredRequest>) {
  save(loadRequests().map((r) => (r.id === id ? { ...r, ...patch } : r)));
}

export function removeRequest(id: string) {
  save(loadRequests().filter((r) => r.id !== id));
}

export function isKeyFile(v: unknown): v is KeyFile {
  if (!v || typeof v !== 'object') return false;
  const k = v as Record<string, unknown>;
  return ['server', 'id', 'token', 'public_key', 'ml_kem_seed', 'x25519_secret'].every(
    (f) => typeof k[f] === 'string' && k[f] !== '',
  );
}

export function keyFileJson(req: StoredRequest): string {
  const { server, id, token, public_key, ml_kem_seed, x25519_secret, expires_at } = req;
  return JSON.stringify({ server, id, token, public_key, ml_kem_seed, x25519_secret, expires_at }, null, 2);
}
