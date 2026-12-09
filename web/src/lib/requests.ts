/**
 * Requests created in this browser, with their private keys.
 *
 * The keys and any collected reply are sealed with AES-GCM under a key that WebCrypto created as
 * non-extractable and that lives in IndexedDB, so `localStorage` holds only public fields and
 * ciphertext. That keeps raw private keys out of storage dumps, backups and disk images. It does
 * not stop code running on this origin, which could ask the browser to unseal them.
 *
 * Key files use the format `qshare request` writes, so a request can move between the CLI and a
 * browser.
 */
import { crypto as qs, type ReplyKey } from './crypto';

export interface CollectedReply {
  encrypted_data: unknown;
  is_file: boolean;
  has_passphrase: boolean;
}

export interface StoredRequest {
  v: 1 | 2;
  server: string;
  id: string;
  public_key: string;
  expires_at: number;
  created_at: number;
  /** The reply was read; the key and the reply are gone. */
  collected?: boolean;
  /** The sealed part can't be opened, usually because site data was partly cleared. */
  lost?: boolean;
  key?: ReplyKey;
  /** Collect token: derived from the seed for v2, issued by the server for v1. */
  token?: string;
  /** Collected but not decrypted yet, e.g. while the passphrase is wrong. Still encrypted. */
  reply?: CollectedReply;
}

interface Sealed {
  key: ReplyKey;
  token: string;
  reply?: CollectedReply;
}

interface Entry {
  v: 1 | 2;
  server: string;
  id: string;
  public_key: string;
  expires_at: number;
  created_at: number;
  collected?: boolean;
  sealed?: { iv: string; data: string };
}

const STORAGE_KEY = 'quantum-share.requests.v2';
const LEGACY_STORAGE_KEY = 'quantum-share.requests';
const DB_NAME = 'quantum-share';
const DB_STORE = 'keys';
const WRAP_KEY_ID = 'request-storage';

export class StorageUnavailable extends Error {
  constructor() {
    super(
      "This browser won't let the site keep a key, so a request made here couldn't be read later. Use a normal window, or `qshare request`.",
    );
  }
}

function idb<T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB_NAME, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(DB_STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const req = run(db.transaction(DB_STORE, mode).objectStore(DB_STORE));
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      req.transaction!.oncomplete = () => db.close();
    };
  });
}

let wrapKey: Promise<CryptoKey | null> | undefined;

/** The wrapping key, created on first use when `create` is set. */
function getWrapKey(create: boolean): Promise<CryptoKey | null> {
  wrapKey ??= idb<CryptoKey | undefined>('readonly', (s) => s.get(WRAP_KEY_ID)).then((k) => k ?? null);
  return wrapKey.then(async (existing) => {
    if (existing || !create) return existing;
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await idb('readwrite', (s) => s.put(key, WRAP_KEY_ID));
    wrapKey = Promise.resolve(key);
    return key;
  });
}

const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const aad = (id: string) => new TextEncoder().encode(`quantum-share/request-storage/v1\0${id}`);

async function seal(id: string, value: Sealed): Promise<Entry['sealed']> {
  const key = await getWrapKey(true).catch(() => null);
  if (!key) throw new StorageUnavailable();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify(value));
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(id) }, key, plain);
  plain.fill(0);
  return { iv: b64(iv), data: b64(new Uint8Array(data)) };
}

async function unseal(entry: Entry): Promise<Sealed | null> {
  if (!entry.sealed) return null;
  const key = await getWrapKey(false).catch(() => null);
  if (!key) return null;
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(entry.sealed.iv), additionalData: aad(entry.id) },
      key,
      unb64(entry.sealed.data),
    );
    return JSON.parse(new TextDecoder().decode(plain)) as Sealed;
  } catch {
    return null;
  }
}

function readEntries(): Entry[] {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '[]');
    return Array.isArray(raw) ? raw.filter((e) => e && typeof e.id === 'string') : [];
  } catch {
    return [];
  }
}

function writeEntries(list: Entry[]) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
}

/** Writes run one at a time so two tabs' worth of awaits in this page can't lose an update. */
let queue: Promise<unknown> = Promise.resolve();
function mutate<T>(fn: (list: Entry[]) => Promise<{ list: Entry[]; value: T }>): Promise<T> {
  const next = queue.then(async () => {
    await migrate();
    const { list, value } = await fn(readEntries());
    writeEntries(list);
    return value;
  });
  queue = next.catch(() => undefined);
  return next;
}

let migrated: Promise<void> | undefined;

/** Seals entries saved in plaintext by earlier versions, then deletes the plaintext. */
function migrate(): Promise<void> {
  migrated ??= (async () => {
    const raw = localStorage.getItem(LEGACY_STORAGE_KEY);
    if (raw === null) return;
    let legacy: unknown[] = [];
    try {
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) legacy = parsed;
    } catch {
      // Unreadable; dropping it loses nothing that could be used.
    }
    const list = readEntries();
    for (const item of legacy) {
      const r = await fromKeyFile(item);
      if (!r || list.some((e) => e.id === r.id)) continue;
      const old = item as { collected?: boolean; reply?: CollectedReply; created_at?: number };
      list.push(
        await toEntry({
          ...r,
          created_at: old.created_at ?? r.created_at,
          collected: old.collected,
          reply: old.reply,
        }),
      );
    }
    writeEntries(list);
    localStorage.removeItem(LEGACY_STORAGE_KEY);
  })();
  return migrated;
}

async function toEntry(r: StoredRequest): Promise<Entry> {
  const { v, server, id, public_key, expires_at, created_at, collected } = r;
  const sealed = r.key && r.token ? await seal(id, { key: r.key, token: r.token, reply: r.reply }) : undefined;
  return { v, server, id, public_key, expires_at, created_at, collected, sealed };
}

async function fromEntry(e: Entry): Promise<StoredRequest> {
  const { sealed, ...rest } = e;
  if (!sealed) return rest;
  const open = await unseal(e);
  return open ? { ...rest, ...open } : { ...rest, lost: true };
}

/** Fails before a request is made if this browser couldn't keep its key. */
export async function prepareStorage(): Promise<void> {
  const key = await getWrapKey(true).catch(() => null);
  if (!key) throw new StorageUnavailable();
}

export async function loadRequests(): Promise<StoredRequest[]> {
  await queue;
  await migrate();
  return Promise.all(readEntries().map(fromEntry));
}

export function addRequest(r: StoredRequest): Promise<void> {
  return mutate(async (list) => {
    const entry = await toEntry(r);
    return { list: [entry, ...list.filter((e) => e.id !== r.id)], value: undefined };
  });
}

/** Keeps a collected reply sealed with the key until it decrypts. */
export function saveReply(id: string, reply: CollectedReply): Promise<void> {
  return mutate(async (list) => {
    const out: Entry[] = [];
    for (const e of list) {
      const open = e.id === id ? await unseal(e) : null;
      out.push(open ? { ...e, collected: true, sealed: await seal(id, { ...open, reply }) } : e);
    }
    return { list: out, value: undefined };
  });
}

/** After the reply is read the key has no more use, so delete it with the reply. */
export function finishRequest(id: string): Promise<void> {
  return mutate(async (list) => ({
    list: list.map((e) => (e.id === id ? { ...e, collected: true, sealed: undefined } : e)),
    value: undefined,
  }));
}

export function removeRequest(id: string): Promise<void> {
  return mutate(async (list) => ({ list: list.filter((e) => e.id !== id), value: undefined }));
}

export function keyFileJson(r: StoredRequest): string {
  const { server, id, public_key, expires_at, key, token } = r;
  const body =
    key && 'seed' in key
      ? { v: 2, server, id, public_key, seed: key.seed, expires_at }
      : { server, id, token, public_key, ...key, expires_at };
  return JSON.stringify(body, null, 2);
}

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v !== '';

/** A key file from `qshare request` or a download from this page, checked against its public key. */
export async function fromKeyFile(v: unknown): Promise<StoredRequest | null> {
  if (!v || typeof v !== 'object') return null;
  const k = v as Record<string, unknown>;
  if (!nonEmpty(k.server) || !nonEmpty(k.id) || !nonEmpty(k.public_key)) return null;
  const base = {
    server: k.server,
    id: k.id,
    public_key: k.public_key,
    expires_at: typeof k.expires_at === 'number' ? k.expires_at : 0,
    created_at: Math.floor(Date.now() / 1000),
  };
  if (k.v === 2) {
    if (!nonEmpty(k.seed)) return null;
    const info = await qs.requestKeyInfo(k.seed).catch(() => null);
    if (!info || info.publicKey !== k.public_key) return null;
    return { ...base, v: 2, key: { seed: k.seed }, token: info.collectToken };
  }
  if (k.v !== undefined && k.v !== 1) return null;
  if (!nonEmpty(k.token) || !nonEmpty(k.ml_kem_seed) || !nonEmpty(k.x25519_secret)) return null;
  return { ...base, v: 1, key: { ml_kem_seed: k.ml_kem_seed, x25519_secret: k.x25519_secret }, token: k.token };
}
