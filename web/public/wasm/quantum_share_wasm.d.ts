/* tslint:disable */
/* eslint-disable */

/**
 * Classic mode encryption result
 */
export class ClassicEncryptResult {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    readonly encrypted: string;
    readonly key: string;
}

/**
 * Decrypt data in classic mode
 */
export function decryptClassic(encrypted_json: string, key: string, passphrase?: string | null): Uint8Array;

/**
 * Decrypt data in PQC mode
 */
export function decryptPqc(encrypted_json: string, ml_kem_seed_b64: string, x25519_secret_b64: string, passphrase?: string | null): Uint8Array;

/**
 * Encrypt data in classic mode
 */
export function encryptClassic(data: Uint8Array | number[], key?: string | null, passphrase?: string | null): any;

/**
 * Encrypt data in PQC mode
 */
export function encryptPqc(data: Uint8Array | number[], public_key_b64: string, passphrase?: string | null): string;

/**
 * Generate a hybrid keypair for PQC mode
 */
export function generateHybridKeypair(): any;

/**
 * Generate a random ID
 */
export function generateId(): string;

/**
 * Initialize WASM module (optional, for panic hooks in development)
 */
export function init(): void;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_classicencryptresult_free: (a: number, b: number) => void;
    readonly classicencryptresult_encrypted: (a: number, b: number) => void;
    readonly classicencryptresult_key: (a: number, b: number) => void;
    readonly decryptClassic: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly decryptPqc: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number) => void;
    readonly encryptClassic: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly encryptPqc: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly generateHybridKeypair: (a: number) => void;
    readonly generateId: (a: number) => void;
    readonly init: () => void;
    readonly __wbindgen_export: (a: number, b: number) => number;
    readonly __wbindgen_export2: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_export3: (a: number, b: number, c: number) => void;
    readonly __wbindgen_export4: (a: number) => void;
    readonly __wbindgen_export5: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export6: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
