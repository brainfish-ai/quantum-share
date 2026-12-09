/**
 * Plaintext format shared with the CLI. Text is plain UTF-8. A file is a 4-byte big-endian
 * header length, a JSON header {name, type}, then the bytes. The name is encrypted with the
 * content, so the server never sees it.
 */

export const MAX_FILE_BYTES = 10 * 1024 * 1024;

export interface FilePayload {
  name: string;
  type: string;
  bytes: Uint8Array;
}

export async function packFile(file: File): Promise<Uint8Array> {
  const header = new TextEncoder().encode(JSON.stringify({ name: file.name, type: file.type }));
  const bytes = new Uint8Array(await file.arrayBuffer());
  const out = new Uint8Array(4 + header.length + bytes.length);
  new DataView(out.buffer).setUint32(0, header.length);
  out.set(header, 4);
  out.set(bytes, 4 + header.length);
  return out;
}

export function unpackFile(data: Uint8Array): FilePayload {
  if (data.length < 4) throw new Error('The file is truncated.');
  const len = new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(0);
  if (4 + len > data.length) throw new Error('The file is truncated.');
  const header = JSON.parse(new TextDecoder().decode(data.subarray(4, 4 + len))) as {
    name?: unknown;
    type?: unknown;
  };
  const name = typeof header.name === 'string' && header.name ? header.name : 'file';
  const type = typeof header.type === 'string' ? header.type : '';
  return { name: safeName(name), type, bytes: data.subarray(4 + len) };
}

function safeName(name: string): string {
  return name.split(/[\\/]/).pop()!.replace(/[\u0000-\u001f]/g, '') || 'file';
}

export function encodeText(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function decodeText(data: Uint8Array): string {
  return new TextDecoder().decode(data);
}

export function downloadFile(file: FilePayload) {
  const blob = new Blob([file.bytes as BlobPart], { type: file.type || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = file.name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}
