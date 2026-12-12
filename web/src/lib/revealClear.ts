/** How long a decrypted secret may stay visible in an open tab. */
export const REVEAL_CLEAR_MS = 10 * 60 * 1000;

/** Format remaining time as `Clears in M:SS`. */
export function formatClearCountdown(remainingMs: number): string {
  const totalSec = Math.max(0, Math.ceil(remainingMs / 1000));
  const minutes = Math.floor(totalSec / 60);
  const seconds = totalSec % 60;
  return `Clears in ${minutes}:${seconds.toString().padStart(2, '0')}`;
}

/** Zero file bytes so plaintext does not linger in the ArrayBuffer after clear. */
export function wipeOpened(opened: { kind: 'text' } | { kind: 'file'; file: { bytes: Uint8Array } }) {
  if (opened.kind === 'file') {
    opened.file.bytes.fill(0);
  }
}

/** Strip a lingering `#…` from the address bar if one is still present. */
export function clearUrlHash() {
  if (window.location.hash) {
    window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search);
  }
}
