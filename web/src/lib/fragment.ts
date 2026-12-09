/**
 * The part of a link after `#` holds a key or a key fingerprint. Browsers never send it to the
 * server, but it lingers in the address bar, history, screenshots and synced tabs. Read it once,
 * keep it in memory for this page, and take it out of the URL.
 */
const fragments = new Map<string, string>();

export function takeFragment(path: string): string {
  if (window.location.pathname === path && window.location.hash.length > 1) {
    let value = window.location.hash.slice(1);
    try {
      value = decodeURIComponent(value);
    } catch {
      // Keep the raw value; the caller reports it as an invalid key.
    }
    fragments.set(path, value.trim());
    window.history.replaceState(window.history.state, '', path + window.location.search);
  }
  return fragments.get(path) ?? '';
}

export function forgetFragment(path: string) {
  fragments.delete(path);
}
