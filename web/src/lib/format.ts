const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });

export function formatTime(epochSeconds: number): string {
  return dateTime.format(new Date(epochSeconds * 1000));
}

/** "c41c 3873 50c1 6271" */
export function groupFingerprint(fp: string): string {
  return fp.match(/.{1,4}/g)?.join(' ') ?? fp;
}

/** Short safety code from fingerprint for human comparison: first 8 characters */
export function safetyCode(fp: string): string {
  return fp.slice(0, 8).toUpperCase();
}

export function secretLink(id: string, key?: string): string {
  return `${window.location.origin}/s/${id}${key ? `#${key}` : ''}`;
}

export function requestLink(id: string, fingerprint: string): string {
  return `${window.location.origin}/r/${id}#${fingerprint}`;
}

/** One plain address. The server checks again; this only catches typos early. */
export const isEmail = (s: string) => /^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$/.test(s);
