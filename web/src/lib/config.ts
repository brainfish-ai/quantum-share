export interface ServerConfig {
  email: boolean;
  turnstile_site_key: string | null;
  max_body_bytes: number;
}

const fallback: ServerConfig = { email: false, turnstile_site_key: null, max_body_bytes: 15 * 1024 * 1024 };

let pending: Promise<ServerConfig> | undefined;

/** Optional server features. If the server can't say, they're treated as off. */
export function serverConfig(): Promise<ServerConfig> {
  pending ??= fetch('/api/config')
    .then((res) => (res.ok ? (res.json() as Promise<ServerConfig>) : fallback))
    .catch(() => fallback);
  return pending;
}
