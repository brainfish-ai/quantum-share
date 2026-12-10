export type Expiration = 3600 | 86400 | 604800;

export const EXPIRATIONS: { value: Expiration; label: string }[] = [
  { value: 3600, label: '1 hour' },
  { value: 86400, label: '1 day' },
  { value: 604800, label: '1 week' },
];

export interface SecretStatus {
  mode: 'classic' | 'pqc';
  has_passphrase: boolean;
  one_time: boolean;
  is_file: boolean;
  expires_at: number;
  requires_human_check?: boolean;
}

export interface OpenedSecret {
  encrypted_data: unknown;
  metadata: SecretStatus & { id: string; created_at: number };
}

export interface RequestStatus {
  public_key: string;
  expires_at: number;
  fulfilled: boolean;
  has_passphrase: boolean;
  requires_human_check?: boolean;
}

export interface CollectedReply {
  encrypted_data: unknown;
  is_file: boolean;
  has_passphrase: boolean;
  requires_human_check?: boolean;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
  get notFound() {
    return this.status === 404;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers: { 'content-type': 'application/json', ...init?.headers },
    });
  } catch {
    throw new ApiError(0, 'network', 'Could not reach the server. Check your connection and try again.');
  }
  if (res.status === 413) {
    throw new ApiError(413, 'too_large', 'That is larger than the server accepts (10 MB).');
  }
  const body = res.status === 204 ? null : await res.json().catch(() => null);
  if (!res.ok) {
    throw new ApiError(res.status, body?.error ?? 'error', body?.message ?? `Request failed (${res.status}).`);
  }
  return body as T;
}

const post = <T>(path: string, body?: unknown, headers?: Record<string, string>) =>
  request<T>(path, { method: 'POST', body: JSON.stringify(body ?? {}), headers });

const bearer = (token: string, extra?: Record<string, string>) => ({
  ...extra,
  authorization: `Bearer ${token}`,
});

const enc = encodeURIComponent;

/**
 * Every call after creation carries a token derived from the link's fragment, so the server
 * only answers someone who holds the link. It stores hashes of these tokens, never the tokens.
 */
export const api = {
  createSecret: (
    body: {
      id: string;
      retrieval_token_hash: string;
      encrypted_data: unknown;
      expiration: Expiration;
      one_time: boolean;
      is_file: boolean;
    },
    headers?: Record<string, string>,
  ) => post<{ id: string; expires_at: number; one_time: boolean }>('/api/secrets', body, headers),

  secretStatus: (id: string, token: string) =>
    request<SecretStatus>(`/api/secrets/${enc(id)}`, { headers: bearer(token) }),

  openSecret: (id: string, token: string, headers?: Record<string, string>) =>
    post<OpenedSecret>(`/api/secrets/${enc(id)}/open`, undefined, { ...bearer(token), ...headers }),

  /** Without `key`, the email carries a link that can't open the secret on its own. */
  emailSecret: (
    id: string,
    token: string,
    body: { to: string; key?: string },
    headers?: Record<string, string>,
  ) => post<null>(`/api/secrets/${enc(id)}/email`, body, bearer(token, headers)),

  createRequest: (
    body: {
      v: 2;
      public_key: string;
      collect_token_hash: string;
      expiration: Expiration;
      notify_email?: string;
    },
    headers?: Record<string, string>,
  ) => post<{ id: string; expires_at: number }>('/api/requests', body, headers),

  /** `token` is the reply token (from the link's fingerprint) or the owner's collect token. */
  requestStatus: (id: string, token: string) =>
    request<RequestStatus>(`/api/requests/${enc(id)}`, { headers: bearer(token) }),

  reply: (id: string, token: string, body: { encrypted_data: unknown; is_file: boolean }, headers?: Record<string, string>) =>
    post<null>(`/api/requests/${enc(id)}/reply`, body, bearer(token, headers)),

  collect: (id: string, token: string, headers?: Record<string, string>) =>
    post<CollectedReply>(`/api/requests/${enc(id)}/collect`, undefined, bearer(token, headers)),

  revoke: (id: string, token: string) =>
    request<null>(`/api/requests/${enc(id)}`, { method: 'DELETE', headers: bearer(token) }),
};
