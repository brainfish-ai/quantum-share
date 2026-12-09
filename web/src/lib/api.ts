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
}

export interface CollectedReply {
  encrypted_data: unknown;
  is_file: boolean;
  has_passphrase: boolean;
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

export const api = {
  createSecret: (
    body: {
      encrypted_data: unknown;
      expiration: Expiration;
      one_time: boolean;
      is_file: boolean;
    },
    headers?: Record<string, string>,
  ) => post<{ id: string; expires_at: number; one_time: boolean }>('/api/secrets', body, headers),

  secretStatus: (id: string) => request<SecretStatus>(`/api/secrets/${encodeURIComponent(id)}`),

  openSecret: (id: string) => post<OpenedSecret>(`/api/secrets/${encodeURIComponent(id)}/open`),

  /** Without `key`, the email carries a link that can't open the secret on its own. */
  emailSecret: (id: string, body: { to: string; key?: string }, headers?: Record<string, string>) =>
    post<null>(`/api/secrets/${encodeURIComponent(id)}/email`, body, headers),

  createRequest: (
    body: { public_key: string; expiration: Expiration; notify_email?: string },
    headers?: Record<string, string>,
  ) => post<{ id: string; token: string; expires_at: number }>('/api/requests', body, headers),

  requestStatus: (id: string) => request<RequestStatus>(`/api/requests/${encodeURIComponent(id)}`),

  reply: (id: string, body: { encrypted_data: unknown; is_file: boolean }) =>
    post<null>(`/api/requests/${encodeURIComponent(id)}/reply`, body),

  collect: (id: string, token: string) =>
    post<CollectedReply>(`/api/requests/${encodeURIComponent(id)}/collect`, undefined, {
      authorization: `Bearer ${token}`,
    }),

  revoke: (id: string, token: string) =>
    request<null>(`/api/requests/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token}` },
    }),
};
