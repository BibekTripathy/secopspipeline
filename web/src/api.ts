import type {
  AuditPage,
  DecisionResult,
  HoldDetail,
  HoldListItem,
  Overview,
  Session,
} from './types'

export class ApiError extends Error {
  status: number
  /** Machine-readable error code from the server, when it sends one. */
  code: string | undefined
  /** Seconds from a Retry-After header (429 responses), when present. */
  retryAfter: number | undefined
  constructor(status: number, message: string, code?: string, retryAfter?: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.retryAfter = retryAfter
  }
}

interface Opts {
  method?: 'GET' | 'POST' | 'DELETE'
  body?: unknown
  csrf?: string
}

async function request<T>(path: string, { method = 'GET', body, csrf }: Opts = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (csrf) headers['X-CSRF-Token'] = csrf

  let res: Response
  try {
    res = await fetch(path, {
      method,
      headers,
      credentials: 'same-origin',
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0, 'Network error: could not reach the gateway.')
  }

  let data: unknown = null
  if (res.status !== 204) {
    try {
      data = await res.json()
    } catch {
      data = null
    }
  }
  if (!res.ok) {
    const msg =
      data && typeof data === 'object' && 'error' in data && typeof data.error === 'string'
        ? data.error
        : `Request failed (HTTP ${res.status})`
    const code =
      data && typeof data === 'object' && 'code' in data && typeof data.code === 'string' ? data.code : undefined
    const ra = Number.parseInt(res.headers.get('Retry-After') ?? '', 10)
    throw new ApiError(res.status, msg, code, Number.isFinite(ra) && ra > 0 ? ra : undefined)
  }
  return data as T
}

const enc = encodeURIComponent

export const api = {
  // The PAT is passed straight through to the request body and not retained.
  login: (token: string) => request<Session>('/api/session', { method: 'POST', body: { token } }),
  session: () => request<Session>('/api/session'),
  logout: (csrf: string) => request<null>('/api/session', { method: 'DELETE', csrf }),
  overview: () => request<Overview>('/api/overview'),
  holds: () => request<{ holds: HoldListItem[] }>('/api/holds'),
  hold: (id: string) => request<HoldDetail>(`/api/holds/${enc(id)}`),
  approve: (id: string, note: string, csrf: string) =>
    request<DecisionResult>(`/api/holds/${enc(id)}/approve`, { method: 'POST', body: { note }, csrf }),
  reject: (id: string, note: string, csrf: string) =>
    request<DecisionResult>(`/api/holds/${enc(id)}/reject`, { method: 'POST', body: { note }, csrf }),
  expire: (id: string, note: string, csrf: string) =>
    request<DecisionResult>(`/api/holds/${enc(id)}/expire`, { method: 'POST', body: { note }, csrf }),
  audit: (page: number, perPage: number) =>
    request<AuditPage>(`/api/audit?page=${page}&per_page=${perPage}`),
}
