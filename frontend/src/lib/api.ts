import type { LangChainStatus, User, Approval, AuditEntry, Definition, Issue, LogEntry, Provider, Run, Stats, Template, Workflow } from './types'

// Same-origin by default (Vite dev proxy / reverse proxy in production).
const BASE = (import.meta.env.VITE_API_BASE as string | undefined) ?? ''

// Access token: kept IN MEMORY only (never localStorage/sessionStorage), so
// it is gone on reload and an XSS cannot read it from storage. The session
// survives reloads via the HttpOnly, Secure, SameSite=Strict refresh cookie
// (scoped to /api/v1/auth, unreadable by JS) plus a CSRF token.
// UI permission checks are UX only: every permission and ownership rule is
// enforced server-side.
let accessToken = ''
let onAuthLost: (() => void) | null = null

export const auth = {
  get: () => accessToken,
  set: (t: string) => { accessToken = t },
  clear: () => { accessToken = '' },
  onLost: (fn: (() => void) | null) => { onAuthLost = fn },
}

export interface SessionUser { sub: string; name?: string; email?: string; roles: string[]; permissions: string[]; dev?: boolean }
export interface Session { accessToken: string; expiresIn: number; csrfToken: string; user: SessionUser }

function csrfFromCookie(): string {
  const m = document.cookie.split('; ').find((c) => c.startsWith('fp_csrf='))
  return m ? decodeURIComponent(m.slice('fp_csrf='.length)) : ''
}

let refreshing: Promise<Session | null> | null = null

/** Exchange the refresh cookie for a new access token (single-flight). */
export function refreshSession(): Promise<Session | null> {
  refreshing ??= (async () => {
    try {
      const csrf = csrfFromCookie()
      if (!csrf) return null
      const res = await fetch(`${BASE}/api/v1/auth/refresh`, { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrf } })
      if (!res.ok) return null
      const s = (await res.json()) as Session
      accessToken = s.accessToken
      return s
    } catch {
      return null
    } finally {
      setTimeout(() => { refreshing = null }, 0)
    }
  })()
  return refreshing
}

export async function login(email: string, password: string): Promise<Session> {
  const res = await fetch(`${BASE}/api/v1/auth/login`, {
    method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email, password }),
  })
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(res.status, (data as { error?: string }).error ?? 'login failed')
  accessToken = (data as Session).accessToken
  return data as Session
}

export async function logout(): Promise<void> {
  await fetch(`${BASE}/api/v1/auth/logout`, { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': csrfFromCookie() } }).catch(() => undefined)
  accessToken = ''
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

/** The server wants a fresh password proof (step-up) before this action. */
export class ReauthRequiredError extends ApiError {
  constructor() {
    super(401, 'Please confirm your password to continue')
  }
}

async function req<T>(method: string, path: string, body?: unknown, retried = false): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  // Bearer auth only: API calls do not rely on cookies, so they are not CSRF-able.
  const res = await fetch(`${BASE}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'omit' })
  if (res.status === 401) {
    // Step-up is not an expired session: never refresh or log out for it.
    const peek = (await res.clone().json().catch(() => ({}))) as { error?: string }
    if (peek.error === 'reauth_required') throw new ReauthRequiredError()
  }
  if (res.status === 401 && !retried) {
    if (await refreshSession()) return req<T>(method, path, body, true)
    onAuthLost?.()
  }
  if (res.status === 204) return undefined as T
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(res.status, (data as { error?: string }).error ?? res.statusText)
  return data as T
}

export const api = {
  me: () => req<SessionUser>('GET', '/api/v1/me'),
  stats: () => req<Stats>('GET', '/api/v1/stats'),
  nodeHandlers: () => req<string[]>('GET', '/api/v1/node-handlers'),
  templates: () => req<Template[]>('GET', '/api/v1/templates'),
  workflows: () => req<Workflow[]>('GET', '/api/v1/workflows'),
  workflow: (id: string) => req<Workflow>('GET', `/api/v1/workflows/${encodeURIComponent(id)}`),
  createWorkflow: (b: { name?: string; description?: string; template?: string; definition?: Definition }) => req<Workflow>('POST', '/api/v1/workflows', b),
  /** Save a draft (server validates the DAG and signs; the workflow is disabled until published). */
  updateWorkflow: (id: string, b: { name?: string; description?: string; definition?: Definition }) =>
    req<Workflow>('PUT', `/api/v1/workflows/${encodeURIComponent(id)}`, b),
  /** Publish: strict server-side validation + Ed25519 signing, then enabled. */
  publishWorkflow: (id: string) => req<Workflow>('POST', `/api/v1/workflows/${encodeURIComponent(id)}/publish`),
  validateWorkflow: (def: Definition) => req<{ draft: string; publish: string }>('POST', '/api/v1/workflows/validate', def),
  deleteWorkflow: (id: string) => req<void>('DELETE', `/api/v1/workflows/${encodeURIComponent(id)}`),
  startRun: (id: string, input: Record<string, unknown>) => req<Run>('POST', `/api/v1/workflows/${encodeURIComponent(id)}/runs`, { input }),
  runs: (workflowId = '') => req<Run[]>('GET', `/api/v1/runs?workflowId=${encodeURIComponent(workflowId)}&limit=100`),
  run: (id: string) => req<Run>('GET', `/api/v1/runs/${encodeURIComponent(id)}`),
  cancelRun: (id: string) => req<void>('POST', `/api/v1/runs/${encodeURIComponent(id)}/cancel`),
  logs: (id: string, after = 0) => req<LogEntry[]>('GET', `/api/v1/runs/${encodeURIComponent(id)}/logs?after=${after}`),
  runAudit: (id: string) => req<AuditEntry[]>('GET', `/api/v1/runs/${encodeURIComponent(id)}/audit`),
  approvals: (status = 'pending') => req<Approval[]>('GET', `/api/v1/approvals?status=${status}`),
  decide: (id: string, decision: 'approve' | 'reject', comment: string, commitSha?: string) =>
    req<Approval>('POST', `/api/v1/approvals/${encodeURIComponent(id)}/decision`, { decision, comment, ...(commitSha ? { commitSha } : {}) }),
  /** Step-up: prove the password again; bumps the session's auth_time. */
  reauth: async (password: string) => {
    const r = await req<{ accessToken: string }>('POST', '/api/v1/auth/reauth', { password })
    accessToken = r.accessToken
  },
  providers: () => req<Provider[]>('GET', '/api/v1/providers'),
  createProvider: (b: { name: string; kind: string; baseUrl?: string; defaultModel: string; apiKey?: string }) => req<Provider>('POST', '/api/v1/providers', b),
  setProviderLangChain: (id: string, enabled: boolean) => req<Provider>('PUT', `/api/v1/providers/${encodeURIComponent(id)}/langchain`, { enabled }),
  deleteProvider: (id: string) => req<void>('DELETE', `/api/v1/providers/${encodeURIComponent(id)}`),
  testProvider: (id: string) => req<{ ok: boolean; error?: string; result?: { engines?: { langchain?: LangChainStatus } } & Record<string, unknown> }>('POST', `/api/v1/providers/${encodeURIComponent(id)}/test`),
  users: () => req<User[]>('GET', '/api/v1/users'),
  createUser: (b: { email: string; name: string; password: string; roles: string[] }) => req<User>('POST', '/api/v1/users', b),
  updateUser: (id: string, b: { roles?: string[]; disabled?: boolean; unlock?: boolean }) => req<User>('PATCH', `/api/v1/users/${encodeURIComponent(id)}`, b),
  issues: (org: string, project: string) => req<Issue[]>('GET', `/api/v1/issues?org=${encodeURIComponent(org)}&project=${encodeURIComponent(project)}`),
}
