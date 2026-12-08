import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { auth, login as apiLogin, loginMfa as apiLoginMfa, logout as apiLogout, refreshSession, type MfaChallenge, type SessionUser } from './api'

export type Permission =
  | 'workflows:read' | 'workflows:create' | 'workflows:edit' | 'workflows:publish' | 'workflows:run' | 'workflows:manage_all'
  | 'approvals:decide' | 'providers:manage' | 'secrets:manage' | 'issues:read' | 'users:manage' | 'audit:read'

interface AuthState {
  user: SessionUser | null
  ready: boolean
  /** Resolves to an MFA challenge when the account has a second factor. */
  login: (email: string, password: string) => Promise<MfaChallenge | void>
  completeMfa: (mfaToken: string, code: { code?: string; recoveryCode?: string }) => Promise<void>
  /** Re-read the session (e.g. after enrolling MFA, which grants permissions). */
  reload: () => Promise<void>
  logout: () => Promise<void>
  can: (p: Permission) => boolean
}

const Ctx = createContext<AuthState | null>(null)

/** AuthProvider restores the session from the refresh cookie on load and
 *  keeps the access token in memory. Permission checks here only shape the
 *  UI; the API enforces every permission (deny by default). */
export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null)
  const [ready, setReady] = useState(false)

  useEffect(() => {
    let alive = true
    auth.onLost(() => setUser(null))
    refreshSession().then((s) => {
      if (alive) {
        setUser(s?.user ?? null)
        setReady(true)
      }
    })
    return () => { alive = false; auth.onLost(null) }
  }, [])

  // Refresh shortly before the access token expires while the tab is open.
  useEffect(() => {
    if (!user) return
    const id = setInterval(() => { void refreshSession().then((s) => { if (!s) setUser(null) }) }, 8 * 60 * 1000)
    return () => clearInterval(id)
  }, [user])

  const login = useCallback(async (email: string, password: string) => {
    const s = await apiLogin(email, password)
    if ('mfaRequired' in s) return s
    setUser(s.user)
  }, [])
  const completeMfa = useCallback(async (mfaToken: string, code: { code?: string; recoveryCode?: string }) => {
    const s = await apiLoginMfa(mfaToken, code)
    setUser(s.user)
  }, [])
  const reload = useCallback(async () => {
    const s = await refreshSession()
    setUser(s?.user ?? null)
  }, [])
  const logout = useCallback(async () => {
    await apiLogout()
    setUser(null)
  }, [])
  const can = useCallback((p: Permission) => !!user?.permissions?.includes(p), [user])
  const value = useMemo(() => ({ user, ready, login, completeMfa, reload, logout, can }), [user, ready, login, completeMfa, reload, logout, can])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useAuth(): AuthState {
  const c = useContext(Ctx)
  if (!c) throw new Error('useAuth outside AuthProvider')
  return c
}

export function useCan(p: Permission): boolean {
  return useAuth().can(p)
}

/** Route guard for permission-gated pages (UX only; the API enforces). */
export function RequirePermission({ perm, children }: { perm: Permission; children: ReactNode }) {
  const { can } = useAuth()
  if (!can(perm)) return <div className="p-8"><h1 className="text-xl font-semibold">Not allowed</h1><p className="text-muted-foreground text-sm">This page requires <code>{perm}</code>.</p></div>
  return <>{children}</>
}

export function RequireAuth({ children }: { children: ReactNode }) {
  const { user, ready } = useAuth()
  const loc = useLocation()
  if (!ready) return <div className="text-muted-foreground p-8">Loading…</div>
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname }} />
  // Deny by default: until a required second factor is enrolled the session
  // has no permissions, so send the user straight to enrollment.
  if (user.mfaSetupRequired && loc.pathname !== '/account/security') return <Navigate to="/account/security" replace />
  return <>{children}</>
}

/** Test helper: provide a fixed user without network calls. */
export function StaticAuthProvider({ user, children }: { user: SessionUser | null; children: ReactNode }) {
  const value = useMemo<AuthState>(() => ({
    user, ready: true, login: async () => undefined, completeMfa: async () => undefined, reload: async () => undefined, logout: async () => undefined,
    can: (p: Permission) => !!user?.permissions?.includes(p),
  }), [user])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}
