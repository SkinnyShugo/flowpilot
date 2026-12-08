# 14 — React app structure, auth context and protected routes

> **Course:** [index](00-index.md) · previous: [13](13-tensorflow-anomaly.md) · next: [15 — The React Flow builder](15-react-flow-builder.md)

## Learning goals

- Read TypeScript: interfaces, union types, generics, `as` casts, optional chaining.
- Write React function components with `useState`, `useEffect`, `useCallback`, `useMemo`, context.
- Keep an access token in memory, refresh it single-flight, and distinguish *expired* from *step-up required*.
- Guard routes in the UI — knowing it is UX, not security.

## Files covered

| File | What it does |
|---|---|
| `frontend/src/App.tsx` | routes, lazy pages |
| `frontend/src/lib/auth.tsx` | `AuthProvider`, `useAuth`, route guards |
| `frontend/src/lib/api.ts` | fetch wrapper, token, refresh, errors |

## Concepts first

**TypeScript** adds static types to JavaScript. `interface SessionUser { sub:
string; roles: string[] }` describes a shape; `type Permission = 'a' | 'b'`
is a *union of string literals* — the compiler rejects typos like
`'workflow:read'`. `req<T>(...)` is a generic function; `x?.y` is `undefined`
instead of a crash when `x` is null; `a ?? b` falls back only on null/undefined.

**React components** are functions returning JSX (HTML-like syntax compiled to
function calls). **State** (`useState`) re-renders on change. **Effects**
(`useEffect(fn, deps)`) run after render when `deps` change; the returned
function cleans up. `useCallback`/`useMemo` keep function/object identity
stable so children don't re-render needlessly.

**Context** passes a value down the tree without props: `createContext`,
a `<Ctx.Provider value=…>`, and `useContext(Ctx)` in any descendant.

**React Router.** `<Route path="workflows/:id" element={<WorkflowBuilder/>}/>`;
`<Navigate to="/login"/>` redirects. `lazy(() => import(...))` splits a page
into its own bundle, loaded on first visit (Monaco and React Flow are big).

## The code, walked through

### Routes

<!-- excerpt path="frontend/src/App.tsx" from="export function AppRoutes() {" to="^}" -->
`frontend/src/App.tsx` lines 28–52

```tsx
export function AppRoutes() {
  return (
    <Suspense fallback={<div className="text-muted-foreground p-8">Loading…</div>}>
      <Routes>
        <Route path="login" element={<Login />} />
        <Route element={<RequireAuth><AppShell /></RequireAuth>}>
          <Route index element={<Dashboard />} />
          <Route path="workflows" element={<Workflows />} />
          <Route path="workflows/:id" element={<WorkflowBuilder />} />
          <Route path="runs" element={<Runs />} />
          <Route path="runs/:id" element={<RunDetail />} />
          <Route path="issues" element={<Issues />} />
          <Route path="approvals" element={<Approvals />} />
          <Route path="providers" element={<Providers />} />
          <Route path="logs" element={<LogGrid />} />
          <Route path="code" element={<Coding />} />
          <Route path="users" element={<RequirePermission perm="users:manage"><Users /></RequirePermission>} />
          <Route path="account/security" element={<Security />} />
          <Route path="settings/keys" element={<RequirePermission perm="secrets:manage"><KeyManagement /></RequirePermission>} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </Suspense>
  )
}
```
<!-- /excerpt -->

Everything except `/login` sits inside `<RequireAuth>`; `/users` additionally
inside `<RequirePermission perm="users:manage">`.

### The token lives in a module variable

<!-- excerpt path="frontend/src/lib/api.ts" from="let accessToken = ''" to="^}" -->
`frontend/src/lib/api.ts` lines 12–20

```ts
let accessToken = ''
let onAuthLost: (() => void) | null = null

export const auth = {
  get: () => accessToken,
  set: (t: string) => { accessToken = t },
  clear: () => { accessToken = '' },
  onLost: (fn: (() => void) | null) => { onAuthLost = fn },
}
```
<!-- /excerpt -->

Not `localStorage`, not `sessionStorage`: an XSS cannot read it from storage,
and it disappears on reload. The session survives reloads through the
HttpOnly refresh cookie (lesson 04).

### Single-flight refresh

<!-- excerpt path="frontend/src/lib/api.ts" from="export function refreshSession()" to="^}" -->
`frontend/src/lib/api.ts` lines 44–61

```ts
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
```
<!-- /excerpt -->

`refreshing ??= (async () => …)()` — if a refresh is already in flight, every
caller awaits the **same** promise. Without this, five parallel 401s would send
five refreshes; the second would present an already-rotated token and trigger
reuse detection, killing the session. The CSRF token is copied from the
readable `fp_csrf` cookie into the header.

### The request wrapper

<!-- excerpt path="frontend/src/lib/api.ts" from="async function req<T>(" to="^}" -->
`frontend/src/lib/api.ts` lines 121–140

```ts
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
```
<!-- /excerpt -->

- `credentials: 'omit'` — API calls never send cookies (bearer only).
- A 401 with `reauth_required` becomes `ReauthRequiredError` and is **not**
  treated as an expired session (no refresh, no logout). `res.clone()` lets us
  peek at the body and still read it later.
- Any other 401 → one refresh + retry → otherwise `onAuthLost` logs out.

### The auth context

<!-- excerpt path="frontend/src/lib/auth.tsx" from="export function AuthProvider(" to="^}" -->
`frontend/src/lib/auth.tsx` lines 26–69

```tsx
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
```
<!-- /excerpt -->

On mount: try to restore the session (`alive` guards against setting state
after unmount). While signed in: refresh every 8 minutes (tokens live 10).
`can(p)` checks the permission list the server returned.

<!-- excerpt path="frontend/src/lib/auth.tsx" from="export function RequirePermission(" to="^}" -->
`frontend/src/lib/auth.tsx` lines 82–86

```tsx
export function RequirePermission({ perm, children }: { perm: Permission; children: ReactNode }) {
  const { can } = useAuth()
  if (!can(perm)) return <div className="p-8"><h1 className="text-xl font-semibold">Not allowed</h1><p className="text-muted-foreground text-sm">This page requires <code>{perm}</code>.</p></div>
  return <>{children}</>
}
```
<!-- /excerpt -->

<!-- excerpt path="frontend/src/lib/auth.tsx" from="export function RequireAuth(" to="^}" -->
`frontend/src/lib/auth.tsx` lines 88–97

```tsx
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
```
<!-- /excerpt -->

`replace` avoids a back-button loop; `state.from` lets the login page return
you where you were.

## Why it is designed this way

A tiny fetch wrapper instead of a client library: the auth rules (bearer only,
single-flight refresh, step-up) are explicit and testable in one file.

## Security notes

`RequirePermission` and hidden buttons are **UX only** — the API enforces
every permission (`TestSecEveryRouteRequiresPermission`). Frontend tests:
`src/test/security.test.ts` (no token in storage), `reauth.test.ts`
(step-up not treated as logout). Links from upstream data go through
`safeHttpUrl` (no `javascript:` URLs).

## Try it

```bash
cd frontend && npm ci && npm test -- --run src/test/reauth.test.ts
npm run dev    # open http://localhost:5173, sign in, then in DevTools:
               # localStorage and sessionStorage are empty; the refresh cookie is HttpOnly.
```

Break it: in `req`, delete the `reauth_required` check and run
`npm test -- --run src/test/reauth.test.ts`. Revert.

## Recap

- TS types catch permission-name typos at compile time.
- Context + hooks provide `user`, `can`, `login`, `logout` everywhere.
- In-memory token, single-flight refresh, step-up ≠ expiry.
- Route guards are UX; the server is the authority.
