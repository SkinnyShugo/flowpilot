# 16 — Dashboard, approvals and logs UI

> **Course:** [index](00-index.md) · previous: [15](15-react-flow-builder.md) · next: [17 — Testing](17-testing.md)

## Learning goals

- Write a small reusable data-fetching hook.
- Poll incrementally for logs without unbounded memory.
- Build a step-up (re-enter password) flow that retries the original action once.
- Render untrusted upstream data safely.

## Files covered

| File | What it does |
|---|---|
| `frontend/src/lib/useAsync.ts` | load/error/reload hook |
| `frontend/src/components/LogPanel.tsx` | incremental log polling |
| `frontend/src/pages/Approvals.tsx` | decisions, step-up |
| `frontend/src/lib/safeUrl.ts` | link sanitiser |

## Concepts first

**Custom hooks** are functions starting with `use` that call other hooks; they
package behaviour (fetch + state) for reuse.

**Polling with a cursor.** Ask for "logs after id N", append, remember the new
last id. Cheaper than refetching everything and simpler than WebSockets.

**Promises / async-await.** `await api.decide(...)` pauses until the request
settles; `try/catch` handles rejection. `instanceof` distinguishes error
classes.

## The code, walked through

<!-- excerpt path="frontend/src/lib/useAsync.ts" from="export function useAsync<T>(" to="^}" -->
`frontend/src/lib/useAsync.ts` lines 3–14

```ts
export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | undefined>()
  const [error, setError] = useState<Error | undefined>()
  const [loading, setLoading] = useState(true)
  const load = useCallback(() => {
    setLoading(true)
    fn().then((d) => { setData(d); setError(undefined) }).catch((e: Error) => setError(e)).finally(() => setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  useEffect(() => { load() }, [load])
  return { data, error, loading, reload: load, setData }
}
```
<!-- /excerpt -->

`deps` drive reloading; `reload` lets a page refresh after an action (e.g.
after approving).

<!-- excerpt path="frontend/src/components/LogPanel.tsx" from="export function useRunLogs(" to="^}" -->
`frontend/src/components/LogPanel.tsx` lines 9–28

```tsx
export function useRunLogs(runId: string | undefined, live: boolean) {
  const [logs, setLogs] = useState<LogEntry[]>([])
  const last = useRef(0)
  useEffect(() => {
    if (!runId) return
    last.current = 0
    setLogs([])
    let stop = false
    const tick = async () => {
      try {
        const next = await api.logs(runId, last.current)
        if (next.length) { last.current = next[next.length - 1].id; setLogs((l) => [...l, ...next].slice(-2000)) }
      } catch { /* surfaced elsewhere */ }
      if (!stop && live) setTimeout(tick, 2000)
    }
    tick()
    return () => { stop = true }
  }, [runId, live])
  return logs
}
```
<!-- /excerpt -->

Polls every 2 s while the run is live, appends new entries, keeps the last
2 000 lines (bounded memory), and stops on unmount via the `stop` flag.

### Approvals and step-up

<!-- excerpt path="frontend/src/pages/Approvals.tsx" from="  const [stepUp, setStepUp]" to="^  }$" -->
`frontend/src/pages/Approvals.tsx` lines 25–38

```tsx
  const [stepUp, setStepUp] = useState<{ id: string; d: 'approve' | 'reject'; sha?: string } | null>(null)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const { user } = useAuth()
  const decide = async (id: string, d: 'approve' | 'reject', sha?: string) => {
    try {
      await api.decide(id, d, comments[id] ?? '', sha)
      toast.success(d === 'approve' ? 'Approved' : 'Rejected')
      list.reload()
    } catch (e) {
      if (e instanceof ReauthRequiredError) setStepUp({ id, d, sha })
      else toast.error((e as Error).message)
    }
  }
```
<!-- /excerpt -->

<!-- excerpt path="frontend/src/pages/Approvals.tsx" from="  const confirmStepUp = async" to="^  }$" -->
`frontend/src/pages/Approvals.tsx` lines 39–52

```tsx
  const confirmStepUp = async () => {
    if (!stepUp) return
    try {
      await api.reauth(password, user?.mfaEnabled ? code : undefined)
      const s = stepUp
      setStepUp(null)
      await decide(s.id, s.d, s.sha)
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setPassword('')
      setCode('')
    }
  }
```
<!-- /excerpt -->

1. Approve → the API answers 401 `reauth_required` for a stale session.
2. `ReauthRequiredError` opens a password prompt (remembering the decision).
3. `api.reauth(password)` → the server bumps `auth_time` and returns a new
   access token.
4. The **same** decision is retried once; the password is cleared in
   `finally` whatever happens.

Commit-bound gates send back the `commitSha` the reviewer saw; the server
rejects a mismatch, or a moved PR head (409).

<!-- excerpt path="frontend/src/lib/safeUrl.ts" from="export function safeHttpUrl(" to="^}" -->
`frontend/src/lib/safeUrl.ts` lines 2–10

```ts
export function safeHttpUrl(u: string | undefined): string | undefined {
  if (!u) return undefined
  try {
    const p = new URL(u)
    return p.protocol === 'https:' || p.protocol === 'http:' ? p.toString() : undefined
  } catch {
    return undefined
  }
}
```
<!-- /excerpt -->

Sentry permalinks and PR URLs come from outside; only `http(s)` may become an
`href` — `javascript:` and `data:` URLs are dropped.

## Why it is designed this way

Polling is robust behind any proxy and enough for human-speed dashboards. The
step-up flow keeps the user in context instead of bouncing them to a login page.

## Security notes

Decisions are recorded server-side with the human's identity; the UI's
"you started this run" hints are UX — SoD is enforced by the API (lesson 05).
React escapes text by default; never use `dangerouslySetInnerHTML` with
upstream data.

## Try it

Start the stack (BUILDING.md §2), create a gate workflow with a production
approval, wait 10+ minutes after signing in, then approve: you are asked for
your password, and the audit log shows `approval.reauth_required` followed by
`auth.reauth`.

## Recap

- `useAsync` for simple loads; cursor polling for logs, bounded.
- Step-up: catch the typed error, re-authenticate, retry once, clear secrets.
- Only http(s) links from upstream data.
