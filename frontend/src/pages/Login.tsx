import { useEffect, useState, type FormEvent } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { KeyRound, LogIn, Workflow } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { authProviders, ssoStartUrl, type AuthProviders } from '@/lib/api'
import { useAuth } from '@/lib/auth'

// Generic, user-facing texts for /login#sso_error=<code> (details are in the audit log).
const ssoErrors: Record<string, string> = {
  denied: 'Sign-in was cancelled at your identity provider.',
  expired: 'The sign-in attempt expired or was not started here. Please try again.',
  invalid: 'Single sign-on failed. Please try again or contact your administrator.',
  forbidden: 'Your account is not allowed to sign in to FlowPilot.',
  link_required: 'An account with this email already exists. Ask an administrator to link your SSO identity.',
  unavailable: 'The identity provider is unavailable right now.',
}

/** Reads and clears #mfa=… / #sso_error=… left by the SSO callback redirect. */
function readFragment(): { mfa?: string; ssoError?: string } {
  const h = new URLSearchParams(window.location.hash.slice(1))
  const out = { mfa: h.get('mfa') ?? undefined, ssoError: h.get('sso_error') ?? undefined }
  if (out.mfa || out.ssoError) window.history.replaceState(null, '', window.location.pathname)
  return out
}

export default function Login() {
  const { login, completeMfa, user, ready } = useAuth()
  const nav = useNavigate()
  const loc = useLocation()
  const [frag] = useState(readFragment)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [err, setErr] = useState(frag.ssoError ? (ssoErrors[frag.ssoError] ?? ssoErrors.invalid) : '')
  const [busy, setBusy] = useState(false)
  const [mfaToken, setMfaToken] = useState(frag.mfa ?? '')
  const [code, setCode] = useState('')
  const [useRecovery, setUseRecovery] = useState(false)
  const [methods, setMethods] = useState<AuthProviders | null>(null)
  useEffect(() => { void authProviders().then(setMethods) }, [])
  const from = (loc.state as { from?: string } | null)?.from ?? '/'
  const safeFrom = from.startsWith('/') && !from.startsWith('//') ? from : '/'
  if (ready && user) return <Navigate to={safeFrom} replace />

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setErr('')
    try {
      const ch = await login(email, password)
      if (ch) {
        setMfaToken(ch.mfaToken)
        setPassword('')
        return
      }
      nav(safeFrom, { replace: true })
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : 'login failed')
    } finally {
      setBusy(false)
    }
  }

  async function submitMfa(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setErr('')
    try {
      await completeMfa(mfaToken, useRecovery ? { recoveryCode: code } : { code })
      nav(safeFrom, { replace: true })
    } catch (e2) {
      const m = e2 instanceof Error ? e2.message : 'verification failed'
      setErr(m)
      if (m.includes('expired')) setMfaToken('')
    } finally {
      setBusy(false)
      setCode('')
    }
  }

  return (
    <div className="bg-muted/40 flex min-h-svh items-center justify-center p-4">
      <Card className="w-full max-w-sm">
        <CardHeader>
          <div className="mb-2 flex items-center gap-2 font-semibold"><Workflow className="size-5 text-orange-500" /> FlowPilot</div>
          <CardTitle>{mfaToken ? 'Two-factor verification' : 'Sign in'}</CardTitle>
          <CardDescription>
            {mfaToken
              ? useRecovery ? 'Enter one of your one-time recovery codes.' : 'Enter the 6-digit code from your authenticator app.'
              : 'Use single sign-on or the account your administrator created.'}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {mfaToken ? (
            <form onSubmit={submitMfa} className="space-y-4" aria-label="Two-factor verification">
              <div className="space-y-2">
                <Label htmlFor="mfa-code">{useRecovery ? 'Recovery code' : 'Authentication code'}</Label>
                <Input id="mfa-code" autoFocus required autoComplete="one-time-code" inputMode={useRecovery ? 'text' : 'numeric'}
                  maxLength={useRecovery ? 24 : 6} pattern={useRecovery ? undefined : '[0-9]{6}'} value={code} onChange={(e) => setCode(e.target.value.trim())} />
              </div>
              {err && <p role="alert" className="text-destructive text-sm">{err}</p>}
              <Button type="submit" className="w-full" disabled={busy}>{busy ? 'Verifying…' : 'Verify'}</Button>
              <div className="flex justify-between text-xs">
                <button type="button" className="text-muted-foreground hover:underline" onClick={() => { setUseRecovery(!useRecovery); setCode('') }}>
                  {useRecovery ? 'Use authenticator code' : 'Use a recovery code'}
                </button>
                <button type="button" className="text-muted-foreground hover:underline" onClick={() => { setMfaToken(''); setErr('') }}>Start over</button>
              </div>
            </form>
          ) : (
            <>
              {(methods?.providers ?? []).length > 0 && (
                <div className="space-y-2" aria-label="Single sign-on">
                  {methods!.providers.map((p) => (
                    <Button key={p.id} asChild variant="outline" className="w-full">
                      <a href={ssoStartUrl(p.id)}><KeyRound className="size-4" /> Continue with {p.name}</a>
                    </Button>
                  ))}
                </div>
              )}
              {(methods?.providers ?? []).length > 0 && methods?.passwordLogin !== false && (
                <div className="text-muted-foreground flex items-center gap-2 text-xs"><span className="bg-border h-px flex-1" />or<span className="bg-border h-px flex-1" /></div>
              )}
              {methods?.passwordLogin !== false && (
                <form onSubmit={submit} className="space-y-4" aria-label="Sign in">
                  <div className="space-y-2">
                    <Label htmlFor="email">Email</Label>
                    <Input id="email" type="email" autoComplete="username" required maxLength={254} value={email} onChange={(e) => setEmail(e.target.value)} />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="password">Password</Label>
                    <Input id="password" type="password" autoComplete="current-password" required maxLength={256} value={password} onChange={(e) => setPassword(e.target.value)} />
                  </div>
                  <Button type="submit" className="w-full" disabled={busy}><LogIn className="size-4" /> {busy ? 'Signing in…' : 'Sign in'}</Button>
                </form>
              )}
              {err && <p role="alert" className="text-destructive text-sm">{err}</p>}
            </>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
