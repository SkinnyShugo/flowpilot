import { useEffect, useState, type FormEvent } from 'react'
import QRCode from 'qrcode'
import { ShieldAlert, ShieldCheck, Smartphone } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { PageHeader } from '@/components/layout/AppShell'
import { api, ReauthRequiredError } from '@/lib/api'
import { useAuth } from '@/lib/auth'

/** Account security: TOTP enrollment (QR + manual key), recovery codes, disable. */
export default function Security() {
  const { user, reload } = useAuth()
  const [enroll, setEnroll] = useState<{ secret: string; uri: string; qr: string } | null>(null)
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<string[] | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => () => { setEnroll(null); setCodes(null) }, [])

  const start = async () => {
    setBusy(true)
    try {
      const r = await api.mfaEnroll()
      const qr = await QRCode.toDataURL(r.otpauthUri, { margin: 1, width: 192 })
      setEnroll({ secret: r.secret, uri: r.otpauthUri, qr })
    } catch (e) {
      toast.error(e instanceof ReauthRequiredError ? 'For security, sign out and sign in again, then retry within 10 minutes.' : (e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  const activate = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try {
      const r = await api.mfaActivate(code)
      setCodes(r.recoveryCodes)
      setEnroll(null)
      await reload()
      toast.success('Two-factor authentication is on')
    } catch (e2) {
      toast.error((e2 as Error).message)
    } finally {
      setBusy(false)
      setCode('')
    }
  }
  const disable = async (e: FormEvent) => {
    e.preventDefault()
    try {
      await api.mfaDisable(code)
      await reload()
      toast.success('Two-factor authentication is off')
    } catch (e2) {
      toast.error((e2 as Error).message)
    } finally {
      setCode('')
    }
  }

  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Account security" subtitle="Two-factor authentication (TOTP, RFC 6238). Production approvals require it." />
      <div className="mx-8 max-w-2xl space-y-4">
        {user?.mfaSetupRequired && (
          <div role="alert" className="flex gap-3 rounded-2xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900">
            <ShieldAlert className="size-5 shrink-0" />
            <p>Your role requires two-factor authentication. Until you finish enrollment your session has <b>no permissions</b>.</p>
          </div>
        )}
        <section className="rounded-3xl bg-background p-6 shadow-soft">
          <div className="flex items-center gap-3">
            <span className={`grid size-10 place-items-center rounded-xl ${user?.mfaEnabled ? 'bg-emerald-100 text-emerald-700' : 'bg-muted text-muted-foreground'}`}>
              {user?.mfaEnabled ? <ShieldCheck className="size-5" /> : <Smartphone className="size-5" />}
            </span>
            <div className="flex-1">
              <p className="font-semibold">Authenticator app</p>
              <p className="text-muted-foreground text-sm">{user?.mfaEnabled ? 'Enabled. You will be asked for a code at sign-in and for production approvals.' : 'Not enabled.'}</p>
            </div>
            {!user?.mfaEnabled && !enroll && <Button onClick={() => void start()} disabled={busy}>Set up</Button>}
          </div>

          {enroll && (
            <form onSubmit={activate} className="mt-6 grid gap-6 sm:grid-cols-[auto,1fr]" aria-label="Enroll authenticator">
              <img src={enroll.qr} alt="QR code for your authenticator app" className="size-48 rounded-xl border bg-white p-2" />
              <div className="space-y-3 text-sm">
                <p>1. Scan the QR code with an authenticator app (e.g. Google Authenticator, Microsoft Authenticator, 1Password, Aegis).</p>
                <p>Can't scan? Enter this key manually:</p>
                <code className="bg-muted block rounded-lg p-2 font-mono text-xs break-all" aria-label="Manual setup key">{enroll.secret.replace(/(.{4})/g, '$1 ').trim()}</code>
                <p>2. Enter the 6-digit code it shows to confirm.</p>
                <div className="flex items-end gap-2">
                  <div className="space-y-1">
                    <Label htmlFor="totp">Code</Label>
                    <Input id="totp" required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} className="w-32" value={code} onChange={(e) => setCode(e.target.value.trim())} />
                  </div>
                  <Button type="submit" disabled={busy}>Turn on</Button>
                  <Button type="button" variant="ghost" onClick={() => setEnroll(null)}>Cancel</Button>
                </div>
              </div>
            </form>
          )}

          {codes && (
            <div className="mt-6 rounded-2xl border border-dashed p-4" aria-label="Recovery codes">
              <p className="font-medium">Recovery codes</p>
              <p className="text-muted-foreground mb-3 text-sm">Each code works once if you lose your phone. They are shown <b>only now</b>; store them in a password manager.</p>
              <ol className="grid grid-cols-2 gap-1 font-mono text-sm">{codes.map((c) => <li key={c}>{c}</li>)}</ol>
              <Button className="mt-3" size="sm" variant="outline" onClick={() => { void navigator.clipboard?.writeText(codes.join('\n')); toast.success('Copied') }}>Copy</Button>
              <Button className="mt-3 ml-2" size="sm" variant="ghost" onClick={() => setCodes(null)}>I saved them</Button>
            </div>
          )}

          {user?.mfaEnabled && !codes && (
            <form onSubmit={disable} className="mt-6 flex items-end gap-2" aria-label="Disable two-factor authentication">
              <div className="space-y-1">
                <Label htmlFor="totp-off">Current code</Label>
                <Input id="totp-off" required inputMode="numeric" maxLength={6} className="w-32" value={code} onChange={(e) => setCode(e.target.value.trim())} />
              </div>
              <Button type="submit" variant="outline">Turn off</Button>
            </form>
          )}
        </section>
        <p className="text-muted-foreground text-xs">Lost your device and recovery codes? An administrator can reset two-factor authentication from Users &amp; roles.</p>
      </div>
    </div>
  )
}
