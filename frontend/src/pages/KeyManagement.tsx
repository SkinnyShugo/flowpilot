import { useState } from 'react'
import { AlertTriangle, KeyRound, RefreshCw, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { PageHeader } from '@/components/layout/AppShell'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'

const label: Record<string, string> = { local: 'Local keys (development)', vault: 'HashiCorp Vault Transit', awskms: 'AWS KMS' }

/** KMS settings: providers, key ids (never key material) and re-wrap. */
export default function KeyManagement() {
  const st = useAsync(() => api.kms(), [])
  const [all, setAll] = useState(false)
  const [busy, setBusy] = useState(false)
  const s = st.data?.status
  const rewrap = async () => {
    setBusy(true)
    try {
      const r = await api.kmsRewrap(all)
      toast.success(`Re-wrapped ${r.rewrapped} key(s) under ${r.activeKek}${r.failed ? `, ${r.failed} failed` : ''}`)
      st.reload()
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Key management" subtitle="Envelope-encryption KEK and signing key providers. Key material never leaves the provider and is never shown here." />
      <div className="mx-8 max-w-3xl space-y-4">
        {st.error && <p className="text-destructive text-sm">{st.error.message}</p>}
        {s?.dev && (
          <div role="alert" className="flex gap-3 rounded-2xl border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900">
            <AlertTriangle className="size-5 shrink-0" />
            <div>{(s.warnings ?? []).map((w) => <p key={w}>{w}</p>)}</div>
          </div>
        )}
        {s && (
          <div className="grid gap-4 sm:grid-cols-2">
            <section className="rounded-3xl bg-background p-5 shadow-soft" aria-label="Encryption key">
              <p className="text-muted-foreground flex items-center gap-2 text-xs font-medium uppercase"><KeyRound className="size-4" /> Key-encryption key</p>
              <p className="mt-2 font-semibold">{label[s.kekProvider] ?? s.kekProvider}</p>
              <p className="mt-1 text-sm">Active: <code>{s.activeKek}</code></p>
              <p className="text-muted-foreground mt-1 text-xs">Can also unwrap: {s.readableKeks.filter((k) => k !== s.activeKek).map((k) => <code key={k} className="mr-1">{k}</code>)}</p>
            </section>
            <section className="rounded-3xl bg-background p-5 shadow-soft" aria-label="Signing key">
              <p className="text-muted-foreground flex items-center gap-2 text-xs font-medium uppercase"><ShieldCheck className="size-4" /> Signing key (Ed25519)</p>
              <p className="mt-2 font-semibold">{label[s.signingProvider] ?? s.signingProvider}</p>
              <p className="mt-1 text-sm">Signs with: <code>{s.signingKeyId}</code></p>
              <p className="text-muted-foreground mt-1 text-xs">Trusted for verification: {s.signingKeyIds.map((k) => <code key={k} className="mr-1">{k}</code>)}</p>
            </section>
          </div>
        )}
        {st.data && (
          <section className="rounded-3xl bg-background p-5 shadow-soft" aria-label="Stored secrets">
            <p className="font-semibold">Stored provider API keys by wrapping key</p>
            <table className="mt-3 w-full text-sm">
              <thead className="text-muted-foreground text-left text-xs"><tr><th className="py-1">Key id</th><th>Secrets</th><th /></tr></thead>
              <tbody>
                {Object.entries(st.data.providerKeys).map(([k, n]) => (
                  <tr key={k} className="border-t"><td className="py-1.5"><code>{k}</code></td><td>{n}</td><td className="text-xs">{k === s?.activeKek ? 'current' : 'needs re-wrap'}</td></tr>
                ))}
                {Object.keys(st.data.providerKeys).length === 0 && <tr><td colSpan={3} className="text-muted-foreground py-2">No stored secrets.</td></tr>}
              </tbody>
            </table>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <Button onClick={() => void rewrap()} disabled={busy}><RefreshCw className="size-4" /> {busy ? 'Re-wrapping…' : 'Re-wrap now'}</Button>
              <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> also refresh envelopes already on the active key (after a KMS key rotation)</label>
            </div>
            <p className="text-muted-foreground mt-2 text-xs">Only data keys are re-encrypted; secrets are never decrypted to disk. The action is audited (<code>kms.rewrap</code>). CLI: <code>fpctl rewrap [--all]</code>.</p>
          </section>
        )}
      </div>
    </div>
  )
}
