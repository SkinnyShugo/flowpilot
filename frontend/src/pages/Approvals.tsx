import { useState } from 'react'
import { Link } from 'react-router-dom'
import { Check, ShieldCheck, X } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { PageHeader } from '@/components/layout/AppShell'
import { StatusBadge, ago } from '@/components/StatusBadge'
import { api, ReauthRequiredError } from '@/lib/api'
import { Input } from '@/components/ui/input'
import { useAsync } from '@/lib/useAsync'
import { useAuth, useCan } from '@/lib/auth'
import { safeHttpUrl } from '@/lib/safeUrl'

export default function Approvals() {
  const [tab, setTab] = useState('pending')
  const list = useAsync(() => api.approvals(tab), [tab])
  const [comments, setComments] = useState<Record<string, string>>({})
  const canDecide = useCan('approvals:decide')
  // Gates bound to a commit (e.g. production promotion) must echo the SHA
  // the reviewer saw; the server rejects a mismatch.
  // Production gates need a fresh sign-in: on reauth_required we ask for the
  // password, call /auth/reauth, then retry the same decision once.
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
  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Approvals" subtitle="Human gates. Decisions are recorded in the audit log against your identity; system actors cannot decide.">
        <Tabs value={tab} onValueChange={setTab}><TabsList><TabsTrigger value="pending">Pending</TabsTrigger><TabsTrigger value="approved">Approved</TabsTrigger><TabsTrigger value="rejected">Rejected</TabsTrigger></TabsList></Tabs>
      </PageHeader>
      {stepUp && (
        <form role="dialog" aria-label="Confirm your identity" className="mx-8 mb-4 flex flex-wrap items-center gap-2 rounded-2xl bg-background p-4 shadow-soft" onSubmit={(e) => { e.preventDefault(); void confirmStepUp() }}>
          <p className="w-full text-sm">Production approvals need a fresh sign-in. Confirm {user?.hasPassword !== false ? 'your password' : ''}{user?.hasPassword !== false && user?.mfaEnabled ? ' and ' : ''}{user?.mfaEnabled ? 'an authenticator code' : ''} to continue.</p>
          {user?.hasPassword !== false && <Input type="password" autoComplete="current-password" aria-label="Password" className="max-w-xs" value={password} onChange={(e) => setPassword(e.target.value)} />}
          {user?.mfaEnabled && <Input inputMode="numeric" autoComplete="one-time-code" maxLength={6} aria-label="Authenticator code" placeholder="123456" className="w-28" value={code} onChange={(e) => setCode(e.target.value.trim())} />}
          <Button type="submit" size="sm">Confirm</Button>
          <Button type="button" size="sm" variant="ghost" onClick={() => { setStepUp(null); setPassword('') }}>Cancel</Button>
        </form>
      )}
      <div className="grid gap-4 px-8 lg:grid-cols-2">
        {list.error && <p className="text-destructive text-sm">{list.error.message}</p>}
        {(list.data ?? []).map((a) => {
          const pr = safeHttpUrl(a.context?.prUrl as string | undefined)
          return (
            <div key={a.id} className="rounded-3xl bg-background p-5 shadow-soft">
              <div className="flex items-start gap-3">
                <span className="grid size-9 shrink-0 place-items-center rounded-xl bg-rose-100 text-rose-700"><ShieldCheck className="size-4" /></span>
                <div className="min-w-0 flex-1">
                  <p className="font-semibold">{a.title}</p>
                  <p className="text-muted-foreground text-xs">node <code>{a.nodeId}</code> · <Link className="hover:underline" to={`/runs/${a.runId}`}>run {a.runId.slice(0, 8)}</Link> · {ago(a.createdAt)}</p>
                </div>
                <StatusBadge status={a.status === 'pending' ? 'waiting_approval' : a.status === 'approved' ? 'succeeded' : 'rejected'} />
              </div>
              {a.summary && <p className="mt-3 text-sm whitespace-pre-wrap">{a.summary}</p>}
              {pr && <a className="mt-2 inline-block text-sm text-orange-600 hover:underline" href={pr} target="_blank" rel="noreferrer noopener">Open pull request ↗</a>}
              {a.context && <details className="mt-3"><summary className="text-muted-foreground cursor-pointer text-xs">Context</summary><pre className="bg-muted mt-2 max-h-60 overflow-auto rounded-lg p-2 text-[11px]">{JSON.stringify(a.context, null, 2)}</pre></details>}
              {a.context?.commitSha ? <p className="mt-2 text-xs">Bound to commit <code>{String(a.context.commitSha).slice(0, 12)}</code></p> : null}
              {a.status === 'pending' && canDecide ? (
                <div className="mt-4 space-y-2">
                  <Textarea rows={2} placeholder="Comment (optional)" value={comments[a.id] ?? ''} onChange={(e) => setComments({ ...comments, [a.id]: e.target.value })} />
                  <div className="flex gap-2">
                    <Button size="sm" className="bg-emerald-600 text-white hover:bg-emerald-700" onClick={() => decide(a.id, 'approve', a.context?.commitSha as string | undefined)}><Check />Approve</Button>
                    <Button size="sm" variant="outline" onClick={() => decide(a.id, 'reject')}><X />Reject</Button>
                  </div>
                </div>
              ) : a.status === 'pending' ? <p className="text-muted-foreground mt-3 text-xs">You don't have approvals:decide.</p> : <p className="text-muted-foreground mt-3 text-xs">{a.status} by {a.decidedBy} {a.comment && `— “${a.comment}”`}</p>}
            </div>
          )
        })}
        {list.data?.length === 0 && <p className="text-muted-foreground text-sm">Nothing {tab}.</p>}
      </div>
    </div>
  )
}
