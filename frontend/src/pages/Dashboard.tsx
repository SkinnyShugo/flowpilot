import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { ArrowUpRight, Bell, Bot, Bug, CalendarDays, ChevronLeft, ChevronRight, Search, ShieldCheck, Workflow as WorkflowIcon } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { Progress } from '@/components/ui/progress'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'
import { cn } from '@/lib/utils'
import { StatusBadge, ago } from '@/components/StatusBadge'
import type { Run } from '@/lib/types'

const PILLS = ['All', 'Automation', 'AI', 'Sentry', 'Approvals', 'Onboarding']

function greeting() {
  const h = new Date().getHours()
  return h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening'
}

function Calendar({ runs }: { runs: Run[] }) {
  const [offset, setOffset] = useState(0)
  const base = new Date()
  const month = new Date(base.getFullYear(), base.getMonth() + offset, 1)
  const days = new Date(month.getFullYear(), month.getMonth() + 1, 0).getDate()
  const lead = (month.getDay() + 6) % 7
  const busy = new Set(runs.filter((r) => { const d = new Date(r.createdAt); return d.getMonth() === month.getMonth() && d.getFullYear() === month.getFullYear() }).map((r) => new Date(r.createdAt).getDate()))
  const today = offset === 0 ? base.getDate() : -1
  return (
    <div className="rounded-3xl bg-background p-5 shadow-soft">
      <div className="flex items-center justify-between">
        <p className="flex items-center gap-2 font-medium"><CalendarDays className="size-4 text-orange-500" />{month.toLocaleString(undefined, { month: 'long', year: 'numeric' })}</p>
        <div className="flex gap-1">
          <Button variant="ghost" size="icon-xs" onClick={() => setOffset(offset - 1)} aria-label="Previous month"><ChevronLeft /></Button>
          <Button variant="ghost" size="icon-xs" onClick={() => setOffset(offset + 1)} aria-label="Next month"><ChevronRight /></Button>
        </div>
      </div>
      <div className="text-muted-foreground mt-4 grid grid-cols-7 gap-1 text-center text-[11px]">{['M', 'T', 'W', 'T', 'F', 'S', 'S'].map((d, i) => <span key={i}>{d}</span>)}</div>
      <div className="mt-1 grid grid-cols-7 gap-1 text-center text-xs">
        {Array.from({ length: lead }).map((_, i) => <span key={`l${i}`} />)}
        {Array.from({ length: days }, (_, i) => i + 1).map((d) => (
          <span key={d} className={cn('relative grid aspect-square place-items-center rounded-lg', d === today ? 'bg-orange-500 font-semibold text-white' : 'hover:bg-muted')}>
            {d}{busy.has(d) && d !== today && <span className="absolute bottom-1 size-1 rounded-full bg-orange-500" />}
          </span>
        ))}
      </div>
    </div>
  )
}

export default function Dashboard() {
  const [pill, setPill] = useState('All')
  const [q, setQ] = useState('')
  const stats = useAsync(() => api.stats(), [])
  const runs = useAsync(() => api.runs(), [])
  const approvals = useAsync(() => api.approvals('pending'), [])
  const workflows = useAsync(() => api.workflows(), [])
  const s = stats.data
  const rs = runs.data ?? []
  const total = rs.length || 1
  const ok = rs.filter((r) => r.status === 'succeeded').length
  const failed = rs.filter((r) => r.status === 'failed').length
  const wfName = useMemo(() => Object.fromEntries((workflows.data ?? []).map((w) => [w.id, w.name])), [workflows.data])
  const filtered = rs.filter((r) => {
    const n = (wfName[r.workflowId] ?? '').toLowerCase()
    const pillOk = pill === 'All' || (pill === 'Sentry' && n.includes('sentry')) || (pill === 'Onboarding' && n.includes('onboard')) ||
      (pill === 'Approvals' && r.status === 'waiting_approval') || (pill === 'AI' && /ai|release|enrich/.test(n)) || pill === 'Automation'
    return pillOk && (q === '' || n.includes(q.toLowerCase()) || r.id.includes(q))
  })
  const columns: { title: string; statuses: string[]; tint: string }[] = [
    { title: 'Queued', statuses: ['pending', 'running'], tint: 'bg-sky-50 dark:bg-sky-950/30' },
    { title: 'Needs review', statuses: ['waiting_approval'], tint: 'bg-amber-50 dark:bg-amber-950/30' },
    { title: 'Done', statuses: ['succeeded', 'failed', 'rejected', 'cancelled'], tint: 'bg-emerald-50 dark:bg-emerald-950/30' },
  ]
  const unauth = [stats, runs].some((x) => (x.error as { status?: number } | undefined)?.status === 401)

  return (
    <div className="min-h-full bg-cream px-8 py-7">
      <div className="flex flex-wrap items-center gap-4">
        <div className="relative max-w-md flex-1">
          <Search className="text-muted-foreground absolute top-1/2 left-4 size-4 -translate-y-1/2" />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search runs, workflows…" className="h-11 rounded-2xl border-0 bg-background pl-11 shadow-soft" />
        </div>
        <Link to="/approvals" className="relative ml-auto grid size-11 place-items-center rounded-2xl bg-background shadow-soft" aria-label="Approvals">
          <Bell className="size-4" />{(s?.pendingApprovals ?? 0) > 0 && <span className="absolute top-2 right-2 size-2 rounded-full bg-orange-500" />}
        </Link>
      </div>
      <div className="mt-5 flex flex-wrap gap-2">
        {PILLS.map((p) => (
          <button key={p} onClick={() => setPill(p)} className={cn('rounded-full px-4 py-1.5 text-sm transition-colors', pill === p ? 'bg-zinc-900 text-white dark:bg-white dark:text-zinc-900' : 'bg-background text-muted-foreground shadow-soft hover:text-foreground')}>{p}</button>
        ))}
      </div>

      {unauth && <p className="mt-4 rounded-2xl bg-amber-100 px-4 py-3 text-sm text-amber-900">Not signed in. Use <b>Sign in</b> (bottom-left) with a token from <code>make dev-token</code>.</p>}

      <div className="mt-6 grid gap-5 xl:grid-cols-[1fr_320px]">
        <div className="space-y-5">
          <div className="relative overflow-hidden rounded-3xl bg-gradient-to-br from-orange-400 to-orange-600 p-7 text-white shadow-soft">
            <p className="text-sm/6 opacity-90">{new Date().toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' })}</p>
            <h2 className="mt-1 text-3xl font-semibold tracking-tight">{greeting()} 👋</h2>
            <p className="mt-2 max-w-lg text-sm opacity-90">
              {s ? `${s.runsByStatus?.running ?? 0} runs in flight, ${s.pendingApprovals} waiting on you. Production promotion stays human.` : 'Your workflows at a glance.'}
            </p>
            <div className="mt-5 flex gap-2">
              <Button asChild size="sm" className="bg-white text-orange-700 hover:bg-orange-50"><Link to="/workflows">Open builder</Link></Button>
              <Button asChild size="sm" variant="ghost" className="text-white hover:bg-white/15 hover:text-white"><Link to="/issues">Sentry issues</Link></Button>
            </div>
            <WorkflowIcon className="absolute -right-6 -bottom-8 size-44 opacity-15" />
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            {[
              { label: 'Success rate', value: Math.round((ok / total) * 100), icon: Bot, color: 'text-emerald-600', sub: `${ok} of ${rs.length} runs` },
              { label: 'Failure rate', value: Math.round((failed / total) * 100), icon: Bug, color: 'text-red-600', sub: `${failed} failed` },
              { label: 'Approvals pending', value: Math.min(100, (s?.pendingApprovals ?? 0) * 10), icon: ShieldCheck, color: 'text-amber-600', sub: `${s?.pendingApprovals ?? 0} waiting` },
            ].map((c) => (
              <div key={c.label} className="rounded-3xl bg-background p-5 shadow-soft">
                <div className="flex items-center justify-between"><p className="text-muted-foreground text-sm">{c.label}</p><c.icon className={cn('size-4', c.color)} /></div>
                <p className="mt-2 text-2xl font-semibold">{c.label === 'Approvals pending' ? s?.pendingApprovals ?? 0 : `${c.value}%`}</p>
                <Progress value={c.value} className="mt-3 h-1.5" />
                <p className="text-muted-foreground mt-2 text-xs">{c.sub}</p>
              </div>
            ))}
          </div>

          <div>
            <div className="mb-3 flex items-center justify-between"><h3 className="font-semibold">Runs board</h3><Link to="/runs" className="text-muted-foreground inline-flex items-center gap-1 text-sm hover:underline">All runs<ArrowUpRight className="size-3" /></Link></div>
            <div className="grid gap-4 md:grid-cols-3">
              {columns.map((col) => {
                const items = filtered.filter((r) => col.statuses.includes(r.status)).slice(0, 5)
                return (
                  <div key={col.title} className={cn('rounded-3xl p-4', col.tint)}>
                    <p className="mb-3 text-sm font-medium">{col.title} <span className="text-muted-foreground">· {items.length}</span></p>
                    <div className="space-y-2">
                      {items.length === 0 && <p className="text-muted-foreground text-xs">Nothing here</p>}
                      {items.map((r) => (
                        <Link key={r.id} to={`/runs/${r.id}`} className="block rounded-2xl bg-background p-3 shadow-soft transition-transform hover:-translate-y-0.5">
                          <p className="truncate text-sm font-medium">{wfName[r.workflowId] ?? r.workflowId}</p>
                          <div className="mt-2 flex items-center justify-between"><StatusBadge status={r.status} /><span className="text-muted-foreground text-[11px]">{ago(r.createdAt)}</span></div>
                        </Link>
                      ))}
                    </div>
                  </div>
                )
              })}
            </div>
          </div>
        </div>

        <div className="space-y-5">
          <Calendar runs={rs} />
          <div className="rounded-3xl bg-background p-5 shadow-soft">
            <p className="font-medium">Awaiting your decision</p>
            <div className="mt-3 space-y-2">
              {(approvals.data ?? []).slice(0, 4).map((a) => (
                <Link key={a.id} to="/approvals" className="hover:bg-muted flex items-start gap-3 rounded-xl p-2">
                  <span className="mt-0.5 grid size-7 shrink-0 place-items-center rounded-lg bg-rose-100 text-rose-700"><ShieldCheck className="size-3.5" /></span>
                  <span className="min-w-0"><span className="block truncate text-sm">{a.title}</span><span className="text-muted-foreground text-xs">{ago(a.createdAt)}</span></span>
                </Link>
              ))}
              {(approvals.data ?? []).length === 0 && <p className="text-muted-foreground text-sm">All clear ✨</p>}
            </div>
          </div>
        </div>
      </div>

      <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[
          { label: 'Workflows', value: s?.workflows ?? 0, to: '/workflows' },
          { label: 'Total runs', value: s?.runs ?? 0, to: '/runs' },
          { label: 'AI providers', value: s?.providers ?? 0, to: '/providers' },
          { label: 'Waiting approval', value: s?.runsByStatus?.waiting_approval ?? 0, to: '/approvals' },
        ].map((c, i) => (
          <Link key={c.label} to={c.to} className="rounded-3xl bg-background p-5 shadow-soft">
            <p className="text-muted-foreground text-sm">{c.label}</p>
            <p className="mt-1 text-3xl font-semibold">{c.value}</p>
            <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-muted"><div className={cn('h-full rounded-full', ['bg-orange-500', 'bg-violet-500', 'bg-emerald-500', 'bg-amber-500'][i])} style={{ width: `${Math.min(100, Number(c.value) * 10)}%` }} /></div>
          </Link>
        ))}
      </div>
    </div>
  )
}
