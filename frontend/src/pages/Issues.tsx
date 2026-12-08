import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ExternalLink, Wand2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { PageHeader } from '@/components/layout/AppShell'
import { ago } from '@/components/StatusBadge'
import { api } from '@/lib/api'
import { safeHttpUrl } from '@/lib/safeUrl'
import type { Issue } from '@/lib/types'
import { cn } from '@/lib/utils'

const LEVEL: Record<string, string> = { fatal: 'bg-red-600', error: 'bg-red-500', warning: 'bg-amber-500', info: 'bg-sky-500' }
const KEY = 'flowpilot.sentry.scope'

export default function Issues() {
  const saved = JSON.parse(localStorage.getItem(KEY) ?? '{}') as { org?: string; project?: string; repo?: string }
  const [org, setOrg] = useState(saved.org ?? '')
  const [project, setProject] = useState(saved.project ?? '')
  const [repo, setRepo] = useState(saved.repo ?? '')
  const [issues, setIssues] = useState<Issue[]>([])
  const [err, setErr] = useState('')
  const [loading, setLoading] = useState(false)
  const nav = useNavigate()

  const load = async () => {
    localStorage.setItem(KEY, JSON.stringify({ org, project, repo }))
    setLoading(true)
    try { setIssues(await api.issues(org, project)); setErr('') } catch (e) { setErr((e as Error).message) } finally { setLoading(false) }
  }
  const autofix = async (is: Issue) => {
    if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) { toast.error('Set the target repo as owner/name'); return }
    const wf = (await api.workflows()).find((w) => w.template === 'sentry-autofix' && w.enabled) ?? (await api.workflows()).find((w) => w.template === 'sentry-autofix')
    if (!wf) { toast.error('Create a workflow from the Sentry autofix template first'); return }
    try {
      const r = await api.startRun(wf.id, { sentryOrg: org, sentryProject: project, issueId: is.id, repo, baseBranch: 'staging' })
      nav(`/runs/${r.id}`)
    } catch (e) { toast.error((e as Error).message) }
  }

  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Issues" subtitle="Unresolved Sentry issues, redacted server-side and ranked by impact. Autofix opens a PR into staging only." />
      <form className="mx-8 flex flex-wrap items-end gap-3 rounded-3xl bg-background p-4 shadow-soft" onSubmit={(e) => { e.preventDefault(); load() }}>
        <div className="space-y-1"><Label htmlFor="org">Sentry org</Label><Input id="org" value={org} onChange={(e) => setOrg(e.target.value)} placeholder="my-org" /></div>
        <div className="space-y-1"><Label htmlFor="project">Project</Label><Input id="project" value={project} onChange={(e) => setProject(e.target.value)} placeholder="my-project" /></div>
        <div className="space-y-1"><Label htmlFor="repo">Repo (owner/name)</Label><Input id="repo" value={repo} onChange={(e) => setRepo(e.target.value)} placeholder="SkinnyShugo/my-app" /></div>
        <Button type="submit" disabled={!org || !project || loading}>{loading ? 'Loading…' : 'Load issues'}</Button>
      </form>
      {err && <p className="text-destructive mx-8 mt-3 text-sm">{err}</p>}
      <div className="mx-8 mt-4 overflow-hidden rounded-3xl bg-background shadow-soft">
        <Table>
          <TableHeader><TableRow><TableHead>Issue</TableHead><TableHead>Impact</TableHead><TableHead>Events</TableHead><TableHead>Users</TableHead><TableHead>Last seen</TableHead><TableHead /></TableRow></TableHeader>
          <TableBody>
            {issues.map((is) => {
              const link = safeHttpUrl(is.permalink)
              return (
                <TableRow key={is.id}>
                  <TableCell className="max-w-md">
                    <div className="flex items-center gap-2"><span className={cn('size-2 shrink-0 rounded-full', LEVEL[is.level] ?? 'bg-zinc-400')} /><code className="text-muted-foreground text-xs">{is.shortId}</code>{is.substatus === 'regressed' && <span className="rounded bg-rose-100 px-1 text-[10px] text-rose-700">regressed</span>}</div>
                    <p className="truncate font-medium">{is.title}</p>
                    <p className="text-muted-foreground truncate text-xs">{is.culprit}</p>
                  </TableCell>
                  <TableCell><div className="flex items-center gap-2"><div className="h-1.5 w-20 overflow-hidden rounded-full bg-muted"><div className="h-full bg-orange-500" style={{ width: `${is.impact}%` }} /></div><span className="text-xs tabular-nums">{Math.round(is.impact)}</span></div></TableCell>
                  <TableCell className="tabular-nums">{is.count}</TableCell>
                  <TableCell className="tabular-nums">{is.userCount}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">{ago(is.lastSeen)}</TableCell>
                  <TableCell className="text-right whitespace-nowrap">
                    {link && <Button variant="ghost" size="icon-sm" asChild><a href={link} target="_blank" rel="noreferrer noopener" aria-label="Open in Sentry"><ExternalLink /></a></Button>}
                    <Button size="sm" variant="outline" onClick={() => autofix(is)}><Wand2 />Autofix</Button>
                  </TableCell>
                </TableRow>
              )
            })}
            {issues.length === 0 && <TableRow><TableCell colSpan={6} className="text-muted-foreground py-10 text-center">Enter an org and project, then load issues.</TableCell></TableRow>}
          </TableBody>
        </Table>
      </div>
    </div>
  )
}
