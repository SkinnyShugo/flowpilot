import { useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { Background, BackgroundVariant, ReactFlow, ReactFlowProvider } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { ArrowLeft, Ban } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { StatusBadge, ago } from '@/components/StatusBadge'
import { LogPanel, useRunLogs } from '@/components/LogPanel'
import { FlowNodeCard } from '@/components/workflow/FlowNodeCard'
import { toFlow } from '@/components/workflow/convert'
import { api } from '@/lib/api'
import type { AuditEntry, Run, Workflow } from '@/lib/types'

const nodeTypes = { fp: FlowNodeCard }
const LIVE = new Set(['pending', 'running', 'waiting_approval'])

export default function RunDetail() {
  const { id = '' } = useParams()
  const [run, setRun] = useState<Run>()
  const [wf, setWf] = useState<Workflow>()
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [err, setErr] = useState('')
  const live = !run || LIVE.has(run.status)
  const logs = useRunLogs(id, live)

  useEffect(() => {
    let stop = false
    const tick = async () => {
      try {
        const r = await api.run(id)
        setRun(r)
        if (!wf) setWf(await api.workflow(r.workflowId))
        api.runAudit(id).then(setAudit).catch(() => {})
        if (!stop && LIVE.has(r.status)) setTimeout(tick, 2500)
      } catch (e) { setErr((e as Error).message) }
    }
    tick()
    return () => { stop = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id])

  const statuses = useMemo(() => Object.fromEntries(Object.entries(run?.steps ?? {}).map(([k, v]) => [k, v.status])), [run])
  const flow = useMemo(() => (wf ? toFlow(wf.definition, statuses) : { nodes: [], edges: [] }), [wf, statuses])
  if (err) return <p className="text-destructive p-8">{err}</p>
  if (!run) return <p className="text-muted-foreground p-8">Loading…</p>
  const nodeIds = Object.keys(run.steps ?? {})
  const errorsOnly = (l: { level: string }) => l.level === 'error' || l.level === 'warn'
  const ai = (l: { nodeId?: string }) => !!l.nodeId && wf?.definition.nodes.find((n) => n.id === l.nodeId)?.type === 'ai_process'

  return (
    <div className="flex h-svh flex-col bg-cream">
      <header className="flex flex-wrap items-center gap-3 border-b bg-background px-6 py-3">
        <Button variant="ghost" size="icon-sm" asChild><Link to="/runs" aria-label="Back"><ArrowLeft /></Link></Button>
        <div>
          <p className="font-semibold">{wf?.name ?? 'Run'} <span className="text-muted-foreground font-mono text-xs">{run.id.slice(0, 8)}</span></p>
          <p className="text-muted-foreground text-xs">started {ago(run.createdAt)}{run.error && <> · <span className="text-destructive">{run.error}</span></>}</p>
        </div>
        <StatusBadge status={run.status} />
        <div className="ml-auto flex gap-2">
          {run.status === 'waiting_approval' && <Button asChild size="sm" className="bg-orange-500 text-white hover:bg-orange-600"><Link to="/approvals">Review approval</Link></Button>}
          {LIVE.has(run.status) && <Button variant="outline" size="sm" onClick={() => api.cancelRun(run.id).then(() => toast.success('Cancelled')).catch((e) => toast.error(e.message))}><Ban />Cancel</Button>}
        </div>
      </header>
      <Tabs defaultValue="grid" className="flex min-h-0 flex-1 flex-col p-4">
        <TabsList><TabsTrigger value="grid">Log grid</TabsTrigger><TabsTrigger value="graph">Graph</TabsTrigger><TabsTrigger value="steps">Steps</TabsTrigger><TabsTrigger value="audit">Audit</TabsTrigger></TabsList>
        <TabsContent value="grid" className="grid min-h-0 flex-1 grid-cols-1 grid-rows-4 gap-3 lg:grid-cols-2 lg:grid-rows-2">
          <LogPanel title="all output" logs={logs} />
          <LogPanel title="errors & warnings" logs={logs} filter={errorsOnly} />
          <LogPanel title="ai jobs" logs={logs} filter={ai} />
          <LogPanel title={`node: ${nodeIds.at(-1) ?? '-'}`} logs={logs} filter={(l) => l.nodeId === nodeIds.at(-1)} />
        </TabsContent>
        <TabsContent value="graph" className="min-h-0 flex-1 overflow-hidden rounded-2xl border bg-background">
          <ReactFlowProvider>
            <ReactFlow nodes={flow.nodes} edges={flow.edges} nodeTypes={nodeTypes} fitView nodesDraggable={false} nodesConnectable={false} proOptions={{ hideAttribution: true }}>
              <Background variant={BackgroundVariant.Dots} gap={18} size={1.5} />
            </ReactFlow>
          </ReactFlowProvider>
        </TabsContent>
        <TabsContent value="steps" className="min-h-0 flex-1 overflow-auto">
          <div className="grid gap-3 md:grid-cols-2">
            {Object.values(run.steps ?? {}).map((s) => (
              <div key={s.nodeId} className="rounded-2xl bg-background p-4 shadow-soft">
                <div className="flex items-center justify-between"><code className="text-sm">{s.nodeId}</code><StatusBadge status={s.status} /></div>
                <p className="text-muted-foreground mt-1 text-xs">attempts {s.attempts}</p>
                {s.error && <p className="text-destructive mt-2 text-xs">{s.error}</p>}
                {s.output && <pre className="bg-muted mt-2 max-h-48 overflow-auto rounded-lg p-2 text-[11px]">{JSON.stringify(s.output, null, 2)}</pre>}
              </div>
            ))}
          </div>
        </TabsContent>
        <TabsContent value="audit" className="min-h-0 flex-1 overflow-auto">
          <div className="space-y-2">
            {audit.map((a) => (
              <div key={a.id} className="rounded-xl bg-background p-3 text-sm shadow-soft">
                <b>{a.action}</b> by <code>{a.actorKind}:{a.actorId}</code> on <code>{a.resource}</code> <span className="text-muted-foreground text-xs">{ago(a.time)}</span>
              </div>
            ))}
            {audit.length === 0 && <p className="text-muted-foreground text-sm">No audit entries for this run.</p>}
          </div>
        </TabsContent>
      </Tabs>
    </div>
  )
}
