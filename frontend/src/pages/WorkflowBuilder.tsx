import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  addEdge, Background, BackgroundVariant, MiniMap, ReactFlow, ReactFlowProvider, useEdgesState, useNodesState, useReactFlow, useViewport,
  type Connection, type Edge,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { ArrowLeft, Maximize, Minus, Play, Plus, ShieldCheck, ShieldAlert, Upload, Save } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { NODE_META } from '@/lib/nodeMeta'
import type { FlowNode, NodeType, Provider, Workflow } from '@/lib/types'
import { FlowNodeCard } from '@/components/workflow/FlowNodeCard'
import { NodeConfigPanel } from '@/components/workflow/NodeConfigPanel'
import { fromFlow, lint, newNode, toFlow, type FPNode } from '@/components/workflow/convert'

const nodeTypes = { fp: FlowNodeCard }
const PALETTE: NodeType[] = ['trigger', 'validate', 'action', 'ai_process', 'if_else', 'approval', 'notify']

function ZoomControls() {
  const { zoomIn, zoomOut, fitView } = useReactFlow()
  const { zoom } = useViewport()
  return (
    <div className="flex items-center gap-1 rounded-xl border bg-background px-1 py-0.5">
      <Button variant="ghost" size="icon-sm" onClick={() => zoomOut()} aria-label="Zoom out"><Minus /></Button>
      <span className="w-12 text-center text-xs tabular-nums">{Math.round(zoom * 100)}%</span>
      <Button variant="ghost" size="icon-sm" onClick={() => zoomIn()} aria-label="Zoom in"><Plus /></Button>
      <Button variant="ghost" size="icon-sm" onClick={() => fitView({ padding: 0.15 })} aria-label="Fit view"><Maximize /></Button>
    </div>
  )
}

function Builder({ wf }: { wf: Workflow }) {
  const nav = useNavigate()
  const initial = useMemo(() => toFlow(wf.definition), [wf])
  const [nodes, setNodes, onNodesChange] = useNodesState<FPNode>(initial.nodes)
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>(initial.edges)
  const [selected, setSelected] = useState<string | null>(null)
  const [name, setName] = useState(wf.name)
  const [current, setCurrent] = useState(wf)
  const [handlers, setHandlers] = useState<string[]>([])
  const [providers, setProviders] = useState<Provider[]>([])
  const [dirty, setDirty] = useState(false)
  const { screenToFlowPosition } = useReactFlow()

  useEffect(() => {
    api.providers().then(setProviders).catch(() => {})
    api.nodeHandlers().then(setHandlers).catch(() => {})
  }, [])

  const onConnect = useCallback((c: Connection) => {
    setEdges((es) => addEdge({ ...c, type: 'smoothstep', label: c.sourceHandle ?? undefined }, es))
    setDirty(true)
  }, [setEdges])

  const selectedNode = nodes.find((n) => n.id === selected)?.data.node

  const updateNode = (n: FlowNode) => {
    setNodes((ns) => ns.map((x) => (x.id === n.id ? { ...x, data: { ...x.data, node: n } } : x)))
    setDirty(true)
  }
  const deleteNode = (id: string) => {
    setNodes((ns) => ns.filter((n) => n.id !== id))
    setEdges((es) => es.filter((e) => e.source !== id && e.target !== id))
    setSelected(null)
    setDirty(true)
  }
  const addNode = (type: NodeType) => {
    const pos = screenToFlowPosition({ x: window.innerWidth / 2, y: window.innerHeight / 2 })
    const n = newNode(type, nodes.map((x) => x.id), pos)
    setNodes((ns) => [...ns, { id: n.id, type: 'fp', position: pos, data: { node: n } }])
    setSelected(n.id)
    setDirty(true)
  }

  // Save Draft = PUT (server checks DAG + node types, signs, disables).
  // Publish = save, then POST /publish (strict server validation + Ed25519
  // signing). Client lint is UX only; the server is authoritative.
  const { can } = useAuth()
  const canEdit = can('workflows:edit'), canPublish = can('workflows:publish'), canRun = can('workflows:run')
  const save = async (publish: boolean) => {
    const def = fromFlow(nodes, edges)
    const problems = lint(def)
    if (publish && problems.length) { problems.forEach((p) => toast.warning(p)); return }
    try {
      let w = await api.updateWorkflow(wf.id, { name, definition: def })
      if (publish) w = await api.publishWorkflow(wf.id)
      setCurrent(w)
      setDirty(false)
      toast.success(publish ? 'Published and signed' : 'Draft saved and signed')
    } catch (e) { toast.error((e as Error).message) }
  }
  const run = async () => {
    if (dirty) { toast.warning('Save first: runs use the signed, saved definition'); return }
    const raw = window.prompt('Run input (JSON)', '{}')
    if (raw === null) return
    try {
      const r = await api.startRun(wf.id, JSON.parse(raw))
      nav(`/runs/${r.id}`)
    } catch (e) { toast.error((e as Error).message) }
  }

  return (
    <div className="flex h-svh flex-col">
      <header className="flex items-center gap-3 border-b bg-background px-4 py-2.5">
        <Button variant="ghost" size="icon-sm" asChild><Link to="/workflows" aria-label="Back"><ArrowLeft /></Link></Button>
        <Input aria-label="Workflow name" value={name} onChange={(e) => { setName(e.target.value); setDirty(true) }} className="h-8 w-72 border-transparent font-medium shadow-none hover:border-input" />
        <Badge variant={current.enabled ? 'default' : 'secondary'}>{current.enabled ? 'Published' : 'Draft'}</Badge>
        {current.signature
          ? <Badge variant="outline" className="gap-1 text-emerald-700" title={`Ed25519 · key ${current.signingKeyId}`}><ShieldCheck className="size-3" />Signed</Badge>
          : <Badge variant="outline" className="gap-1 text-amber-700"><ShieldAlert className="size-3" />Unsigned</Badge>}
        {dirty && <span className="text-muted-foreground text-xs">Unsaved changes</span>}
        <div className="ml-auto flex items-center gap-2">
          <ZoomControls />
          {canRun && <Button variant="outline" size="sm" onClick={run}><Play />Run</Button>}
          {canEdit && <Button variant="outline" size="sm" onClick={() => save(false)}><Save />Save Draft</Button>}
          {canPublish && <Button size="sm" className="bg-orange-500 text-white hover:bg-orange-600" onClick={() => save(true)}><Upload />Publish</Button>}
        </div>
      </header>
      <div className="flex min-h-0 flex-1">
        <div className="relative flex-1 bg-cream">
          <div className="absolute top-3 left-3 z-10 flex flex-col gap-1 rounded-2xl border bg-background/95 p-2 shadow-soft" aria-label="Add node">
            <p className="text-muted-foreground px-1 pb-1 text-[10px] font-medium uppercase">Add node</p>
            {PALETTE.map((t) => {
              const M = NODE_META[t]
              return (
                <button key={t} onClick={() => addNode(t)} className="hover:bg-muted flex items-center gap-2 rounded-lg px-2 py-1 text-left text-xs">
                  <span className={`grid size-5 place-items-center rounded-md ${M.chip}`}><M.icon className="size-3" /></span>{M.label}
                </button>
              )
            })}
          </div>
          <ReactFlow
            nodes={nodes} edges={edges} nodeTypes={nodeTypes}
            onNodesChange={(c) => { onNodesChange(c); if ([...c].some((x) => x.type === "position" || x.type === "remove")) setDirty(true) }}
            onEdgesChange={(c) => { onEdgesChange(c); if ([...c].some((x) => x.type === "remove")) setDirty(true) }}
            onConnect={onConnect}
            onNodeClick={(_, n) => setSelected(n.id)}
            onPaneClick={() => setSelected(null)}
            fitView fitViewOptions={{ padding: 0.15 }}
            defaultEdgeOptions={{ type: 'smoothstep' }}
            proOptions={{ hideAttribution: true }}
            minZoom={0.2}
          >
            <Background variant={BackgroundVariant.Dots} gap={18} size={1.5} color="oklch(0.75 0.02 85)" />
            <MiniMap pannable zoomable className="!rounded-xl !border" />
          </ReactFlow>
        </div>
        {selectedNode && (
          <NodeConfigPanel key={selectedNode.id} node={selectedNode} handlers={handlers} providers={providers}
            onChange={updateNode} onDelete={() => deleteNode(selectedNode.id)} onClose={() => setSelected(null)} />
        )}
      </div>
    </div>
  )
}

export default function WorkflowBuilderPage() {
  const { id = '' } = useParams()
  const [wf, setWf] = useState<Workflow | null>(null)
  const [err, setErr] = useState('')
  useEffect(() => { api.workflow(id).then(setWf).catch((e: Error) => setErr(e.message)) }, [id])
  if (err) return <div className="p-8"><p className="text-destructive">Could not load workflow: {err}</p><Link className="text-sm underline" to="/workflows">Back</Link></div>
  if (!wf) return <div className="text-muted-foreground p-8">Loading…</div>
  return <ReactFlowProvider><Builder wf={wf} /></ReactFlowProvider>
}
