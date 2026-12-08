import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type DragEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  addEdge, Background, BackgroundVariant, MiniMap, ReactFlow, ReactFlowProvider, useEdgesState, useNodesState, useReactFlow, useViewport,
  type Connection, type Edge,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { AlertTriangle, ArrowLeft, Maximize, Minus, Play, Plus, Redo2, ShieldAlert, ShieldCheck, Trash2, Undo2, Upload, Save } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { NODE_META, PALETTE } from '@/lib/nodeMeta'
import type { FlowNode, NodeType, Provider, Workflow } from '@/lib/types'
import { FlowNodeCard } from '@/components/workflow/FlowNodeCard'
import { NodeConfigPanel } from '@/components/workflow/NodeConfigPanel'
import { DND_MIME, EDGE_STYLE, fromFlow, lint, newNode, toFlow, type FPNode } from '@/components/workflow/convert'
import { initHistory, push, redo as redoH, undo as undoH, type History } from '@/components/workflow/history'
import { nodeIdFromServerError } from '@/components/workflow/schemas'

const nodeTypes = { fp: FlowNodeCard }

type Snap = { nodes: FPNode[]; edges: Edge[] }
const clean = (s: Snap): Snap => ({
  nodes: s.nodes.map((n) => ({ ...n, selected: false, dragging: false })),
  edges: s.edges.map((e) => ({ ...e, selected: false })),
})

const sameSnap = (a: Snap, b: Snap) => JSON.stringify(a) === JSON.stringify(b)
const record = (h: History<Snap>, s: Snap) => (sameSnap(h.present, s) ? h : push(h, s))

function isTyping(t: EventTarget | null): boolean {
  const el = t as HTMLElement | null
  return !!el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable)
}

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
  const [version, setVersion] = useState(0)
  const [hist, setHist] = useState<History<Snap>>(() => initHistory(clean(initial)))
  const [server, setServer] = useState<{ draft: string; publish: string } | null>(null)
  const [saveError, setSaveError] = useState('')
  const { screenToFlowPosition } = useReactFlow()
  const { can } = useAuth()
  const canEdit = can('workflows:edit'), canPublish = can('workflows:publish'), canRun = can('workflows:run')
  const graph = useRef<Snap>({ nodes, edges })
  useLayoutEffect(() => { graph.current = { nodes, edges } }, [nodes, edges])

  useEffect(() => {
    api.providers().then(setProviders).catch(() => {})
    api.nodeHandlers().then(setHandlers).catch(() => {})
  }, [])

  /** Mark a user change: dirty + (debounced) history snapshot + server validation. */
  const changed = useCallback(() => { setDirty(true); setVersion((v) => v + 1) }, [])

  // Coalesce rapid edits (typing in the config panel) into one undo step.
  useEffect(() => {
    if (version === 0) return
    const t = setTimeout(() => setHist((h) => record(h, clean(graph.current))), 300)
    return () => clearTimeout(t)
  }, [version])

  // Server-side validation (authoritative) surfaced inline while editing.
  useEffect(() => {
    if (!canEdit) return
    const t = setTimeout(() => {
      api.validateWorkflow(fromFlow(graph.current.nodes, graph.current.edges)).then(setServer).catch(() => setServer(null))
    }, version === 0 ? 0 : 600)
    return () => clearTimeout(t)
  }, [version, canEdit])

  const histRef = useRef(hist)
  useLayoutEffect(() => { histRef.current = hist }, [hist])
  const restore = useCallback((h: History<Snap>) => {
    setHist(h)
    setNodes(h.present.nodes)
    setEdges(h.present.edges)
    setSelected(null)
    setDirty(true)
    setTimeout(() => api.validateWorkflow(fromFlow(h.present.nodes, h.present.edges)).then(setServer).catch(() => {}), 0)
  }, [setNodes, setEdges])
  const undo = useCallback(() => {
    const h = record(histRef.current, clean(graph.current)) // capture edits not yet snapshotted
    const n = undoH(h)
    if (n !== h) restore(n)
  }, [restore])
  const redo = useCallback(() => {
    const h = histRef.current
    const n = redoH(h)
    if (n !== h) restore(n)
  }, [restore])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || isTyping(e.target)) return
      const k = e.key.toLowerCase()
      if (k === 'z' && !e.shiftKey) { e.preventDefault(); undo() }
      else if ((k === 'z' && e.shiftKey) || k === 'y') { e.preventDefault(); redo() }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [undo, redo])

  const onConnect = useCallback((c: Connection) => {
    setEdges((es) => addEdge({ ...c, ...EDGE_STYLE, label: c.sourceHandle ?? undefined }, es))
    changed()
  }, [setEdges, changed])

  const selectedNode = nodes.find((n) => n.id === selected)?.data.node

  const updateNode = (n: FlowNode) => {
    setNodes((ns) => ns.map((x) => (x.id === n.id ? { ...x, data: { ...x.data, node: n } } : x)))
    changed()
  }
  const deleteNodes = (ids: string[]) => {
    if (!ids.length) return
    setNodes((ns) => ns.filter((n) => !ids.includes(n.id)))
    setEdges((es) => es.filter((e) => !ids.includes(e.source) && !ids.includes(e.target)))
    setSelected(null)
    changed()
  }
  const deleteSelection = () => {
    const nodeIds = nodes.filter((n) => n.selected).map((n) => n.id)
    const edgeIds = new Set(edges.filter((e) => e.selected).map((e) => e.id))
    if (edgeIds.size) setEdges((es) => es.filter((e) => !edgeIds.has(e.id)))
    if (nodeIds.length) deleteNodes(nodeIds)
    else if (edgeIds.size) changed()
  }
  const addNodeAt = (type: NodeType, pos: { x: number; y: number }) => {
    const n = newNode(type, nodes.map((x) => x.id), pos)
    setNodes((ns) => [...ns.map((x) => ({ ...x, selected: false })), { id: n.id, type: 'fp', position: pos, selected: true, data: { node: n } }])
    setSelected(n.id)
    changed()
  }
  const addNode = (type: NodeType) => addNodeAt(type, screenToFlowPosition({ x: window.innerWidth / 2, y: window.innerHeight / 2 }))

  const onDragOver = (e: DragEvent) => {
    if (!e.dataTransfer.types.includes(DND_MIME)) return
    e.preventDefault()
    e.dataTransfer.dropEffect = 'move'
  }
  const onDrop = (e: DragEvent) => {
    const type = e.dataTransfer.getData(DND_MIME) as NodeType
    if (!type || !(type in NODE_META)) return
    e.preventDefault()
    addNodeAt(type, screenToFlowPosition({ x: e.clientX, y: e.clientY }))
  }

  // Save Draft = PUT (server checks DAG + node types, signs, disables).
  // Publish = save, then POST /publish (strict server validation + Ed25519
  // signing). Client checks are UX only; the server is authoritative.
  const save = async (publish: boolean) => {
    const def = fromFlow(nodes, edges)
    const problems = lint(def)
    if (publish && problems.length) { setSaveError(problems.join(' · ')); return }
    try {
      let w = await api.updateWorkflow(wf.id, { name, definition: def })
      if (publish) w = await api.publishWorkflow(wf.id)
      setCurrent(w)
      setDirty(false)
      setSaveError('')
      toast.success(publish ? 'Published and signed' : 'Draft saved and signed')
    } catch (e) { setSaveError((e as Error).message) }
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

  const serverMsg = server && server.draft !== 'ok' ? server.draft : server && server.publish !== 'ok' ? server.publish : ''
  const errNode = serverMsg ? nodeIdFromServerError(serverMsg) : undefined
  const viewNodes = useMemo(() => nodes.map((n) => (n.id === errNode ? { ...n, data: { ...n.data, error: serverMsg } } : n)), [nodes, errNode, serverMsg])
  const hasSelection = nodes.some((n) => n.selected) || edges.some((e) => e.selected)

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
          {canEdit && (
            <div className="flex items-center gap-1 rounded-xl border bg-background px-1 py-0.5">
              <Button variant="ghost" size="icon-sm" onClick={undo} disabled={!hist.past.length && version === 0} aria-label="Undo" title="Undo (Ctrl+Z)"><Undo2 /></Button>
              <Button variant="ghost" size="icon-sm" onClick={redo} disabled={!hist.future.length} aria-label="Redo" title="Redo (Ctrl+Shift+Z)"><Redo2 /></Button>
              <Button variant="ghost" size="icon-sm" onClick={deleteSelection} disabled={!hasSelection} aria-label="Delete selected" title="Delete selected (Del)"><Trash2 /></Button>
            </div>
          )}
          <ZoomControls />
          {canRun && <Button variant="outline" size="sm" onClick={run}><Play />Run</Button>}
          {canEdit && <Button variant="outline" size="sm" onClick={() => save(false)}><Save />Save Draft</Button>}
          {canPublish && <Button size="sm" className="bg-orange-500 text-white hover:bg-orange-600" onClick={() => save(true)}><Upload />Publish</Button>}
        </div>
      </header>
      {(saveError || serverMsg) && (
        <div role="alert" aria-label="Validation" className={`flex items-start gap-2 border-b px-4 py-2 text-xs ${saveError || server?.draft !== 'ok' ? 'bg-destructive/5 text-destructive' : 'bg-amber-50 text-amber-800 dark:bg-amber-950/30 dark:text-amber-200'}`}>
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
          <div>
            {saveError && <p><b>Save failed:</b> {saveError}</p>}
            {!saveError && server?.draft !== 'ok' && <p><b>Cannot save:</b> {server?.draft}</p>}
            {!saveError && server?.draft === 'ok' && server.publish !== 'ok' && <p><b>Draft OK, publish blocked:</b> {server.publish}</p>}
          </div>
        </div>
      )}
      <div className="flex min-h-0 flex-1">
        <div className="relative flex-1 bg-cream" onDragOver={onDragOver} onDrop={onDrop} data-testid="canvas">
          {canEdit && (
            <div className="absolute top-3 left-3 z-10 flex flex-col gap-1 rounded-2xl border bg-background/95 p-2 shadow-soft" aria-label="Node palette">
              <p className="text-muted-foreground px-1 pb-1 text-[10px] font-medium uppercase">Drag onto canvas</p>
              {PALETTE.map((t) => {
                const M = NODE_META[t]
                return (
                  <button key={t} draggable onClick={() => addNode(t)} title={M.description}
                    onDragStart={(e) => { e.dataTransfer.setData(DND_MIME, t); e.dataTransfer.effectAllowed = 'move' }}
                    className="hover:bg-muted flex cursor-grab items-center gap-2 rounded-lg px-2 py-1 text-left text-xs active:cursor-grabbing">
                    <span className={`grid size-5 place-items-center rounded-md ${M.chip}`}><M.icon className="size-3" /></span>{M.label}
                  </button>
                )
              })}
            </div>
          )}
          <ReactFlow
            nodes={viewNodes} edges={edges} nodeTypes={nodeTypes}
            onNodesChange={(c) => { onNodesChange(c); if ([...c].some((x) => x.type === 'remove')) changed() }}
            onEdgesChange={(c) => { onEdgesChange(c); if ([...c].some((x) => x.type === 'remove')) changed() }}
            onNodeDragStop={() => changed()}
            onConnect={onConnect}
            onNodeClick={(_, n) => setSelected(n.id)}
            onPaneClick={() => setSelected(null)}
            nodesDraggable={canEdit} nodesConnectable={canEdit} elementsSelectable
            deleteKeyCode={canEdit ? ['Delete', 'Backspace'] : null}
            fitView fitViewOptions={{ padding: 0.15 }}
            defaultEdgeOptions={EDGE_STYLE}
            proOptions={{ hideAttribution: true }}
            minZoom={0.2}
          >
            <Background variant={BackgroundVariant.Dots} gap={18} size={1.5} color="oklch(0.75 0.02 85)" />
            <MiniMap pannable zoomable className="!rounded-xl !border" />
          </ReactFlow>
        </div>
        {selectedNode && (
          <NodeConfigPanel key={selectedNode.id} node={selectedNode} handlers={handlers} providers={providers}
            serverError={errNode === selectedNode.id ? serverMsg : undefined}
            onChange={updateNode} onDelete={() => deleteNodes([selectedNode.id])} onClose={() => setSelected(null)} />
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
