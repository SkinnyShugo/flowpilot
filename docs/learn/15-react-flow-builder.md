# 15 — The React Flow builder

> **Course:** [index](00-index.md) · previous: [14](14-react-app-auth.md) · next: [16 — Dashboard, approvals and logs](16-dashboard-approvals-logs.md)

## Learning goals

- Use `@xyflow/react` nodes, edges, handles and `screenToFlowPosition`.
- Implement HTML5 drag-and-drop from a palette onto a canvas.
- Build undo/redo with immutable snapshots, and debounce edits into one step.
- Validate forms with zod on the client and show *server* errors inline.

## Files covered

| File | What it does |
|---|---|
| `frontend/src/pages/WorkflowBuilder.tsx` | the builder page |
| `frontend/src/components/workflow/history.ts` | undo/redo stack |
| `frontend/src/components/workflow/schemas.ts` | zod schemas per node type |
| `frontend/src/components/workflow/convert.ts` | API definition ↔ React Flow, edge style |

## Concepts first

**React Flow** renders `nodes` (id, position, data) and `edges` (source,
target, optional `sourceHandle`). It works in *flow* coordinates; the mouse
gives *screen* coordinates — `screenToFlowPosition` converts (accounts for pan
and zoom).

**HTML5 drag-and-drop.** `onDragStart` puts data in `dataTransfer` under a
MIME type; the drop target must call `preventDefault()` in `onDragOver` to
allow dropping, then reads the data in `onDrop`.

**Immutability.** Never mutate state; create new arrays/objects
(`[...past, present]`). Snapshots can then be compared by reference and
stored safely for undo.

**Debounce.** `setTimeout` + clear on the next change: only the last change in
a 300 ms burst runs. Typing "hello" becomes one undo step, not five.

**zod.** Declare a schema (`z.string().min(1).max(200)`), call
`schema.safeParse(value)`, get typed data or a list of issues with paths.

## The code, walked through

### Undo/redo as a pure data structure

<!-- excerpt path="frontend/src/components/workflow/history.ts" from="export interface History<T>" to="^}$" -->
`frontend/src/components/workflow/history.ts` lines 2–8

```ts
export interface History<T> { past: T[]; present: T; future: T[] }

export const HISTORY_LIMIT = 100

export function initHistory<T>(present: T): History<T> {
  return { past: [], present, future: [] }
}
```
<!-- /excerpt -->

<!-- excerpt path="frontend/src/components/workflow/history.ts" from="export function push<T>(" to="^export function redo" -->
`frontend/src/components/workflow/history.ts` lines 10–20

```ts
export function push<T>(h: History<T>, next: T): History<T> {
  if (next === h.present) return h
  return { past: [...h.past, h.present].slice(-HISTORY_LIMIT), present: next, future: [] }
}

export function undo<T>(h: History<T>): History<T> {
  if (!h.past.length) return h
  return { past: h.past.slice(0, -1), present: h.past[h.past.length - 1], future: [h.present, ...h.future] }
}

export function redo<T>(h: History<T>): History<T> {
```
<!-- /excerpt -->

`push` drops the redo branch (`future: []`) and caps history at 100 snapshots
(bounded memory). `undo` moves `present` to the front of `future`. Pure
functions — trivially unit-tested.

### Wiring history and server validation

<!-- excerpt path="frontend/src/pages/WorkflowBuilder.tsx" from="  const changed = useCallback(" to="^  }, \[version, canEdit\]\)" -->
`frontend/src/pages/WorkflowBuilder.tsx` lines 79–95

```tsx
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
```
<!-- /excerpt -->

Every edit calls `changed()`, bumping `version`. Two debounced effects react:
a history snapshot after 300 ms, and a call to `POST /workflows/validate` after
600 ms. The server's answer (draft and publish errors) is shown on the node it
names — the server is authoritative, the zod check is just faster feedback.

### Drag-and-drop

<!-- excerpt path="frontend/src/pages/WorkflowBuilder.tsx" from="  const onDragOver = (e: DragEvent)" to="^  }$" -->
`frontend/src/pages/WorkflowBuilder.tsx` lines 162–166

```tsx
  const onDragOver = (e: DragEvent) => {
    if (!e.dataTransfer.types.includes(DND_MIME)) return
    e.preventDefault()
    e.dataTransfer.dropEffect = 'move'
  }
```
<!-- /excerpt -->

<!-- excerpt path="frontend/src/pages/WorkflowBuilder.tsx" from="  const onDrop = (e: DragEvent)" to="^  }$" -->
`frontend/src/pages/WorkflowBuilder.tsx` lines 167–172

```tsx
  const onDrop = (e: DragEvent) => {
    const type = e.dataTransfer.getData(DND_MIME) as NodeType
    if (!type || !(type in NODE_META)) return
    e.preventDefault()
    addNodeAt(type, screenToFlowPosition({ x: e.clientX, y: e.clientY }))
  }
```
<!-- /excerpt -->

A private MIME type (`DND_MIME`) means dropping random text or files does
nothing; the type is checked against `NODE_META` before a node is created.

### Keyboard shortcuts

<!-- excerpt path="frontend/src/pages/WorkflowBuilder.tsx" from="    const onKey = (e: KeyboardEvent)" to="^  }, \[undo, redo\]\)" -->
`frontend/src/pages/WorkflowBuilder.tsx` lines 119–127

```tsx
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || isTyping(e.target)) return
      const k = e.key.toLowerCase()
      if (k === 'z' && !e.shiftKey) { e.preventDefault(); undo() }
      else if ((k === 'z' && e.shiftKey) || k === 'y') { e.preventDefault(); redo() }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [undo, redo])
```
<!-- /excerpt -->

Ignored while typing in an input (`isTyping`), so Ctrl+Z in a text field undoes
text, not the graph. The listener is removed in the cleanup function.

### Orange animated edges

<!-- excerpt path="frontend/src/components/workflow/convert.ts" from="export const EDGE_STYLE" lines="1" -->
`frontend/src/components/workflow/convert.ts` lines 8–8

```ts
export const EDGE_STYLE = { type: 'smoothstep', animated: true, style: { stroke: 'var(--color-orange-500)', strokeWidth: 2 } } as const
```
<!-- /excerpt -->

### Client-side schemas

<!-- excerpt path="frontend/src/components/workflow/schemas.ts" from="export function validateNodeConfig(" to="^}" -->
`frontend/src/components/workflow/schemas.ts` lines 39–51

```ts
export function validateNodeConfig(node: FlowNode): FieldErrors {
  if (node.uses) return {} // handler-backed nodes are configured by their handler
  const schema = CONFIG_SCHEMAS[node.type]
  if (!schema) return { _: `unknown node type ${node.type}` }
  const r = schema.safeParse(node.config ?? {})
  if (r.success) return {}
  const out: FieldErrors = {}
  for (const issue of r.error.issues) {
    const k = String(issue.path[0] ?? '_')
    out[k] ??= issue.message
  }
  return out
}
```
<!-- /excerpt -->

The first issue per field is shown under that field. Handler-backed nodes
(`uses: sentry.*`) are configured by their handler and skip client checks.

## Why it is designed this way

Snapshots of the whole (small) graph are simpler and less bug-prone than an
operation log. Server validation while editing removes the "it saved but won't
publish" surprise.

## Security notes

Client validation is UX. The server validates every save (DAG, types,
handlers), strictly validates and **signs** on publish, and re-validates on
every run (lesson 06). Node labels and config are rendered as text, never as
HTML.

## Try it

```bash
cd frontend && npm test -- --run src/test/builder.test.tsx
```

Break it: in `history.ts`, change `.slice(-HISTORY_LIMIT)` to nothing and add
a test that pushes 101 snapshots and expects `past.length === 100`.

## Recap

- React Flow + `screenToFlowPosition` + HTML5 DnD with a private MIME type.
- Undo/redo = pure, bounded snapshot stacks; debounce groups edits.
- zod for instant feedback; server validation for truth.
