import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, createEvent, fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import WorkflowBuilderPage from '@/pages/WorkflowBuilder'
import { StaticAuthProvider } from '@/lib/auth'
import { CONFIG_SCHEMAS, nodeIdFromServerError, validateNodeConfig } from '@/components/workflow/schemas'
import { initHistory, push, redo, undo, HISTORY_LIMIT } from '@/components/workflow/history'
import { DND_MIME } from '@/components/workflow/convert'
import type { FlowNode } from '@/lib/types'

// jsdom cannot measure nodes, which makes the MiniMap re-render forever.
// Only the MiniMap is stubbed; the real React Flow canvas is used.
vi.mock('@xyflow/react', async (orig) => ({ ...(await orig<typeof import('@xyflow/react')>()), MiniMap: () => null }))

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'Content-Type': 'application/json' } })
afterEach(() => vi.restoreAllMocks())

const node = (type: FlowNode['type'], config: Record<string, unknown>): FlowNode => ({ id: 'n1', type, name: '', config, position: { x: 0, y: 0 } })

describe('zod config schemas', () => {
  it('has a schema for every node type', () => {
    for (const t of ['trigger', 'validate', 'identify', 'action', 'ai_process', 'ai_task', 'if_else', 'approval', 'notify']) {
      expect(CONFIG_SCHEMAS[t as FlowNode['type']]).toBeDefined()
    }
  })
  it('reports field errors', () => {
    expect(validateNodeConfig(node('ai_task', { prompt: ' ' })).prompt).toMatch(/prompt/)
    expect(validateNodeConfig(node('if_else', { path: 'rm -rf', operator: 'eq' })).path).toBeDefined()
    expect(validateNodeConfig(node('if_else', { path: '$input.type', operator: 'eq', value: 'x' }))).toEqual({})
    expect(validateNodeConfig(node('validate', { required: [] })).required).toBeDefined()
    expect(validateNodeConfig(node('validate', { required: ['bad field!'] })).required).toBeDefined()
    expect(validateNodeConfig(node('notify', {})).title).toMatch(/title or a message/)
    expect(validateNodeConfig(node('if_else', { path: '$input.x', operator: 'exec' })).operator).toBeDefined()
    expect(validateNodeConfig({ ...node('ai_process', {}), uses: 'sentry.plan' })).toEqual({})
  })
  it('maps server messages to node ids', () => {
    expect(nodeIdFromServerError('node "ai_task_1" (ai_task) needs config.prompt')).toBe('ai_task_1')
    expect(nodeIdFromServerError('workflow has a cycle')).toBeUndefined()
  })
})

describe('undo/redo history', () => {
  it('undoes, redoes and drops the redo stack on new edits', () => {
    let h = initHistory(0)
    h = push(push(h, 1), 2)
    h = undo(h)
    expect(h.present).toBe(1)
    h = redo(h)
    expect(h.present).toBe(2)
    h = push(undo(h), 9)
    expect(h.future).toEqual([])
    expect(undo(initHistory(5))).toEqual(initHistory(5))
  })
  it('is bounded', () => {
    let h = initHistory(0)
    for (let i = 1; i <= HISTORY_LIMIT + 50; i++) h = push(h, i)
    expect(h.past.length).toBe(HISTORY_LIMIT)
  })
})

const wf = {
  id: 'wf1', name: 'Demo', description: '', enabled: false, createdAt: '', updatedAt: '', signature: 'sig', signingKeyId: 'wk1',
  definition: { nodes: [{ id: 'trigger', type: 'trigger', name: 'Start', position: { x: 0, y: 0 } }], edges: [] },
}
const editor = { sub: 'u1', roles: ['workflow_editor'], permissions: ['workflows:read', 'workflows:edit', 'workflows:publish', 'workflows:run'] }
const viewer = { sub: 'u2', roles: ['viewer'], permissions: ['workflows:read'] }

function mockApi(validate: { draft: string; publish: string } = { draft: 'ok', publish: 'ok' }) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const u = String(input)
    if (u.endsWith('/workflows/validate')) return json(validate)
    if (u.endsWith('/publish')) return json({ error: 'node "trigger" is not reachable' }, 422)
    if (u.includes('/workflows/wf1') && init?.method === 'PUT') return json({ ...wf, ...JSON.parse(String(init.body)) })
    if (u.includes('/workflows/wf1')) return json(wf)
    return json([])
  })
}

function renderBuilder(user = editor) {
  return render(
    <MemoryRouter initialEntries={['/workflows/wf1']}>
      <StaticAuthProvider user={user}><Routes><Route path="/workflows/:id" element={<WorkflowBuilderPage />} /></Routes></StaticAuthProvider>
    </MemoryRouter>,
  )
}

function drop(type: string) {
  const canvas = screen.getByTestId('canvas')
  const data = new Map<string, string>([[DND_MIME, type]])
  const dt = { types: [DND_MIME], getData: (k: string) => data.get(k) ?? '', setData: () => {}, dropEffect: 'none', effectAllowed: 'all' }
  const over = createEvent.dragOver(canvas, { dataTransfer: dt })
  fireEvent(canvas, over)
  const ev = createEvent.drop(canvas, { dataTransfer: dt, clientX: 300, clientY: 200 })
  fireEvent(canvas, ev)
}

describe('Workflow builder', () => {
  it('drops palette nodes onto the canvas, opens the config panel and undoes', async () => {
    mockApi()
    renderBuilder()
    expect(await screen.findByLabelText('Node palette')).toBeInTheDocument()
    expect(screen.getByText('AI Task')).toBeInTheDocument()
    expect(screen.getByText('Identify')).toBeInTheDocument()
    act(() => drop('ai_task'))
    expect(await screen.findByTestId('node-ai_task_1')).toBeInTheDocument()
    // zod error shown inline for the empty prompt
    expect(await screen.findByText('prompt is required')).toBeInTheDocument()
    // Unknown types are ignored
    act(() => drop('shell_exec'))
    expect(screen.queryByTestId('node-shell_exec_1')).toBeNull()
    await new Promise((r) => setTimeout(r, 350))
    await userEvent.click(screen.getByRole('button', { name: 'Undo' }))
    await waitFor(() => expect(screen.queryByTestId('node-ai_task_1')).toBeNull())
    await userEvent.click(screen.getByRole('button', { name: 'Redo' }))
    expect(await screen.findByTestId('node-ai_task_1')).toBeInTheDocument()
  })

  it('deletes the selected node from the panel', async () => {
    mockApi()
    renderBuilder()
    await screen.findByLabelText('Node palette')
    act(() => drop('notify'))
    await screen.findByTestId('node-notify_1')
    await userEvent.click(screen.getByRole('button', { name: /delete node/i }))
    await waitFor(() => expect(screen.queryByTestId('node-notify_1')).toBeNull())
  })

  it('surfaces server validation and publish errors inline', async () => {
    mockApi({ draft: 'ok', publish: 'node "trigger" (If/Else) needs config.path' })
    renderBuilder()
    expect(await screen.findByText(/publish blocked/i)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /publish/i }))
    expect(await screen.findByText(/save failed/i)).toBeInTheDocument()
    expect(screen.getByText(/not reachable/)).toBeInTheDocument()
  })

  it('is read-only for viewers (UX only; the API enforces)', async () => {
    mockApi()
    renderBuilder(viewer)
    expect(await screen.findByLabelText('Workflow name')).toBeInTheDocument()
    expect(screen.queryByLabelText('Node palette')).toBeNull()
    expect(screen.queryByRole('button', { name: /save draft/i })).toBeNull()
    expect(screen.queryByRole('button', { name: /publish/i })).toBeNull()
  })
})

describe('edge ports', () => {
  it('round-trips optional sourcePort/targetPort', async () => {
    const { toFlow, fromFlow } = await import('@/components/workflow/convert')
    const def = {
      nodes: [
        { id: 't', type: 'trigger' as const, name: 'T', position: { x: 0, y: 0 } },
        { id: 'a', type: 'action' as const, name: 'A', position: { x: 1, y: 1 } },
      ],
      edges: [{ from: 't', to: 'a', sourcePort: 'pass', targetPort: 'tests' }],
    }
    const f = toFlow(def)
    expect(fromFlow(f.nodes, f.edges).edges).toEqual(def.edges)
  })
})
