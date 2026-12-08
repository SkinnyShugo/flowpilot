import type { Edge, Node } from '@xyflow/react'
import type { Definition, FlowNode, NodeType } from '@/lib/types'
import { validateNodeConfig } from './schemas'

export type FPNodeData = { node: FlowNode; status?: string; error?: string }

/** Orange, animated connections (Opero style). */
export const EDGE_STYLE = { type: 'smoothstep', animated: true, style: { stroke: 'var(--color-orange-500)', strokeWidth: 2 } } as const

export const DND_MIME = 'application/x-flowpilot-node'
export type FPNode = Node<FPNodeData, 'fp'>

export function toFlow(def: Definition, statuses: Record<string, string> = {}): { nodes: FPNode[]; edges: Edge[] } {
  return {
    nodes: def.nodes.map((n) => ({ id: n.id, type: 'fp', position: n.position ?? { x: 0, y: 0 }, data: { node: n, status: statuses[n.id] } })),
    edges: def.edges.map((e) => ({
      id: `${e.from}->${e.to}${e.branch ? `:${e.branch}` : ''}`,
      source: e.from,
      target: e.to,
      sourceHandle: e.branch ?? null,
      label: e.branch,
      data: e.sourcePort || e.targetPort ? { sourcePort: e.sourcePort, targetPort: e.targetPort } : undefined,
      ...EDGE_STYLE,
      animated: statuses[e.from] === 'running' || EDGE_STYLE.animated,
    })),
  }
}

export function fromFlow(nodes: FPNode[], edges: Edge[]): Definition {
  return {
    nodes: nodes.map((n) => ({ ...n.data.node, id: n.id, position: { x: Math.round(n.position.x), y: Math.round(n.position.y) } })),
    edges: edges.map((e) => {
      const branch = e.sourceHandle === 'true' || e.sourceHandle === 'false' ? e.sourceHandle : undefined
      const ports = (e.data ?? {}) as { sourcePort?: string; targetPort?: string }
      return {
        from: e.source,
        to: e.target,
        ...(branch ? { branch } : {}),
        ...(ports.sourcePort ? { sourcePort: ports.sourcePort } : {}),
        ...(ports.targetPort ? { targetPort: ports.targetPort } : {}),
      }
    }),
  }
}

export function newNode(type: NodeType, existing: string[], position: { x: number; y: number }): FlowNode {
  let i = 1
  while (existing.includes(`${type}_${i}`)) i++
  const defaults: Partial<Record<NodeType, Record<string, unknown>>> = {
    validate: { required: [] },
    if_else: { path: '$input.', operator: 'eq', value: '' },
    ai_process: { prompt: '', json: false },
    ai_task: { prompt: '', json: true },
    identify: { fields: ['name', 'email'] },
    approval: { title: 'Review required', summary: '' },
    notify: { title: '', message: '' },
  }
  return { id: `${type}_${i}`, type, name: '', config: defaults[type] ?? {}, position }
}

/** Client-side sanity checks for UX only. The server re-validates (DAG, branches, handlers) and signs. */
export function lint(def: Definition): string[] {
  const errs: string[] = []
  const ids = new Set(def.nodes.map((n) => n.id))
  if (!def.nodes.some((n) => n.type === 'trigger')) errs.push('Add a Trigger node')
  for (const e of def.edges) if (!ids.has(e.from) || !ids.has(e.to)) errs.push(`Edge ${e.from} → ${e.to} points to a missing node`)
  for (const n of def.nodes.filter((n) => n.type === 'if_else')) {
    const out = def.edges.filter((e) => e.from === n.id)
    if (out.some((e) => !e.branch)) errs.push(`${n.id}: If/Else edges must leave from the true or false handle`)
  }
  for (const n of def.nodes) {
    for (const [k, m] of Object.entries(validateNodeConfig(n))) errs.push(`${n.id}: ${k === '_' ? '' : k + ' — '}${m}`)
  }
  return errs
}
