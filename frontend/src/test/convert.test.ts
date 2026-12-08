import { describe, expect, it } from 'vitest'
import { fromFlow, lint, newNode, toFlow } from '@/components/workflow/convert'
import type { Definition } from '@/lib/types'

const def: Definition = {
  nodes: [
    { id: 'trigger', type: 'trigger', name: 'T', position: { x: 0, y: 0 } },
    { id: 'cond', type: 'if_else', name: 'C', config: { path: '$input.type', operator: 'eq', value: 'x' }, position: { x: 1, y: 1 } },
    { id: 'a', type: 'action', name: 'A', position: { x: 2, y: 2 } },
    { id: 'b', type: 'action', name: 'B', position: { x: 3, y: 3 } },
  ],
  edges: [
    { from: 'trigger', to: 'cond' },
    { from: 'cond', to: 'a', branch: 'true' },
    { from: 'cond', to: 'b', branch: 'false' },
  ],
}

describe('workflow conversion', () => {
  it('round-trips definitions including If/Else branches', () => {
    const { nodes, edges } = toFlow(def)
    expect(edges.find((e) => e.target === 'a')?.sourceHandle).toBe('true')
    expect(fromFlow(nodes, edges)).toEqual(def)
  })
  it('marks node statuses for run views', () => {
    const { nodes } = toFlow(def, { a: 'succeeded' })
    expect(nodes.find((n) => n.id === 'a')?.data.status).toBe('succeeded')
  })
  it('lints missing trigger, dangling edges and unbranched If/Else edges', () => {
    const bad: Definition = { nodes: [def.nodes[1]], edges: [{ from: 'cond', to: 'ghost' }] }
    const errs = lint(bad)
    expect(errs.join('\n')).toMatch(/Trigger/)
    expect(errs.join('\n')).toMatch(/missing node/)
    expect(errs.join('\n')).toMatch(/true or false/)
    expect(lint(def)).toEqual([])
  })
  it('generates unique ids for new nodes', () => {
    expect(newNode('validate', ['validate_1'], { x: 0, y: 0 }).id).toBe('validate_2')
  })
})
