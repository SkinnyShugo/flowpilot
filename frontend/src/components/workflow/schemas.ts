import { z } from 'zod'
import type { FlowNode, NodeType } from '@/lib/types'

// Client-side config schemas: UX only. The server re-validates every save
// (DAG, node types, handlers) and strictly validates on publish.

const fieldName = z.string().trim().min(1).max(64).regex(/^[A-Za-z0-9_.-]+$/, 'letters, digits, _ . - only')
const path = z.string().trim().min(2, 'condition path is required').max(200)
  .regex(/^(\$input|[A-Za-z0-9_-]+)(\.[A-Za-z0-9_-]+)+$/, 'use $input.field or nodeId.field')
const engine = z.enum(['native', 'langchain']).optional()
const tool = z.strictObject({
  name: z.string().regex(/^[A-Za-z_][A-Za-z0-9_-]{0,63}$/, 'tool name: letters, digits, _ -'),
  description: z.string().max(1024).optional(),
  parameters: z.looseObject({ type: z.literal('object') }).optional(),
})
const tools = z.array(tool).max(16).optional()
const toolChoice = z.string().max(64).optional()
const aiEngine = <T extends z.ZodType<Record<string, unknown>>>(s: T) => s.refine(
  (c) => !(Array.isArray(c.tools) && c.tools.length > 0 && c.engine !== 'langchain'),
  { message: 'tools require the LangChain engine', path: ['tools'] })
const prompt = z.string().trim().min(1, 'prompt is required').max(20_000)

export const CONFIG_SCHEMAS: Record<NodeType, z.ZodType<Record<string, unknown>>> = {
  trigger: z.looseObject({ defaults: z.record(z.string(), z.unknown()).optional() }),
  validate: z.looseObject({ required: z.array(fieldName).min(1, 'add at least one required field').max(50) }),
  identify: z.looseObject({ fields: z.array(fieldName).max(20).optional() }),
  action: z.looseObject({}),
  ai_process: aiEngine(z.looseObject({
    prompt, engine, tools, toolChoice, system: z.string().max(5_000).optional(), model: z.string().max(120).optional(), provider: z.string().max(80).optional(),
    json: z.boolean().optional(), maxTokens: z.number().int().positive().max(200_000).optional(),
    temperature: z.number().min(0).max(2).optional(),
  })),
  ai_task: aiEngine(z.looseObject({
    prompt, engine, tools, toolChoice, system: z.string().max(5_000).optional(), model: z.string().max(120).optional(), provider: z.string().max(80).optional(),
    json: z.boolean().optional(),
  })),
  if_else: z.looseObject({
    path,
    operator: z.enum(['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'contains', 'in', 'truthy', 'falsy', 'exists']),
    value: z.unknown().optional(),
  }),
  approval: z.looseObject({ title: z.string().trim().min(1, 'title is required').max(200), summary: z.string().max(2_000).optional() }),
  notify: z.looseObject({ title: z.string().max(200).optional(), message: z.string().max(5_000).optional() })
    .refine((c) => !!(c.title?.trim() || c.message?.trim()), { message: 'set a title or a message', path: ['title'] }),
}

export type FieldErrors = Record<string, string>

/** Validate a node's config; returns field -> first error message. */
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

/** Map a server validation message ("node \"x\" ...") to the node id it names. */
export function nodeIdFromServerError(msg: string): string | undefined {
  return /node "([^"]+)"/.exec(msg)?.[1]
}
