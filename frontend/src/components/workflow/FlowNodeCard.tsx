import { Handle, Position, type NodeProps } from '@xyflow/react'
import { NODE_META, STATUS_STYLE } from '@/lib/nodeMeta'
import { cn } from '@/lib/utils'
import type { FPNode } from './convert'

function summary(n: FPNode['data']['node']): string[] {
  const c = n.config ?? {}
  switch (n.type) {
    case 'validate': return ((c.required as string[]) ?? []).map((f) => `• ${f}`)
    case 'if_else': return [`${c.path ?? '?'} ${c.operator ?? 'truthy'} ${c.value === undefined || c.value === '' ? '' : JSON.stringify(c.value)}`.trim()]
    case 'identify': return ((c.fields as string[]) ?? []).map((f) => `→ ${f}`)
    case 'ai_task':
    case 'ai_process': return [String(c.prompt ?? '').slice(0, 70) + (String(c.prompt ?? '').length > 70 ? '…' : '')]
    case 'approval': return ['Human decision required']
    default: return n.uses ? [n.uses] : []
  }
}

export function FlowNodeCard({ data, selected }: NodeProps<FPNode>) {
  const n = data.node
  const meta = NODE_META[n.type] ?? NODE_META.action
  const Icon = meta.icon
  const lines = summary(n).filter(Boolean)
  return (
    <div className={cn('w-60 rounded-2xl border-2 p-3 shadow-soft transition-shadow', meta.accent, selected && 'ring-2 ring-orange-400 ring-offset-2 ring-offset-transparent', data.error && 'border-destructive')} data-testid={`node-${n.id}`}>
      {n.type !== 'trigger' && <Handle type="target" position={Position.Left} />}
      <div className="flex items-center gap-2">
        <span className={cn('inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-[11px] font-medium', meta.chip)}><Icon className="size-3" />{meta.label}</span>
        {data.status && <span className={cn('ml-auto rounded-md px-1.5 py-0.5 text-[10px] font-medium', STATUS_STYLE[data.status])}>{data.status.replace('_', ' ')}</span>}
      </div>
      <p className="mt-2 text-sm leading-snug font-medium">{n.name || n.id}</p>
      {data.error && <p className="text-destructive mt-1 text-[11px] leading-tight" title={data.error}>⚠ {data.error}</p>}
      {lines.length > 0 && (
        <div className="text-muted-foreground mt-1.5 space-y-0.5 font-mono text-[11px] leading-tight">
          {lines.slice(0, 5).map((l) => <p key={l} className="truncate">{l}</p>)}
        </div>
      )}
      {n.type === 'if_else' ? (
        <>
          <Handle id="true" type="source" position={Position.Right} style={{ top: '35%', background: 'var(--color-emerald-500)' }} />
          <Handle id="false" type="source" position={Position.Right} style={{ top: '75%', background: 'var(--color-rose-500)' }} />
          <span className="absolute top-[35%] -right-9 -translate-y-1/2 text-[10px] font-medium text-emerald-600">true</span>
          <span className="absolute top-[75%] -right-9 -translate-y-1/2 text-[10px] font-medium text-rose-600">false</span>
        </>
      ) : (
        <Handle type="source" position={Position.Right} />
      )}
    </div>
  )
}
