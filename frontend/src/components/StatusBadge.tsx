import { STATUS_STYLE } from '@/lib/nodeMeta'
import { cn } from '@/lib/utils'

export function StatusBadge({ status }: { status: string }) {
  return <span className={cn('inline-flex rounded-md px-2 py-0.5 text-xs font-medium capitalize', STATUS_STYLE[status] ?? STATUS_STYLE.pending)}>{status.replace('_', ' ')}</span>
}

export function ago(iso?: string) {
  if (!iso) return ''
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  if (s < 60) return `${Math.round(s)}s ago`
  if (s < 3600) return `${Math.round(s / 60)}m ago`
  if (s < 86400) return `${Math.round(s / 3600)}h ago`
  return `${Math.round(s / 86400)}d ago`
}
