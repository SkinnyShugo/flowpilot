import { useEffect, useRef, useState } from 'react'
import { api } from '@/lib/api'
import type { LogEntry } from '@/lib/types'
import { cn } from '@/lib/utils'

const LEVEL: Record<string, string> = { error: 'text-red-500', warn: 'text-amber-500', warning: 'text-amber-500', info: 'text-sky-500', debug: 'text-zinc-400' }

/** Polls /runs/{id}/logs?after=<lastId>. Log text is rendered as text, never HTML. */
export function useRunLogs(runId: string | undefined, live: boolean) {
  const [logs, setLogs] = useState<LogEntry[]>([])
  const last = useRef(0)
  useEffect(() => {
    if (!runId) return
    last.current = 0
    setLogs([])
    let stop = false
    const tick = async () => {
      try {
        const next = await api.logs(runId, last.current)
        if (next.length) { last.current = next[next.length - 1].id; setLogs((l) => [...l, ...next].slice(-2000)) }
      } catch { /* surfaced elsewhere */ }
      if (!stop && live) setTimeout(tick, 2000)
    }
    tick()
    return () => { stop = true }
  }, [runId, live])
  return logs
}

export function LogPanel({ title, logs, filter, className }: { title: string; logs: LogEntry[]; filter?: (l: LogEntry) => boolean; className?: string }) {
  const ref = useRef<HTMLDivElement>(null)
  const shown = filter ? logs.filter(filter) : logs
  useEffect(() => { ref.current?.scrollTo({ top: ref.current.scrollHeight }) }, [shown.length])
  return (
    <div className={cn('flex min-h-0 flex-col overflow-hidden rounded-2xl border border-zinc-800 bg-zinc-950 text-zinc-200', className)}>
      <div className="flex items-center gap-2 border-b border-zinc-800 px-3 py-1.5 text-[11px]">
        <span className="size-2 rounded-full bg-red-500" /><span className="size-2 rounded-full bg-amber-400" /><span className="size-2 rounded-full bg-emerald-500" />
        <span className="ml-2 font-medium text-zinc-400">{title}</span><span className="ml-auto text-zinc-500">{shown.length} lines</span>
      </div>
      <div ref={ref} className="flex-1 overflow-auto p-2 font-mono text-[11px] leading-[1.45]">
        {shown.length === 0 && <p className="text-zinc-600">waiting for output…</p>}
        {shown.map((l) => (
          <div key={l.id} className="flex gap-2 whitespace-pre-wrap break-all hover:bg-zinc-900">
            <span className="shrink-0 text-zinc-600">{new Date(l.time).toLocaleTimeString()}</span>
            <span className={cn('w-10 shrink-0 uppercase', LEVEL[l.level] ?? 'text-zinc-400')}>{l.level}</span>
            {l.nodeId && <span className="shrink-0 text-violet-400">[{l.nodeId}]</span>}
            <span>{l.message}{l.fields && Object.keys(l.fields).length > 0 && <span className="text-zinc-500"> {JSON.stringify(l.fields)}</span>}</span>
          </div>
        ))}
      </div>
    </div>
  )
}
