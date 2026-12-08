import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { LogPanel, useRunLogs } from '@/components/LogPanel'
import { PageHeader } from '@/components/layout/AppShell'
import { StatusBadge } from '@/components/StatusBadge'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'
import type { Run } from '@/lib/types'

function Slot({ run, name }: { run?: Run; name: string }) {
  const logs = useRunLogs(run?.id, !!run && ['pending', 'running', 'waiting_approval'].includes(run.status))
  if (!run) return <div className="grid place-items-center rounded-2xl border border-dashed border-zinc-700 bg-zinc-950 text-xs text-zinc-500">empty slot</div>
  return (
    <div className="relative flex min-h-0 flex-col">
      <div className="absolute top-1 right-2 z-10 flex items-center gap-2"><StatusBadge status={run.status} /><Link to={`/runs/${run.id}`} className="text-[11px] text-zinc-400 hover:underline">open</Link></div>
      <LogPanel className="flex-1" title={`${name} · ${run.id.slice(0, 8)}`} logs={logs} />
    </div>
  )
}

export default function LogGrid() {
  const runs = useAsync(() => api.runs(), [])
  const wfs = useAsync(() => api.workflows(), [])
  const name = useMemo(() => Object.fromEntries((wfs.data ?? []).map((w) => [w.id, w.name])), [wfs.data])
  const latest = (runs.data ?? []).slice(0, 4)
  return (
    <div className="flex h-svh flex-col bg-zinc-900">
      <div className="text-white [&_p]:text-zinc-400"><PageHeader title="Log grid" subtitle="The four most recent runs, live-tailed." /></div>
      <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 px-6 pb-6 md:grid-cols-2 md:grid-rows-2">
        {[0, 1, 2, 3].map((i) => <Slot key={latest[i]?.id ?? i} run={latest[i]} name={latest[i] ? name[latest[i].workflowId] ?? 'run' : ''} />)}
      </div>
    </div>
  )
}
