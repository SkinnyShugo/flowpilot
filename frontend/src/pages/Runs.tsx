import { Link } from 'react-router-dom'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { PageHeader } from '@/components/layout/AppShell'
import { StatusBadge, ago } from '@/components/StatusBadge'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'
import { Button } from '@/components/ui/button'
import { RefreshCw } from 'lucide-react'

export default function Runs() {
  const runs = useAsync(() => api.runs(), [])
  const wfs = useAsync(() => api.workflows(), [])
  const name = Object.fromEntries((wfs.data ?? []).map((w) => [w.id, w.name]))
  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Runs" subtitle="Execution history across all workflows."><Button variant="outline" onClick={runs.reload}><RefreshCw />Refresh</Button></PageHeader>
      <div className="mx-8 overflow-hidden rounded-3xl bg-background shadow-soft">
        <Table>
          <TableHeader><TableRow><TableHead>Run</TableHead><TableHead>Workflow</TableHead><TableHead>Status</TableHead><TableHead>Steps</TableHead><TableHead>Started</TableHead></TableRow></TableHeader>
          <TableBody>
            {(runs.data ?? []).map((r) => (
              <TableRow key={r.id}>
                <TableCell><Link className="font-mono text-xs hover:underline" to={`/runs/${r.id}`}>{r.id.slice(0, 8)}</Link></TableCell>
                <TableCell>{name[r.workflowId] ?? r.workflowId}</TableCell>
                <TableCell><StatusBadge status={r.status} /></TableCell>
                <TableCell className="text-muted-foreground text-xs">{Object.values(r.steps ?? {}).filter((s) => s.status === 'succeeded').length}/{Object.keys(r.steps ?? {}).length}</TableCell>
                <TableCell className="text-muted-foreground text-xs">{ago(r.createdAt)}</TableCell>
              </TableRow>
            ))}
            {runs.data?.length === 0 && <TableRow><TableCell colSpan={5} className="text-muted-foreground py-10 text-center">No runs yet</TableCell></TableRow>}
            {runs.error && <TableRow><TableCell colSpan={5} className="text-destructive">{runs.error.message}</TableCell></TableRow>}
          </TableBody>
        </Table>
      </div>
    </div>
  )
}
