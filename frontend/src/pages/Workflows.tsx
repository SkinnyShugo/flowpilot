import { useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { Plus, ShieldCheck, Sparkles } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { PageHeader } from '@/components/layout/AppShell'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'
import { ago } from '@/components/StatusBadge'

export default function Workflows() {
  const nav = useNavigate()
  const [params, setParams] = useSearchParams()
  const [open, setOpen] = useState(false)
  const wfs = useAsync(() => api.workflows(), [])
  const tpls = useAsync(() => api.templates(), [])
  useEffect(() => { if (params.get('new')) { setOpen(true); setParams({}) } }, [params, setParams])

  const create = async (template?: string) => {
    try {
      const w = await api.createWorkflow(template ? { template } : { name: 'Untitled workflow', definition: { nodes: [{ id: 'trigger', type: 'trigger', name: 'Manual trigger', position: { x: 0, y: 0 } }], edges: [] } })
      nav(`/workflows/${w.id}`)
    } catch (e) { toast.error((e as Error).message) }
  }

  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Workflows" subtitle="Every saved definition is Ed25519-signed by the API and verified before each step runs.">
        <Button onClick={() => setOpen(true)} className="bg-orange-500 text-white hover:bg-orange-600"><Plus />New workflow</Button>
      </PageHeader>
      <div className="grid gap-4 px-8 sm:grid-cols-2 xl:grid-cols-3">
        {wfs.error && <p className="text-destructive text-sm">{wfs.error.message}</p>}
        {(wfs.data ?? []).map((w) => (
          <Link key={w.id} to={`/workflows/${w.id}`} className="group rounded-3xl bg-background p-5 shadow-soft transition-transform hover:-translate-y-0.5">
            <div className="flex items-center gap-2">
              <Badge variant={w.enabled ? 'default' : 'secondary'}>{w.enabled ? 'Published' : 'Draft'}</Badge>
              {w.signature && <ShieldCheck className="size-4 text-emerald-600" aria-label="Signed" />}
              {w.template && <Badge variant="outline">{w.template}</Badge>}
            </div>
            <p className="mt-3 font-semibold group-hover:text-orange-600">{w.name}</p>
            <p className="text-muted-foreground mt-1 line-clamp-2 text-sm">{w.description || 'No description'}</p>
            <p className="text-muted-foreground mt-4 text-xs">{w.definition.nodes.length} nodes · updated {ago(w.updatedAt)}</p>
          </Link>
        ))}
        {wfs.data?.length === 0 && <p className="text-muted-foreground text-sm">No workflows yet. Start from a template.</p>}
      </div>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader><DialogTitle>New workflow</DialogTitle><DialogDescription>Start blank or from a built-in template.</DialogDescription></DialogHeader>
          <div className="grid gap-3 sm:grid-cols-2">
            <button onClick={() => create()} className="hover:border-orange-400 rounded-2xl border p-4 text-left"><Plus className="size-4" /><p className="mt-2 font-medium">Blank</p><p className="text-muted-foreground text-sm">Just a trigger.</p></button>
            {(tpls.data ?? []).map((t) => (
              <button key={t.id} onClick={() => create(t.id)} className="hover:border-orange-400 rounded-2xl border p-4 text-left">
                <Sparkles className="size-4 text-orange-500" /><p className="mt-2 font-medium">{t.name}</p><p className="text-muted-foreground line-clamp-2 text-sm">{t.description}</p>
              </button>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  )
}
