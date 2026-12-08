import { useState } from 'react'
import { Cpu, KeyRound, PlugZap, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Badge } from '@/components/ui/badge'
import { Switch } from '@/components/ui/switch'
import { useCan } from '@/lib/auth'
import { PageHeader } from '@/components/layout/AppShell'
import { api } from '@/lib/api'
import { useAsync } from '@/lib/useAsync'
import type { LangChainStatus, ProviderKind } from '@/lib/types'
import { langChainLabel } from '@/lib/langchain'

export const KINDS: { kind: ProviderKind; label: string; local: boolean; base?: string; model: string; hint: string }[] = [
  { kind: 'openai_compatible', label: 'OpenAI-compatible (OpenAI, xAI, Groq, Together…)', local: false, base: 'https://api.openai.com/v1', model: 'gpt-4o-mini', hint: 'Any /v1/chat/completions endpoint. https required.' },
  { kind: 'anthropic', label: 'Anthropic', local: false, model: 'claude-sonnet-4-5', hint: 'Uses the official SDK.' },
  { kind: 'gemini', label: 'Google Gemini', local: false, model: 'gemini-2.5-flash', hint: 'Uses the google-genai SDK.' },
  { kind: 'ollama', label: 'Local models: Ollama', local: true, base: 'http://ollama:11434/v1', model: 'llama3.1', hint: 'Runs on your machine. Data never leaves your network.' },
  { kind: 'local', label: 'Local models: LM Studio / llama.cpp / vLLM', local: true, base: 'http://host.docker.internal:1234/v1', model: 'local-model', hint: 'Any OpenAI-compatible local server.' },
]

export default function Providers() {
  const list = useAsync(() => api.providers(), [])
  const [kind, setKind] = useState<ProviderKind>('ollama')
  const meta = KINDS.find((k) => k.kind === kind)!
  const [form, setForm] = useState({ name: '', baseUrl: meta.base ?? '', defaultModel: meta.model, apiKey: '' })
  const [busy, setBusy] = useState('')
  const [lc, setLc] = useState<Record<string, LangChainStatus | undefined>>({})
  const canManage = useCan('providers:manage')

  const pick = (k: ProviderKind) => {
    const m = KINDS.find((x) => x.kind === k)!
    setKind(k)
    setForm({ ...form, baseUrl: m.base ?? '', defaultModel: m.model })
  }
  const create = async () => {
    try {
      await api.createProvider({ name: form.name || meta.label, kind, baseUrl: form.baseUrl || undefined, defaultModel: form.defaultModel, apiKey: form.apiKey || undefined })
      setForm({ ...form, apiKey: '', name: '' })  // never keep the key in state longer than needed
      toast.success('Provider saved. Key encrypted with AES-256-GCM.')
      list.reload()
    } catch (e) { toast.error((e as Error).message) }
  }
  const test = async (id: string) => {
    setBusy(id)
    try {
      const r = await api.testProvider(id)
      setLc((m) => ({ ...m, [id]: r.result?.engines?.langchain }))
      if (r.ok) toast.success('Connection OK'); else toast.error(r.error ?? 'Failed')
    } catch (e) { toast.error((e as Error).message) } finally { setBusy('') }
  }

  const toggleLangChain = async (id: string, enabled: boolean) => {
    try { await api.setProviderLangChain(id, enabled); toast.success(enabled ? 'LangChain engine allowed for this provider' : 'LangChain engine disabled'); list.reload() } catch (e) { toast.error((e as Error).message) }
  }

  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Credentials" subtitle="AI providers. Keys are write-only: encrypted at rest and never returned by the API (only a masked hint)." />
      <div className="grid gap-5 px-8 xl:grid-cols-[1fr_380px]">
        <div className="grid content-start gap-3 md:grid-cols-2">
          {list.error && <p className="text-destructive text-sm">{list.error.message}</p>}
          {(list.data ?? []).map((p) => {
            const local = KINDS.find((k) => k.kind === p.kind)?.local
            return (
              <div key={p.id} className="rounded-3xl bg-background p-5 shadow-soft">
                <div className="flex items-center gap-2">
                  <span className="grid size-9 place-items-center rounded-xl bg-orange-100 text-orange-700">{local ? <Cpu className="size-4" /> : <KeyRound className="size-4" />}</span>
                  <div className="min-w-0"><p className="truncate font-semibold">{p.name}</p><p className="text-muted-foreground text-xs">{p.kind} · {p.defaultModel}</p></div>
                  {local && <Badge variant="secondary" className="ml-auto">Local</Badge>}
                </div>
                {p.baseUrl && <p className="text-muted-foreground mt-3 truncate font-mono text-xs">{p.baseUrl}</p>}
                <p className="mt-1 font-mono text-xs">{p.keyHint ? `key ${p.keyHint}` : 'no key'}</p>
                <div className="mt-3 rounded-xl border p-3">
                  <div className="flex items-center justify-between gap-2">
                    <Label htmlFor={`lc-${p.id}`} className="text-xs">LangChain engine <span className="text-muted-foreground">(optional)</span></Label>
                    <Switch id={`lc-${p.id}`} aria-label={`LangChain engine ${p.name}`} checked={p.options?.langchain === true} disabled={!canManage}
                      onCheckedChange={(v) => toggleLangChain(p.id, v)} />
                  </div>
                  {(() => { const l = langChainLabel(lc[p.id]); return <p data-testid={`lc-status-${p.id}`} className={`mt-1 text-[11px] ${l.ok ? 'text-emerald-700' : 'text-muted-foreground'}`}>{l.text}</p> })()}
                </div>
                <div className="mt-4 flex gap-2">
                  <Button size="sm" variant="outline" disabled={busy === p.id} onClick={() => test(p.id)}><PlugZap />{busy === p.id ? 'Testing…' : 'Test connection'}</Button>
                  <Button size="sm" variant="ghost" onClick={() => api.deleteProvider(p.id).then(list.reload).catch((e) => toast.error(e.message))} aria-label="Delete"><Trash2 /></Button>
                </div>
              </div>
            )
          })}
          {list.data?.length === 0 && <p className="text-muted-foreground text-sm">No providers yet.</p>}
        </div>
        <form className="h-fit space-y-4 rounded-3xl bg-background p-5 shadow-soft" onSubmit={(e) => { e.preventDefault(); create() }} autoComplete="off">
          <p className="font-semibold">Add provider</p>
          <div className="space-y-1.5"><Label>Kind</Label>
            <Select value={kind} onValueChange={(v) => pick(v as ProviderKind)}><SelectTrigger className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>{KINDS.map((k) => <SelectItem key={k.kind} value={k.kind}>{k.label}</SelectItem>)}</SelectContent></Select>
            <p className="text-muted-foreground text-xs">{meta.hint}</p>
          </div>
          <div className="space-y-1.5"><Label htmlFor="p-name">Name</Label><Input id="p-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder={meta.label} /></div>
          {(meta.base !== undefined || kind === 'openai_compatible') && <div className="space-y-1.5"><Label htmlFor="p-url">Base URL</Label><Input id="p-url" className="font-mono text-xs" value={form.baseUrl} onChange={(e) => setForm({ ...form, baseUrl: e.target.value })} /></div>}
          <div className="space-y-1.5"><Label htmlFor="p-model">Default model</Label><Input id="p-model" value={form.defaultModel} onChange={(e) => setForm({ ...form, defaultModel: e.target.value })} /></div>
          <div className="space-y-1.5"><Label htmlFor="p-key">API key {meta.local && <span className="text-muted-foreground">(optional)</span>}</Label>
            <Input id="p-key" type="password" autoComplete="new-password" value={form.apiKey} onChange={(e) => setForm({ ...form, apiKey: e.target.value })} placeholder={meta.local ? 'not needed for local' : 'sk-…'} /></div>
          <Button type="submit" className="w-full bg-orange-500 text-white hover:bg-orange-600">Save provider</Button>
        </form>
      </div>
    </div>
  )
}
