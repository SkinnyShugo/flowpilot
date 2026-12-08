import { useState } from 'react'
import { Trash2, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { Switch } from '@/components/ui/switch'
import { Badge } from '@/components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { NODE_META } from '@/lib/nodeMeta'
import type { FlowNode, Provider } from '@/lib/types'
import { validateNodeConfig } from './schemas'

const OPERATORS = ['eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'contains', 'in', 'truthy', 'falsy', 'exists']

interface Props {
  node: FlowNode
  handlers: string[]
  providers: Provider[]
  onChange: (n: FlowNode) => void
  onDelete: () => void
  onClose: () => void
  serverError?: string
}

function Err({ msg, id }: { msg?: string; id?: string }) {
  return msg ? <p id={id} role="alert" className="text-destructive text-[11px]">{msg}</p> : null
}

export function NodeConfigPanel({ node, handlers, providers, onChange, onDelete, onClose, serverError }: Props) {
  const meta = NODE_META[node.type]
  const cfg = node.config ?? {}
  const set = (k: string, v: unknown) => onChange({ ...node, config: { ...cfg, [k]: v } })
  const [field, setField] = useState('')
  const [raw, setRaw] = useState(() => JSON.stringify(cfg, null, 2))
  const [rawErr, setRawErr] = useState('')
  const [toolsRaw, setToolsRaw] = useState(() => (Array.isArray(cfg.tools) ? JSON.stringify(cfg.tools, null, 2) : ''))
  const [toolsErr, setToolsErr] = useState('')
  const setTools = (v: string) => {
    setToolsRaw(v)
    if (!v.trim()) { setToolsErr(''); set('tools', undefined); return }
    try {
      const parsed: unknown = JSON.parse(v)
      if (!Array.isArray(parsed)) throw new Error('must be a JSON array')
      setToolsErr(''); set('tools', parsed)
    } catch (e) { setToolsErr(`Tools: ${(e as Error).message}`) }
  }
  const errs = validateNodeConfig(node)
  const listKey = node.type === 'identify' ? 'fields' : 'required'
  const required = (cfg[listKey] as string[]) ?? []
  const actionHandlers = handlers.filter((h) => h.includes('.'))

  return (
    <aside className="flex w-80 shrink-0 flex-col border-l bg-background" aria-label="Node configuration">
      <div className="flex items-center gap-2 border-b px-4 py-3">
        <span className={`rounded-lg px-2 py-0.5 text-xs font-medium ${meta.chip}`}>{meta.label}</span>
        <code className="text-muted-foreground truncate text-xs">{node.id}</code>
        <Button variant="ghost" size="icon-sm" className="ml-auto" onClick={onClose} aria-label="Close panel"><X /></Button>
      </div>
      <div className="flex-1 space-y-5 overflow-y-auto p-4 text-sm">
        <p className="text-muted-foreground text-xs">{meta.description}</p>
        {serverError && <div role="alert" className="border-destructive/40 bg-destructive/5 text-destructive rounded-lg border p-2 text-xs">Server: {serverError}</div>}
        <div className="space-y-1.5">
          <Label htmlFor="node-name">Name</Label>
          <Input id="node-name" value={node.name} onChange={(e) => onChange({ ...node, name: e.target.value })} placeholder={node.id} />
        </div>

        {node.type === 'action' && (
          <div className="space-y-1.5">
            <Label>Handler (uses)</Label>
            <Select value={node.uses ?? '__generic'} onValueChange={(v) => onChange({ ...node, uses: v === '__generic' ? undefined : v })}>
              <SelectTrigger className="w-full"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="__generic">Generic action (pass-through)</SelectItem>
                {actionHandlers.map((h) => <SelectItem key={h} value={h}>{h}</SelectItem>)}
              </SelectContent>
            </Select>
          </div>
        )}

        {(node.type === 'validate' || node.type === 'identify') && (
          <div className="space-y-2">
            <Label>{node.type === 'validate' ? 'Validation rules: required fields' : 'Identity fields to extract'}</Label>
            <div className="flex flex-wrap gap-1.5">
              {required.map((f) => (
                <Badge key={f} variant="secondary" className="gap-1">{f}
                  <button aria-label={`Remove ${f}`} onClick={() => set(listKey, required.filter((x) => x !== f))}><X className="size-3" /></button>
                </Badge>
              ))}
            </div>
            <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); const f = field.trim(); if (f && !required.includes(f)) set(listKey, [...required, f]); setField('') }}>
              <Input aria-label="Field name" value={field} onChange={(e) => setField(e.target.value)} placeholder="e.g. email" />
              <Button type="submit" variant="outline">Add</Button>
            </form>
            <Err msg={errs[listKey]} />
          </div>
        )}

        {node.type === 'if_else' && (
          <div className="space-y-3 rounded-xl border border-amber-200 bg-amber-50/60 p-3 dark:border-amber-900 dark:bg-amber-950/20">
            <p className="text-xs font-medium">Condition</p>
            <div className="space-y-1.5">
              <Label htmlFor="cond-path">Path</Label>
              <Input id="cond-path" className="font-mono" value={String(cfg.path ?? '')} onChange={(e) => set('path', e.target.value)} placeholder="$input.type or nodeId.field" aria-invalid={!!errs.path} />
              <Err msg={errs.path} />
            </div>
            <div className="space-y-1.5">
              <Label>Operator</Label>
              <Select value={String(cfg.operator ?? 'truthy')} onValueChange={(v) => set('operator', v)}>
                <SelectTrigger className="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>{OPERATORS.map((o) => <SelectItem key={o} value={o}>{o}</SelectItem>)}</SelectContent>
              </Select>
            </div>
            {!['truthy', 'falsy', 'exists'].includes(String(cfg.operator)) && (
              <div className="space-y-1.5">
                <Label htmlFor="cond-value">Value</Label>
                <Input id="cond-value" value={typeof cfg.value === 'string' ? cfg.value : JSON.stringify(cfg.value ?? '')}
                  onChange={(e) => { const v = e.target.value; const n = Number(v); set('value', v !== '' && !Number.isNaN(n) ? n : v) }} />
              </div>
            )}
            <p className="text-muted-foreground text-[11px]">Connect the green handle for <b>true</b> and the red one for <b>false</b>. Nodes on the inactive branch are skipped.</p>
          </div>
        )}

        {(node.type === 'ai_process' || node.type === 'ai_task') && (
          <>
            <div className="space-y-1.5">
              <Label>Provider</Label>
              <Select value={String(cfg.provider ?? '__run')} onValueChange={(v) => set('provider', v === '__run' ? undefined : v)}>
                <SelectTrigger className="w-full"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="__run">From run input / first provider</SelectItem>
                  {providers.map((p) => <SelectItem key={p.id} value={p.id}>{p.name} · {p.kind}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ai-model">Model override</Label>
              <Input id="ai-model" value={String(cfg.model ?? '')} onChange={(e) => set('model', e.target.value || undefined)} placeholder="provider default" />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ai-system">System</Label>
              <Textarea id="ai-system" rows={2} value={String(cfg.system ?? '')} onChange={(e) => set('system', e.target.value)} />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ai-prompt">Prompt</Label>
              <Textarea id="ai-prompt" rows={6} className="font-mono text-xs" value={String(cfg.prompt ?? '')} onChange={(e) => set('prompt', e.target.value)} placeholder="Use {{$input.field}} or {{nodeId.field}}" aria-invalid={!!errs.prompt} />
              <Err msg={errs.prompt} />
            </div>
            <div className="space-y-1.5">
              <Label>Engine</Label>
              <Select value={String(cfg.engine ?? 'native')} onValueChange={(v) => set('engine', v === 'native' ? undefined : v)}>
                <SelectTrigger className="w-full" aria-label="Engine"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="native">Native (built-in SDK adapters)</SelectItem>
                  <SelectItem value="langchain">LangChain (optional worker extra)</SelectItem>
                </SelectContent>
              </Select>
              {cfg.engine === 'langchain' && <p className="text-muted-foreground text-[11px]">Needs the worker extra, FLOWPILOT_LANGCHAIN_ENABLED=1 and the provider toggle on the Credentials page. Check status there with “Test connection”.</p>}
            </div>
            {cfg.engine === 'langchain' && (
              <>
                <div className="space-y-1.5">
                  <Label htmlFor="ai-tools">Tools (JSON schemas, optional)</Label>
                  <Textarea id="ai-tools" rows={4} className="font-mono text-xs" value={toolsRaw} onChange={(e) => setTools(e.target.value)}
                    placeholder='[{"name": "lookup_order", "description": "…", "parameters": {"type": "object", "properties": {"id": {"type": "string"}}}}]' aria-invalid={!!(toolsErr || errs.tools)} />
                  <Err msg={toolsErr || errs.tools} />
                  <p className="text-muted-foreground text-[11px]">Tools are never executed by FlowPilot. The model’s tool calls appear as <code>tool_calls</code> in this node’s output: untrusted data to validate downstream.</p>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="ai-toolchoice">Tool choice</Label>
                  <Input id="ai-toolchoice" value={String(cfg.toolChoice ?? '')} onChange={(e) => set('toolChoice', e.target.value || undefined)} placeholder="auto | any | none | tool name" />
                </div>
              </>
            )}
            <div className="flex items-center justify-between"><Label htmlFor="ai-json">JSON output</Label><Switch id="ai-json" checked={cfg.json === true} onCheckedChange={(v) => set('json', v)} /></div>
            <p className="text-muted-foreground text-[11px]">Model output is untrusted data. Gate side effects behind Validate / If-Else / Approval nodes.</p>
          </>
        )}

        {(node.type === 'approval' || node.type === 'notify') && (
          <>
            <div className="space-y-1.5"><Label htmlFor="c-title">Title</Label><Input id="c-title" value={String(cfg.title ?? '')} onChange={(e) => set('title', e.target.value)} aria-invalid={!!errs.title} /><Err msg={errs.title} /></div>
            <div className="space-y-1.5">
              <Label htmlFor="c-body">{node.type === 'approval' ? 'Summary' : 'Message'}</Label>
              <Textarea id="c-body" rows={4} value={String(cfg[node.type === 'approval' ? 'summary' : 'message'] ?? '')} onChange={(e) => set(node.type === 'approval' ? 'summary' : 'message', e.target.value)} />
            </div>
          </>
        )}

        <details className="rounded-xl border p-3">
          <summary className="cursor-pointer text-xs font-medium">Advanced: raw config JSON</summary>
          <Textarea rows={8} className="mt-2 font-mono text-xs" value={raw} onChange={(e) => setRaw(e.target.value)} />
          {rawErr && <p className="text-destructive mt-1 text-xs">{rawErr}</p>}
          <Button size="sm" variant="outline" className="mt-2" onClick={() => {
            try { const v = JSON.parse(raw); if (typeof v !== 'object' || Array.isArray(v) || v === null) throw new Error('must be an object'); onChange({ ...node, config: v }); setRawErr('') } catch (e) { setRawErr((e as Error).message) }
          }}>Apply</Button>
        </details>
      </div>
      {errs._ && <Err msg={errs._} />}
      {node.type !== 'trigger' && (
        <div className="border-t p-3"><Button variant="destructive" size="sm" className="w-full" onClick={onDelete}><Trash2 />Delete node</Button></div>
      )}
    </aside>
  )
}
