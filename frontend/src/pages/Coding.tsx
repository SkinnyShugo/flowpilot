import { useState } from 'react'
import Editor from '@monaco-editor/react'
import '@/lib/monaco'
import { Lightbulb, Mic, MicOff, Play, Send, Upload, Users } from 'lucide-react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { useTheme } from '@/lib/theme'

const STARTER = `from typing import List


class Solution:
    def dedupe_issues(self, events: List[dict]) -> List[str]:
        """Return Sentry issue ids in first-seen order, one per fingerprint."""
        seen = set()
        out = []
        for e in events:
            key = (e["issue_id"], tuple(e.get("fingerprint", [])))
            if key in seen:
                continue
            seen.add(key)
            out.append(e["issue_id"])
        return out
`

const PEOPLE = [
  { name: 'You', initials: 'ME', speaking: true },
  { name: 'Reviewer', initials: 'RV', speaking: false },
  { name: 'FlowPilot AI', initials: 'AI', speaking: false },
]

export default function Coding() {
  const { theme } = useTheme()
  const [code, setCode] = useState(STARTER)
  const [muted, setMuted] = useState(true)
  const [msg, setMsg] = useState('')
  const [chat, setChat] = useState<{ who: string; text: string }[]>([{ who: 'Reviewer', text: 'Remember: order must follow first-seen.' }])
  const notWired = () => toast.info('Code execution is not wired in the UI yet. The backend sandbox runner (internal/sandbox) runs tests in a network-less container.')

  return (
    <div className="flex h-svh flex-col bg-zinc-50 dark:bg-zinc-950">
      <header className="flex items-center gap-2 border-b bg-background px-4 py-2">
        <Tabs defaultValue="solution.py"><TabsList><TabsTrigger value="solution.py">solution.py</TabsTrigger><TabsTrigger value="tests" disabled>test_solution.py</TabsTrigger><TabsTrigger value="notes" disabled>notes.md</TabsTrigger></TabsList></Tabs>
        <span className="text-muted-foreground ml-auto text-xs">Python 3 · practice workspace</span>
      </header>
      <div className="flex min-h-0 flex-1">
        <section className="w-96 shrink-0 overflow-y-auto border-r bg-background">
          <Tabs defaultValue="description" className="p-4">
            <TabsList><TabsTrigger value="description">Description</TabsTrigger><TabsTrigger value="hints">Hints</TabsTrigger></TabsList>
            <TabsContent value="description" className="space-y-4 pt-3 text-sm">
              <h2 className="text-lg font-semibold">Deduplicate Sentry events</h2>
              <p className="text-muted-foreground">Given a stream of events, return each issue id once per unique <code>fingerprint</code>, in first-seen order. This mirrors the detect stage of the Sentry autofix pipeline.</p>
              <div><p className="font-medium">Example 1</p><pre className="bg-muted mt-1 rounded-lg p-2 text-xs">{`Input: [{"issue_id":"1","fingerprint":["a"]},\n        {"issue_id":"1","fingerprint":["a"]},\n        {"issue_id":"2"}]\nOutput: ["1","2"]`}</pre></div>
              <div><p className="font-medium">Constraints</p><ul className="text-muted-foreground mt-1 list-disc space-y-1 pl-5"><li>1 ≤ events.length ≤ 10⁵</li><li>fingerprint may be missing</li><li>O(n) time</li></ul></div>
            </TabsContent>
            <TabsContent value="hints" className="space-y-2 pt-3 text-sm">
              {['Use a set of (issue_id, fingerprint) tuples.', 'Lists are not hashable: convert to tuple.'].map((h, i) => (
                <details key={i} className="rounded-xl border p-3"><summary className="flex cursor-pointer items-center gap-2"><Lightbulb className="size-4 text-amber-500" />Hint {i + 1}</summary><p className="text-muted-foreground mt-2">{h}</p></details>
              ))}
            </TabsContent>
          </Tabs>
        </section>
        <section className="flex min-w-0 flex-1 flex-col">
          <div className="min-h-0 flex-1">
            <Editor height="100%" language="python" theme={theme === 'dark' ? 'vs-dark' : 'light'} value={code} onChange={(v) => setCode(v ?? '')}
              options={{ minimap: { enabled: false }, fontSize: 13, scrollBeyondLastLine: false, padding: { top: 12 } }} />
          </div>
          <div className="flex items-center gap-2 border-t bg-background px-4 py-2">
            <span className="text-muted-foreground text-xs">{code.split('\n').length} lines</span>
            <Button variant="outline" size="sm" className="ml-auto" onClick={notWired}><Play />Run</Button>
            <Button size="sm" className="bg-emerald-600 text-white hover:bg-emerald-700" onClick={notWired}><Upload />Submit</Button>
          </div>
        </section>
        <aside className="flex w-72 shrink-0 flex-col border-l bg-background">
          <div className="flex items-center gap-2 border-b px-4 py-3 text-sm font-medium"><Users className="size-4" />Participants <span className="text-muted-foreground ml-auto text-xs">voice: placeholder</span></div>
          <div className="space-y-2 p-3">
            {PEOPLE.map((p) => (
              <div key={p.name} className="flex items-center gap-2 rounded-xl p-2 hover:bg-muted">
                <Avatar className={p.speaking && !muted ? 'ring-2 ring-emerald-500' : ''}><AvatarFallback>{p.initials}</AvatarFallback></Avatar>
                <span className="text-sm">{p.name}</span>
              </div>
            ))}
            <Button variant={muted ? 'outline' : 'default'} size="sm" className="w-full" onClick={() => setMuted(!muted)}>{muted ? <MicOff /> : <Mic />}{muted ? 'Unmute' : 'Mute'}</Button>
          </div>
          <div className="min-h-0 flex-1 space-y-2 overflow-y-auto border-t p-3 text-sm">
            {chat.map((c, i) => <p key={i}><b>{c.who}:</b> {c.text}</p>)}
          </div>
          <form className="flex gap-2 border-t p-3" onSubmit={(e) => { e.preventDefault(); if (msg.trim()) { setChat([...chat, { who: 'You', text: msg.trim() }]); setMsg('') } }}>
            <Input value={msg} onChange={(e) => setMsg(e.target.value)} placeholder="Message (local only)" /><Button size="icon" type="submit" aria-label="Send"><Send /></Button>
          </form>
        </aside>
      </div>
    </div>
  )
}
