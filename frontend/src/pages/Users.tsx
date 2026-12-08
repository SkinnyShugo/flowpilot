import { useState, type FormEvent } from 'react'
import { Lock, LockOpen, UserPlus } from 'lucide-react'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { PageHeader } from '@/components/layout/AppShell'
import { ago } from '@/components/StatusBadge'
import { api } from '@/lib/api'
import { useAuth } from '@/lib/auth'
import { useAsync } from '@/lib/useAsync'
import type { User } from '@/lib/types'

const ROLES: { id: string; label: string; hint: string }[] = [
  { id: 'admin', label: 'Admin', hint: 'Everything, incl. users, providers, secrets, audit' },
  { id: 'workflow_editor', label: 'Workflow Editor', hint: 'Create, edit, publish and run workflows' },
  { id: 'developer', label: 'Developer', hint: 'Create, edit (own) and run; cannot publish' },
  { id: 'approver', label: 'Approver', hint: 'Release manager: decide approvals incl. production (fresh sign-in, not on runs they started or PRs they wrote)' },
  { id: 'operator', label: 'Operator', hint: 'Run published workflows and read issues; cannot edit, publish or approve' },
  { id: 'viewer', label: 'Viewer', hint: 'Read-only' },
]

function RolePicker({ value, onChange, disabled, idPrefix }: { value: string[]; onChange: (r: string[]) => void; disabled?: boolean; idPrefix: string }) {
  return (
    <div className="flex flex-wrap gap-1.5" role="group" aria-label="Roles">
      {ROLES.map((r) => {
        const on = value.includes(r.id)
        return (
          <button key={r.id} type="button" id={`${idPrefix}-${r.id}`} disabled={disabled} aria-pressed={on} title={r.hint}
            onClick={() => onChange(on ? value.filter((x) => x !== r.id) : [...value, r.id])}
            className={`rounded-full border px-2.5 py-0.5 text-xs transition-colors disabled:opacity-50 ${on ? 'border-orange-500 bg-orange-500 text-white' : 'hover:bg-muted'}`}>
            {r.label}
          </button>
        )
      })}
    </div>
  )
}

export default function Users() {
  const { user: me } = useAuth()
  const list = useAsync(() => api.users(), [])
  const [form, setForm] = useState({ email: '', name: '', password: '', roles: ['viewer'] })
  const [err, setErr] = useState('')

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setErr('')
    if (form.password.length < 12) { setErr('Password must be at least 12 characters'); return }
    if (!form.roles.length) { setErr('Pick at least one role'); return }
    try {
      await api.createUser(form)
      setForm({ email: '', name: '', password: '', roles: ['viewer'] }) // don't keep the password in state
      toast.success('User created')
      list.reload()
    } catch (e2) { setErr((e2 as Error).message) }
  }
  const update = async (u: User, b: { roles?: string[]; disabled?: boolean; unlock?: boolean; resetMfa?: boolean }) => {
    try { await api.updateUser(u.id, b); toast.success('Saved'); list.reload() } catch (e) { toast.error((e as Error).message) }
  }
  const locked = (u: User) => !!u.lockedUntil && new Date(u.lockedUntil) > new Date()

  return (
    <div className="min-h-full bg-cream pb-10">
      <PageHeader title="Users & roles" subtitle="Role → permission mapping lives in the database. Changes apply on the user's next request." />
      <div className="grid gap-6 px-8 xl:grid-cols-[1fr_22rem]">
        <div className="rounded-3xl bg-background p-4 shadow-soft">
          {list.error && <p className="text-destructive p-2 text-sm">{list.error.message}</p>}
          <Table>
            <TableHeader>
              <TableRow><TableHead>User</TableHead><TableHead>Roles</TableHead><TableHead>Last login</TableHead><TableHead>2FA</TableHead><TableHead>Status</TableHead><TableHead className="text-right">Active</TableHead></TableRow>
            </TableHeader>
            <TableBody>
              {(list.data ?? []).map((u) => {
                const self = u.id === me?.sub
                return (
                  <TableRow key={u.id}>
                    <TableCell><p className="font-medium">{u.name || u.email}</p><p className="text-muted-foreground text-xs">{u.email}{self && ' · you'}</p></TableCell>
                    <TableCell><RolePicker idPrefix={u.id} value={u.roles ?? []} disabled={self} onChange={(roles) => roles.length && update(u, { roles })} /></TableCell>
                    <TableCell className="text-muted-foreground text-xs">{u.lastLoginAt ? ago(u.lastLoginAt) : 'never'}{u.federated && <Badge variant="outline" className="ml-1">SSO</Badge>}</TableCell>
                    <TableCell>
                      {u.mfaEnabled
                        ? <span className="flex items-center gap-1"><Badge variant="outline" className="text-emerald-700">On</Badge>{!self && <Button size="xs" variant="ghost" onClick={() => { if (window.confirm(`Reset two-factor authentication for ${u.email}? They must enroll again.`)) void update(u, { resetMfa: true }) }}>Reset</Button>}</span>
                        : <Badge variant="secondary">Off</Badge>}
                    </TableCell>
                    <TableCell>
                      {locked(u)
                        ? <Button size="xs" variant="outline" onClick={() => update(u, { unlock: true })}><LockOpen />Unlock</Button>
                        : u.disabled ? <Badge variant="secondary">Disabled</Badge> : <Badge variant="outline" className="gap-1 text-emerald-700"><Lock className="size-3" />OK</Badge>}
                    </TableCell>
                    <TableCell className="text-right">
                      <Switch aria-label={`Active ${u.email}`} checked={!u.disabled} disabled={self} onCheckedChange={(v) => update(u, { disabled: !v })} />
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          <p className="text-muted-foreground mt-3 px-2 text-[11px]">You cannot demote or disable yourself. Disabling a user ends their sessions on the next request.</p>
        </div>
        <form onSubmit={create} className="space-y-3 rounded-3xl bg-background p-5 shadow-soft" aria-label="Create user">
          <p className="flex items-center gap-2 font-semibold"><UserPlus className="size-4" />Add user</p>
          <div className="space-y-1.5"><Label htmlFor="u-email">Email</Label><Input id="u-email" type="email" required maxLength={254} value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></div>
          <div className="space-y-1.5"><Label htmlFor="u-name">Name</Label><Input id="u-name" maxLength={80} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></div>
          <div className="space-y-1.5"><Label htmlFor="u-pw">Initial password</Label><Input id="u-pw" type="password" autoComplete="new-password" required minLength={12} maxLength={256} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /><p className="text-muted-foreground text-[11px]">12–256 characters. Stored as Argon2id. Share it out-of-band.</p></div>
          <div className="space-y-1.5"><Label>Roles</Label><RolePicker idPrefix="new" value={form.roles} onChange={(roles) => setForm({ ...form, roles })} /></div>
          {err && <p role="alert" className="text-destructive text-xs">{err}</p>}
          <Button type="submit" className="w-full bg-orange-500 text-white hover:bg-orange-600">Create user</Button>
        </form>
      </div>
    </div>
  )
}
