import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { useMemo, useState } from 'react'
import { BarChart3, Bug, Code2, Database, Fingerprint, Home, KeyRound, LockKeyhole, Moon, Plus, Search, ShieldCheck, Sun, Users as UsersIcon, Workflow as WorkflowIcon, ScrollText } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { useTheme } from '@/lib/theme'
import { useAsync } from '@/lib/useAsync'
import { api } from '@/lib/api'
import { UserMenu } from './UserMenu'
import { useAuth } from '@/lib/auth'

const NAV = [
  { to: '/', label: 'Home', icon: Home, end: true },
  { to: '/workflows', label: 'Workflow', icon: WorkflowIcon },
  { to: '/providers', label: 'Credentials', icon: KeyRound },
  { to: '/issues', label: 'Data Table', icon: Database, hint: 'Sentry issues' },
  { to: '/runs', label: 'Analytics', icon: BarChart3, hint: 'Runs & logs' },
  { to: '/approvals', label: 'Approvals', icon: ShieldCheck },
  { to: '/logs', label: 'Log Grid', icon: ScrollText },
  { to: '/code', label: 'Coding', icon: Code2 },
  { to: '/users', label: 'Users & roles', icon: UsersIcon, perm: 'users:manage' as const },
  { to: '/settings/keys', label: 'Key management', icon: LockKeyhole, perm: 'secrets:manage' as const },
  { to: '/account/security', label: 'Account security', icon: Fingerprint },
]

const DOTS = ['bg-orange-500', 'bg-violet-500', 'bg-emerald-500', 'bg-sky-500', 'bg-rose-500']

export function AppShell() {
  const { theme, toggle } = useTheme()
  const { can } = useAuth()
  const [q, setQ] = useState('')
  const nav = useNavigate()
  const { data: workflows } = useAsync(() => api.workflows().catch(() => []), [])
  const projects = useMemo(() => (workflows ?? []).filter((w) => w.name.toLowerCase().includes(q.toLowerCase())), [workflows, q])

  return (
    <div className="flex h-svh bg-cream text-foreground">
      <aside className="flex w-64 shrink-0 flex-col border-r bg-background/80">
        <div className="flex items-center gap-2 px-5 pt-5 pb-4">
          <div className="grid size-8 place-items-center rounded-xl bg-orange-500 text-white"><WorkflowIcon className="size-4" /></div>
          <span className="text-lg font-semibold tracking-tight">FlowPilot</span>
        </div>
        <div className="px-4">
          <div className="relative">
            <Search className="text-muted-foreground absolute top-1/2 left-3 size-4 -translate-y-1/2" />
            <Input aria-label="Search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search" className="h-9 rounded-xl pl-9" />
          </div>
        </div>
        <p className="text-muted-foreground px-5 pt-5 pb-2 text-xs font-medium uppercase tracking-wide">Overview</p>
        <nav className="flex flex-col gap-0.5 px-3">
          {NAV.filter((n) => !('perm' in n) || !n.perm || can(n.perm)).map(({ to, label, icon: Icon, end, hint }) => (
            <NavLink key={to} to={to} end={end} title={hint}
              className={({ isActive }) => cn('flex items-center gap-3 rounded-xl px-3 py-2 text-sm transition-colors',
                isActive ? 'bg-orange-50 font-medium text-orange-700 dark:bg-orange-950/40 dark:text-orange-300' : 'text-muted-foreground hover:bg-muted hover:text-foreground')}>
              <Icon className="size-4" />{label}
            </NavLink>
          ))}
        </nav>
        <div className="flex items-center justify-between px-5 pt-6 pb-2">
          <p className="text-muted-foreground text-xs font-medium uppercase tracking-wide">Projects</p>
          <Button size="icon-xs" variant="ghost" aria-label="New workflow" onClick={() => nav('/workflows?new=1')}><Plus /></Button>
        </div>
        <div className="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto px-3 pb-3">
          {projects.length === 0 && <p className="text-muted-foreground px-3 text-xs">No workflows yet</p>}
          {projects.map((w, i) => (
            <NavLink key={w.id} to={`/workflows/${w.id}`} className={({ isActive }) => cn('flex items-center gap-3 truncate rounded-xl px-3 py-1.5 text-sm', isActive ? 'bg-muted font-medium' : 'text-muted-foreground hover:bg-muted')}>
              <span className={cn('size-2 shrink-0 rounded-full', DOTS[i % DOTS.length])} />
              <span className="truncate">{w.name}</span>
            </NavLink>
          ))}
        </div>
        <div className="flex items-center gap-2 border-t p-3">
          <UserMenu />
          <Button variant="ghost" size="icon-sm" onClick={toggle} aria-label="Toggle theme">{theme === 'dark' ? <Sun /> : <Moon />}</Button>
          <a className="text-muted-foreground ml-auto inline-flex items-center gap-1 text-xs hover:underline" href="https://github.com/SkinnyShugo/flowpilot" target="_blank" rel="noreferrer noopener"><Bug className="size-3" />Report</a>
        </div>
      </aside>
      <main className="min-w-0 flex-1 overflow-y-auto"><Outlet /></main>
    </div>
  )
}

export function PageHeader({ title, subtitle, children }: { title: string; subtitle?: string; children?: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 px-8 pt-8 pb-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="text-muted-foreground mt-1 text-sm">{subtitle}</p>}
      </div>
      <div className="flex items-center gap-2">{children}</div>
    </div>
  )
}

