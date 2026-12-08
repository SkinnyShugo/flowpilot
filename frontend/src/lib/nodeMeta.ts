import { Bot, CheckCircle2, GitBranch, Bell, ShieldCheck, Zap, Play, Sparkles, UserSearch } from 'lucide-react'
import type { NodeType } from './types'

export const NODE_META: Record<NodeType, { label: string; icon: typeof Zap; accent: string; chip: string; description: string }> = {
  trigger: { label: 'Trigger', icon: Play, accent: 'border-violet-300 bg-violet-50 dark:bg-violet-950/40', chip: 'bg-violet-600 text-white', description: 'Starts the workflow (webhook, schedule, manual).' },
  validate: { label: 'Validate', icon: CheckCircle2, accent: 'border-orange-400 bg-white dark:bg-zinc-900', chip: 'bg-orange-500 text-white', description: 'Checks required fields before anything runs.' },
  identify: { label: 'Identify', icon: UserSearch, accent: 'border-indigo-200 bg-white dark:bg-zinc-900', chip: 'bg-indigo-600 text-white', description: 'Extracts and normalises identity fields (name, email…) from the input.' },
  action: { label: 'Action', icon: Zap, accent: 'border-sky-200 bg-white dark:bg-zinc-900', chip: 'bg-sky-600 text-white', description: 'Does work: call an API, git, tests, etc.' },
  ai_process: { label: 'AI Process', icon: Bot, accent: 'border-emerald-200 bg-white dark:bg-zinc-900', chip: 'bg-emerald-600 text-white', description: 'Runs a prompt on a configured AI provider.' },
  ai_task: { label: 'AI Task', icon: Sparkles, accent: 'border-lime-200 bg-white dark:bg-zinc-900', chip: 'bg-lime-600 text-white', description: 'A focused AI sub-task (classify, extract, summarise).' },
  if_else: { label: 'If / Else', icon: GitBranch, accent: 'border-amber-300 bg-amber-50 dark:bg-amber-950/30', chip: 'bg-amber-500 text-white', description: 'Branches on a condition: true / false.' },
  approval: { label: 'Approval', icon: ShieldCheck, accent: 'border-rose-200 bg-rose-50 dark:bg-rose-950/30', chip: 'bg-rose-600 text-white', description: 'Pauses for a human decision.' },
  notify: { label: 'Notify', icon: Bell, accent: 'border-teal-200 bg-white dark:bg-zinc-900', chip: 'bg-teal-600 text-white', description: 'Sends a message (Slack, email, log).' },
}

export const STATUS_STYLE: Record<string, string> = {
  pending: 'bg-zinc-100 text-zinc-700 dark:bg-zinc-800 dark:text-zinc-300',
  running: 'bg-sky-100 text-sky-800 dark:bg-sky-900/50 dark:text-sky-200',
  waiting_approval: 'bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-200',
  succeeded: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-900/50 dark:text-emerald-200',
  failed: 'bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-200',
  rejected: 'bg-rose-100 text-rose-800 dark:bg-rose-900/50 dark:text-rose-200',
  skipped: 'bg-zinc-100 text-zinc-500 dark:bg-zinc-800 dark:text-zinc-400',
  cancelled: 'bg-zinc-200 text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400',
}

/** Builder palette order. */
export const PALETTE: NodeType[] = ['trigger', 'validate', 'identify', 'action', 'ai_process', 'ai_task', 'if_else', 'approval', 'notify']
