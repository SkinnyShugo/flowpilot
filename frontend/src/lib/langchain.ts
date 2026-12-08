import type { LangChainStatus } from './types'

/** Human-readable LangChain engine status from the last provider test. */
export function langChainLabel(s?: LangChainStatus): { text: string; ok: boolean } {
  if (!s) return { text: 'Run “Test connection” to check the worker', ok: false }
  if (!s.ready) return { text: s.reason || 'unavailable on the worker', ok: false }
  if (s.test && !s.test.ok) return { text: `worker ready, test call failed: ${s.test.error ?? 'error'}`, ok: false }
  return { text: s.test ? 'ready (test call OK)' : 'ready on the worker', ok: true }
}
