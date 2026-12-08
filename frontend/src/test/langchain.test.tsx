import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import Providers from '@/pages/Providers'
import { langChainLabel } from '@/lib/langchain'
import { StaticAuthProvider } from '@/lib/auth'
import { validateNodeConfig } from '@/components/workflow/schemas'
import type { FlowNode } from '@/lib/types'

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'Content-Type': 'application/json' } })
afterEach(() => vi.restoreAllMocks())

const prov = { id: 'p1', name: 'Local', kind: 'ollama', baseUrl: 'http://ollama:11434/v1', defaultModel: 'llama3.1', createdAt: '' }
const manager = { sub: 'u1', roles: ['admin'], permissions: ['providers:manage', 'workflows:read'] }
const viewer = { sub: 'u2', roles: ['viewer'], permissions: ['workflows:read'] }
const page = (user = manager) => render(<MemoryRouter><StaticAuthProvider user={user}><Providers /></StaticAuthProvider></MemoryRouter>)

describe('LangChain engine: Providers page', () => {
  it('toggles the per-provider switch and shows the worker status after a test', async () => {
    const f = vi.spyOn(globalThis, 'fetch').mockImplementation(async (u, init) => {
      if (String(u).endsWith('/langchain')) return json({ ...prov, options: { langchain: true } })
      if (String(u).endsWith('/test')) return json({ ok: true, result: { engines: { langchain: { enabled: false, installed: true, ready: false, reason: 'installed but disabled on the worker: set FLOWPILOT_LANGCHAIN_ENABLED=1' } } } })
      return json(init?.method && init.method !== 'GET' ? prov : [prov])
    })
    page()
    const sw = await screen.findByRole('switch', { name: 'LangChain engine Local' })
    expect(sw).not.toBeChecked()
    await userEvent.click(sw)
    await waitFor(() => expect(f.mock.calls.some(([u, i]) => String(u).endsWith('/api/v1/providers/p1/langchain') && i?.method === 'PUT')).toBe(true))
    const call = f.mock.calls.find(([u]) => String(u).endsWith('/langchain'))!
    expect(JSON.parse(String(call[1]?.body))).toEqual({ enabled: true })
    await userEvent.click(screen.getByRole('button', { name: /test connection/i }))
    expect(await screen.findByText(/FLOWPILOT_LANGCHAIN_ENABLED=1/)).toBeInTheDocument()
  })

  it('disables the switch without providers:manage', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => json([prov]))
    page(viewer)
    expect(await screen.findByRole('switch', { name: 'LangChain engine Local' })).toBeDisabled()
  })

  it('labels every status clearly', () => {
    expect(langChainLabel(undefined).ok).toBe(false)
    expect(langChainLabel({ enabled: false, installed: false, ready: false, reason: 'not installed on the worker' }).text).toMatch(/not installed/)
    expect(langChainLabel({ enabled: true, installed: true, ready: true, reason: '', test: { ok: true } })).toEqual({ text: 'ready (test call OK)', ok: true })
    expect(langChainLabel({ enabled: true, installed: true, ready: true, reason: '', test: { ok: false, error: 'HTTP 401' } }).ok).toBe(false)
  })
})

describe('LangChain engine: node config', () => {
  const node = (config: Record<string, unknown>): FlowNode => ({ id: 'a', type: 'ai_process', name: 'A', config } as FlowNode)
  const tool = { name: 'lookup_order', parameters: { type: 'object' } }
  it('accepts native and langchain with tools', () => {
    expect(validateNodeConfig(node({ prompt: 'p' }))).toEqual({})
    expect(validateNodeConfig(node({ prompt: 'p', engine: 'langchain', tools: [tool] }))).toEqual({})
  })
  it('rejects tools without langchain, bad engines and code-bearing tools', () => {
    expect(validateNodeConfig(node({ prompt: 'p', tools: [tool] })).tools).toMatch(/LangChain/)
    expect(validateNodeConfig(node({ prompt: 'p', engine: 'agent' })).engine).toBeDefined()
    expect(validateNodeConfig(node({ prompt: 'p', engine: 'langchain', tools: [{ ...tool, code: 'import os' }] })).tools).toBeDefined()
  })
})
