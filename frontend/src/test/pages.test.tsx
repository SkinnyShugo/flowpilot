import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import Approvals from '@/pages/Approvals'
import Providers from '@/pages/Providers'
import Login from '@/pages/Login'
import { StaticAuthProvider } from '@/lib/auth'

const approver = { sub: 'u1', roles: ['approver'], permissions: ['workflows:read', 'approvals:decide'] }
const viewer = { sub: 'u2', roles: ['viewer'], permissions: ['workflows:read'] }

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'Content-Type': 'application/json' } })

afterEach(() => vi.restoreAllMocks())

describe('Approvals page', () => {
  it('renders pending approvals and posts a decision', async () => {
    const approval = { id: 'ap1', runId: 'run-1234567890', nodeId: 'approve_staging', title: 'Merge into staging?', summary: 'PR #4', status: 'pending', createdAt: new Date().toISOString(), context: { prUrl: 'javascript:alert(1)' } }
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (String(input).includes('/decision')) return json({ ...approval, status: 'approved' })
      expect(init?.method).toBe('GET')
      return json([approval])
    })
    render(<MemoryRouter><StaticAuthProvider user={approver}><Approvals /></StaticAuthProvider></MemoryRouter>)
    expect(await screen.findByText('Merge into staging?')).toBeInTheDocument()
    // Untrusted PR URL with a javascript: scheme must not become a link.
    expect(screen.queryByText(/Open pull request/)).toBeNull()
    await userEvent.click(screen.getByRole('button', { name: /approve/i }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/api/v1/approvals/ap1/decision'))).toBe(true))
    const call = fetchMock.mock.calls.find(([u]) => String(u).includes('/decision'))!
    expect(JSON.parse(String(call[1]?.body))).toEqual({ decision: 'approve', comment: '' })
  })
})

describe('Permission-aware UI (UX only)', () => {
  it('hides decision buttons without approvals:decide', async () => {
    const approval = { id: 'ap1', runId: 'run-1234567890', nodeId: 'gate', title: 'Gate', status: 'pending', createdAt: new Date().toISOString() }
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json([approval]))
    render(<MemoryRouter><StaticAuthProvider user={viewer}><Approvals /></StaticAuthProvider></MemoryRouter>)
    expect(await screen.findByText('Gate')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /approve/i })).toBeNull()
  })
  it('echoes the bound commit SHA when approving', async () => {
    const approval = { id: 'ap2', runId: 'run-1', nodeId: 'production_gate', title: 'Prod', status: 'pending', createdAt: new Date().toISOString(), context: { commitSha: 'abc123def456' } }
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => String(input).includes('/decision') ? json({ ...approval, status: 'approved' }) : json([approval]))
    render(<MemoryRouter><StaticAuthProvider user={approver}><Approvals /></StaticAuthProvider></MemoryRouter>)
    await userEvent.click(await screen.findByRole('button', { name: /approve/i }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u]) => String(u).includes('/decision'))).toBe(true))
    const call = fetchMock.mock.calls.find(([u]) => String(u).includes('/decision'))!
    expect(JSON.parse(String(call[1]?.body)).commitSha).toBe('abc123def456')
  })
})

describe('Login page', () => {
  it('renders a password form', () => {
    render(<MemoryRouter><StaticAuthProvider user={null}><Login /></StaticAuthProvider></MemoryRouter>)
    expect((screen.getByLabelText('Password') as HTMLInputElement).type).toBe('password')
    expect(screen.getByRole('button', { name: /sign in/i })).toBeInTheDocument()
  })
})

describe('Providers page', () => {
  it('shows only the masked key hint and offers local models', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json([{ id: 'p1', name: 'Ollama', kind: 'ollama', baseUrl: 'http://ollama:11434/v1', defaultModel: 'llama3.1', keyHint: '••••abcd', createdAt: '' }]))
    render(<MemoryRouter><StaticAuthProvider user={approver}><Providers /></StaticAuthProvider></MemoryRouter>)
    expect(await screen.findByText('key ••••abcd')).toBeInTheDocument()
    expect(screen.getAllByText('Local').length).toBeGreaterThan(0)
    expect((screen.getByLabelText(/API key/) as HTMLInputElement).type).toBe('password')
  })
})
