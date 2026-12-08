import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import Users from '@/pages/Users'
import { RequirePermission, StaticAuthProvider } from '@/lib/auth'

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'Content-Type': 'application/json' } })
afterEach(() => vi.restoreAllMocks())

const admin = { sub: 'u-admin', roles: ['admin'], permissions: ['users:manage', 'workflows:read'] }
const users = [
  { id: 'u-admin', email: 'admin@example.com', name: 'Admin', roles: ['admin'], disabled: false, createdAt: '' },
  { id: 'u-bob', email: 'bob@example.com', name: 'Bob', roles: ['viewer'], disabled: false, createdAt: '', lockedUntil: new Date(Date.now() + 60_000).toISOString() },
]

function page(user = admin) {
  return render(<MemoryRouter><StaticAuthProvider user={user}><RequirePermission perm="users:manage"><Users /></RequirePermission></StaticAuthProvider></MemoryRouter>)
}

describe('Users & roles page', () => {
  it('lists users, protects the current user and unlocks a locked account', async () => {
    const f = vi.spyOn(globalThis, 'fetch').mockImplementation(async (_u, init) => (init?.method === 'PATCH' ? json(users[1]) : json(users)))
    page()
    expect(await screen.findByText('bob@example.com')).toBeInTheDocument()
    expect(screen.getByRole('switch', { name: 'Active admin@example.com' })).toBeDisabled()
    await userEvent.click(screen.getByRole('button', { name: /unlock/i }))
    await waitFor(() => expect(f.mock.calls.some(([u, i]) => String(u).endsWith('/api/v1/users/u-bob') && i?.method === 'PATCH')).toBe(true))
    const call = f.mock.calls.find(([, i]) => i?.method === 'PATCH')!
    expect(JSON.parse(String(call[1]?.body))).toEqual({ unlock: true })
  })

  it('creates a user and clears the password field', async () => {
    const f = vi.spyOn(globalThis, 'fetch').mockImplementation(async (_u, init) => (init?.method === 'POST' ? json(users[1], 201) : json(users)))
    page()
    await screen.findByText('bob@example.com')
    const form = screen.getByRole('form', { name: 'Create user' })
    await userEvent.type(within(form).getByLabelText('Email'), 'carol@example.com')
    await userEvent.type(within(form).getByLabelText('Initial password'), 'short')
    await userEvent.click(within(form).getByRole('button', { name: /create user/i }))
    expect(await screen.findByText(/at least 12/)).toBeInTheDocument()
    await userEvent.type(within(form).getByLabelText('Initial password'), '-but-now-long-enough')
    await userEvent.click(within(form).getByRole('button', { name: 'Approver' }))
    await userEvent.click(within(form).getByRole('button', { name: /create user/i }))
    await waitFor(() => expect(f.mock.calls.some(([, i]) => i?.method === 'POST')).toBe(true))
    const body = JSON.parse(String(f.mock.calls.find(([, i]) => i?.method === 'POST')![1]?.body))
    expect(body).toMatchObject({ email: 'carol@example.com', roles: ['viewer', 'approver'] })
    await waitFor(() => expect((within(form).getByLabelText('Initial password') as HTMLInputElement).value).toBe(''))
  })

  it('is not shown without users:manage', () => {
    page({ sub: 'v', roles: ['viewer'], permissions: ['workflows:read'] })
    expect(screen.getByText('Not allowed')).toBeInTheDocument()
  })
})
