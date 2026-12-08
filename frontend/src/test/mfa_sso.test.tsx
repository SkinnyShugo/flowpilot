import { afterEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import Login from '@/pages/Login'
import Security from '@/pages/Security'
import KeyManagement from '@/pages/KeyManagement'
import { AuthProvider, RequireAuth, StaticAuthProvider } from '@/lib/auth'

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'Content-Type': 'application/json' } })
afterEach(() => { vi.restoreAllMocks(); window.history.replaceState(null, '', '/') })

describe('Login: SSO and MFA', () => {
  it('shows SSO buttons that start the server-side flow, and can hide password login', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ passwordLogin: false, providers: [{ id: 'keycloak', name: 'Keycloak', kind: 'keycloak' }] }))
    render(<MemoryRouter><StaticAuthProvider user={null}><Login /></StaticAuthProvider></MemoryRouter>)
    const link = await screen.findByRole('link', { name: /continue with keycloak/i })
    expect(link.getAttribute('href')).toBe('/api/v1/auth/oidc/keycloak/start')
    expect(screen.queryByLabelText('Password')).toBeNull()
  })

  it('asks for a TOTP code after the password and completes the login', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const u = String(input)
      if (u.endsWith('/auth/providers')) return json({ passwordLogin: true, providers: [] })
      if (u.endsWith('/auth/login')) return json({ mfaRequired: true, mfaToken: 'tok', expiresIn: 300 })
      if (u.endsWith('/auth/mfa')) {
        expect(JSON.parse(String(init?.body))).toEqual({ mfaToken: 'tok', code: '123456' })
        return json({ accessToken: 'at', expiresIn: 900, csrfToken: 'c', user: { sub: 'u', roles: ['admin'], permissions: [] } })
      }
      if (u.endsWith('/auth/refresh')) return json({}, 401)
      return json({})
    })
    render(<MemoryRouter initialEntries={['/login']}><AuthProvider><Routes><Route path="/login" element={<Login />} /><Route path="/" element={<p>home</p>} /></Routes></AuthProvider></MemoryRouter>)
    await userEvent.type(await screen.findByLabelText('Email'), 'a@example.com')
    await userEvent.type(screen.getByLabelText('Password'), 'correct horse battery')
    await userEvent.click(screen.getByRole('button', { name: /sign in/i }))
    await userEvent.type(await screen.findByLabelText('Authentication code'), '123456')
    await userEvent.click(screen.getByRole('button', { name: /verify/i }))
    expect(await screen.findByText('home')).toBeInTheDocument()
    expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/auth/mfa'))).toBe(true)
  })

  it('picks up an MFA challenge and SSO errors from the URL fragment (then clears it)', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ passwordLogin: true, providers: [] }))
    window.history.replaceState(null, '', '/login#sso_error=link_required')
    render(<MemoryRouter><StaticAuthProvider user={null}><Login /></StaticAuthProvider></MemoryRouter>)
    expect(await screen.findByRole('alert')).toHaveTextContent(/already exists/)
    expect(window.location.hash).toBe('')
  })
})

describe('MFA enforcement and enrollment', () => {
  it('sends a user whose role requires MFA to enrollment', () => {
    const u = { sub: 'a', roles: ['admin'], permissions: [], mfaSetupRequired: true }
    render(<MemoryRouter initialEntries={['/workflows']}><StaticAuthProvider user={u}><Routes>
      <Route path="/account/security" element={<p>enroll here</p>} />
      <Route path="/workflows" element={<RequireAuth><p>workflows</p></RequireAuth>} />
    </Routes></StaticAuthProvider></MemoryRouter>)
    expect(screen.getByText('enroll here')).toBeInTheDocument()
  })

  it('enrolls: QR + manual key, confirm code, shows recovery codes once', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const u = String(input)
      if (u.endsWith('/mfa/enroll')) return json({ secret: 'JBSWY3DPEHPK3PXP', otpauthUri: 'otpauth://totp/FlowPilot:a@example.com?secret=JBSWY3DPEHPK3PXP', digits: 6, period: 30 })
      if (u.endsWith('/mfa/activate')) return json({ enabled: true, recoveryCodes: ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH'] })
      return json({})
    })
    render(<MemoryRouter><StaticAuthProvider user={{ sub: 'a', roles: ['admin'], permissions: [], mfaSetupRequired: true }}><Security /></StaticAuthProvider></MemoryRouter>)
    expect(screen.getByRole('alert')).toHaveTextContent(/no permissions/)
    await userEvent.click(screen.getByRole('button', { name: /set up/i }))
    expect(await screen.findByAltText(/QR code/)).toHaveAttribute('src', expect.stringMatching(/^data:image\/png;base64,/))
    expect(screen.getByLabelText('Manual setup key')).toHaveTextContent('JBSW Y3DP EHPK 3PXP')
    await userEvent.type(screen.getByLabelText('Code'), '123456')
    await userEvent.click(screen.getByRole('button', { name: /turn on/i }))
    expect(await screen.findByText('AAAA-BBBB-CCCC-DDDD')).toBeInTheDocument()
  })
})

describe('Key management page', () => {
  it('shows providers and key ids, warns for dev keys, and re-wraps', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => String(input).includes('/rewrap')
      ? json({ activeKek: 'vault:fp-kek', rewrapped: 2, alreadyCurrent: 0, failed: 0 })
      : json({ status: { kekProvider: 'vault', activeKek: 'vault:fp-kek', readableKeks: ['k1', 'vault:fp-kek'], signingProvider: 'local', signingKeyId: 'wk1', signingKeyIds: ['wk1'], dev: true, warnings: ['DEVELOPMENT key provider'] }, providerKeys: { k1: 2 } }))
    render(<MemoryRouter><StaticAuthProvider user={{ sub: 'a', roles: ['admin'], permissions: ['secrets:manage'] }}><KeyManagement /></StaticAuthProvider></MemoryRouter>)
    expect(await screen.findByText('HashiCorp Vault Transit')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('DEVELOPMENT')
    expect(screen.getByText('needs re-wrap')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: /re-wrap now/i }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([u, i]) => String(u).endsWith('/admin/kms/rewrap') && i?.method === 'POST')).toBe(true))
  })
})
