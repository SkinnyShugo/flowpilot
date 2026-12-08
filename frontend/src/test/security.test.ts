import { afterEach, describe, expect, it, vi } from 'vitest'
import { safeHttpUrl } from '@/lib/safeUrl'
import { api, ApiError, auth } from '@/lib/api'

describe('safeHttpUrl', () => {
  it('allows only http(s)', () => {
    expect(safeHttpUrl('https://de.sentry.io/organizations/x/issues/1/')).toBeDefined()
    expect(safeHttpUrl('javascript:alert(1)')).toBeUndefined()
    expect(safeHttpUrl('data:text/html,<script>')).toBeUndefined()
    expect(safeHttpUrl('not a url')).toBeUndefined()
    expect(safeHttpUrl(undefined)).toBeUndefined()
  })
})

describe('api client', () => {
  afterEach(() => { vi.restoreAllMocks(); auth.clear() })
  it('sends the bearer token and surfaces server errors', async () => {
    auth.set('tok123')
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ error: 'forbidden' }), { status: 403 }))
    await expect(api.providers()).rejects.toBeInstanceOf(ApiError)
    const [, init] = fetchMock.mock.calls[0]
    expect((init?.headers as Record<string, string>).Authorization).toBe('Bearer tok123')
  })
  it('keeps the access token in memory only (no web storage)', () => {
    auth.set('abc')
    expect(auth.get()).toBe('abc')
    expect(JSON.stringify({ ...sessionStorage })).not.toContain('abc')
    expect(JSON.stringify({ ...localStorage })).not.toContain('abc')
  })
  it('does not send cookies on API calls (bearer only => not CSRF-able)', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('[]', { status: 200 }))
    await api.workflows()
    expect(fetchMock.mock.calls[0][1]?.credentials).toBe('omit')
  })
  it('on 401 tries one refresh with the CSRF header, then gives up', async () => {
    document.cookie = 'fp_csrf=csrf123; path=/'
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ error: 'nope' }), { status: 401 }))
    await expect(api.workflows()).rejects.toBeInstanceOf(ApiError)
    const refresh = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/api/v1/auth/refresh'))
    expect(refresh).toBeDefined()
    expect((refresh![1]?.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf123')
    expect(fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/api/v1/workflows')).length).toBe(1)
    document.cookie = 'fp_csrf=; Max-Age=0; path=/'
  })
})
