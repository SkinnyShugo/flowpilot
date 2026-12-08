import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ReauthRequiredError } from '@/lib/api'

afterEach(() => vi.unstubAllGlobals())

describe('step-up', () => {
  it('surfaces reauth_required without refreshing or logging out', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ error: 'reauth_required', maxAgeSeconds: 600 }), { status: 401 }))
    vi.stubGlobal('fetch', fetchMock)
    await expect(api.decide('a1', 'approve', '', 'abc')).rejects.toBeInstanceOf(ReauthRequiredError)
    expect(fetchMock).toHaveBeenCalledTimes(1) // no /auth/refresh call
  })
})
