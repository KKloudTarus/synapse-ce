import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { setupServer } from 'msw/node'
import { handlers } from './handlers'
import { matchGenerated } from './generated'

const server = setupServer(...handlers)
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
afterAll(() => server.close())
afterEach(() => vi.unstubAllEnvs())
const request = (path: string, method = 'GET') => fetch(new URL(`/api/v1${path}`, window.location.origin), { method })

describe('Shared dev mock contracts', () => {
  it('serves current, unobserved and switched-off capabilities in the browser catalog', async () => {
    vi.stubEnv('VITE_PLAYGROUND', '1')
    const { capabilities } = await (await request('/capabilities')).json()
    for (const { readiness } of capabilities) {
      expect(readiness.reason).toBeTruthy()
      expect('observed_at' in readiness).toBe(readiness.source === 'this_process')
      expect('observed_age_seconds' in readiness).toBe(readiness.source === 'this_process')
    }
    const worker = { state: 'unknown', source: 'none', reason: 'Work runs on synapse-worker; this server records no worker readiness.' }
    const workerEntries = [
      expect.objectContaining({ key: 'docpublish', enabled: true, switch: '', readiness: worker }),
      expect.objectContaining({ key: 'ticketing', enabled: true, readiness: worker }),
      expect.objectContaining({ key: 'notifications', enabled: true, readiness: worker }),
    ]
    expect(matchGenerated('GET', '/api/v1/capabilities').body).toEqual({ capabilities: expect.arrayContaining(workerEntries) })
    expect(capabilities).toEqual(expect.arrayContaining([
      ...workerEntries,
      expect.objectContaining({ key: 'fleet', enabled: true, readiness: expect.objectContaining({
        state: 'available', source: 'this_process', observed_at: expect.any(String), observed_age_seconds: 0,
      }) }),
      expect.objectContaining({ key: 'oidc', enabled: false, readiness: expect.objectContaining({ state: 'unavailable', source: 'configuration' }) }),
    ]))
  })

  it.each(['POST', 'PATCH', 'PUT', 'DELETE'])('keeps the plain-dev %s fallback while rejecting unsupported playground writes', async method => {
    vi.stubEnv('VITE_PLAYGROUND', '')
    const dev = await request('/some/unmocked/thing', method)
    expect(dev.status).toBe(200)
    expect(await dev.json()).toEqual({ ok: true })
    vi.stubEnv('VITE_PLAYGROUND', '1')
    expect((await request('/some/unmocked/thing', method)).status).toBe(422)
  })
  it('reads back the confirmed response halt after a mock halt request', async () => {
    const result = await request('/redteam/halt', 'POST')
    const status = await request('/blueteam/response/halt')
    const expected = { dispatch_halt: 'confirmed', generation: 1, pending_verification: [], verification_known: true }
    expect((await result.json()).response_halt).toEqual({ ...expected, halted: 0, failures: 0 })
    expect(await status.json()).toEqual(expected)
  })
  it('retains generated write response shapes in plain dev', async () => {
    vi.stubEnv('VITE_PLAYGROUND', '')
    const path = '/api/v1/quality-gates/gate-1'
    const generated = matchGenerated('PUT', path)
    const result = await request('/quality-gates/gate-1', 'PUT')
    expect(result.status).toBe(200)
    expect(await result.json()).toEqual(generated.found && generated.body !== null ? generated.body : { ok: true })
  })
  it.each(['agent-sessions', 'agent-approvals', 'agent-readiness', 'agent-sessions/sess-001', 'agent-sessions/sess-001/plan', 'agent-sessions/sess-001/decisions'])('retains the %s fixture without the playground flag', async route => {
    vi.stubEnv('VITE_PLAYGROUND', '')
    const result = await request(`/engagements/eng-001/${route}`)
    expect(result.status).toBe(200)
    const body = await result.json()
    expect(body).toBeTruthy()
    expect(body.error).toBeUndefined()
  })
})
