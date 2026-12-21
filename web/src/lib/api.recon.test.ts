import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from './api'

describe('recon results API', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })

  it('reads a run’s results from the results route with both ids encoded', async () => {
    const wire = {
      runId: 'run/1',
      available: true,
      results: [{ kind: 'url', value: 'https://a.example.com', detail: '200', httpStatus: 200, certificate: { trust: 'unchecked', reason: 'not_recorded' } }],
    }
    fetchSpy.mockResolvedValueOnce({ ok: true, status: 200, json: async () => wire } as Response)
    const got = await api.reconRunResults('eng 1', 'run/1')
    expect(fetchSpy).toHaveBeenCalledWith('/api/v1/engagements/eng%201/recon/runs/run%2F1/results', expect.any(Object))
    expect(got).toEqual(wire)
  })
})
