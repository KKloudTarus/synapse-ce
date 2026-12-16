import { afterEach, describe, expect, it, vi } from 'vitest'
import { api } from '../api'

const linkWire = { ID: 'ev-1', EngagementID: 'eng-1', Kind: 'screenshot', StorageRef: 'abc', Hash: 'h', CreatedAt: '2026-12-15T00:00:00Z' }

describe('captureEvidence', () => {
  afterEach(() => vi.restoreAllMocks())

  it('sends the caller idempotency key', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({ ok: true, status: 201, json: async () => linkWire } as Response)

    await api.captureEvidence('eng-1', 'screenshot', 'shot.png', 'login', 'Ynl0ZXM=', 'retry-key')

    const [url, init] = fetchSpy.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/v1/engagements/eng-1/evidence')
    expect(new Headers(init.headers).get('Idempotency-Key')).toBe('retry-key')
    expect(JSON.parse(String(init.body))).toEqual({ kind: 'screenshot', filename: 'shot.png', note: 'login', content_base64: 'Ynl0ZXM=' })
  })

  it('generates a distinct key per call when none is supplied', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce({ ok: true, status: 201, json: async () => linkWire } as Response)
      .mockResolvedValueOnce({ ok: true, status: 201, json: async () => linkWire } as Response)

    await api.captureEvidence('eng-1', 'artifact', 'a.bin', '', 'YQ==')
    await api.captureEvidence('eng-1', 'artifact', 'a.bin', '', 'YQ==')

    const keys = fetchSpy.mock.calls.map(([, init]) => new Headers((init as RequestInit).headers).get('Idempotency-Key'))
    expect(keys[0]).toBeTruthy()
    expect(keys[1]).toBeTruthy()
    expect(keys[1]).not.toBe(keys[0])
  })
})
