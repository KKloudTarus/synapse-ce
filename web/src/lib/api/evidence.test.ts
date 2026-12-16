import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '.'
import { latestStoredDastOutcome } from '../dastStoredOutcome'

// The evidence ledger adapter maps the server's PascalCase evidence links, including whether a link
// arrived in an imported bundle, so history views can tell imported records from records sealed here.
describe('evidence ledger adapter', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })
  afterEach(() => vi.restoreAllMocks())
  function respond(body: unknown, status = 200) {
    fetchSpy.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body } as unknown as Response)
  }
  const link = (id: string, imported: boolean | undefined) => ({
    ID: id,
    Kind: 'dast_active_proofs',
    // A complete active phase with explicit zero counts, so the local row projects as a stored record.
    Content: btoa(JSON.stringify({ incomplete: false, requests: 0, insertion_points: 0, skipped: 0, proofs: [] })),
    Hash: `hash-${id}`,
    PreviousHash: '',
    StorageRef: '',
    CreatedBy: 'reviewer-fixture',
    CreatedAt: '2026-12-01T10:00:00Z',
    ...(imported === undefined ? {} : { Imported: imported }),
  })

  it('carries the imported flag through the mapper', async () => {
    respond({ items: [link('ev-local', false), link('ev-imported', true), link('ev-legacy', undefined)], intact: true, head: 'hash-ev-legacy', verified: 3 })
    const ledger = await api.evidenceLedger('eng-1')
    expect(ledger.items.map((i) => [i.id, i.imported])).toEqual([
      ['ev-local', false],
      ['ev-imported', true],
      ['ev-legacy', false],
    ])
  })

  // Only an explicit boolean true verifies the chain. A missing, null or non-boolean verdict must
  // leave the history view unverified, never show the valid local record.
  it.each([
    ['omitted', {}],
    ['null', { intact: null }],
    ['the string "false"', { intact: 'false' }],
    ['the number 1', { intact: 1 }],
  ])('keeps the DAST history unverified when intact is %s', async (_name, verdict) => {
    respond({ items: [link('ev-local', false)], head: 'hash-ev-local', verified: 1, ...verdict })
    const ledger = await api.evidenceLedger('eng-1')
    expect(ledger.intact).toBe(false)
    expect(ledger.intactReported).toBe(false)
    expect(latestStoredDastOutcome(ledger)).toEqual({
      state: 'unverified',
      reason: 'The server did not report whether the evidence chain verified.',
    })
  })

  it('reads an explicit verdict as reported', async () => {
    respond({ items: [link('ev-local', false)], intact: true, head: 'hash-ev-local', verified: 1 })
    const verified = await api.evidenceLedger('eng-1')
    expect([verified.intact, verified.intactReported]).toEqual([true, true])
    expect(latestStoredDastOutcome(verified)).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-local' } })

    respond({ items: [link('ev-local', false)], intact: false, head: 'hash-ev-local', verified: 0, error: 'link 1 hash mismatch' })
    const failed = await api.evidenceLedger('eng-1')
    expect([failed.intact, failed.intactReported]).toEqual([false, true])
    expect(latestStoredDastOutcome(failed)).toEqual({ state: 'unverified', reason: 'link 1 hash mismatch' })
  })

  it('keeps an imported summary out of the stored DAST outcome', async () => {
    respond({ items: [link('ev-local', false), link('ev-imported', true)], intact: true, head: 'hash-ev-imported', verified: 2 })
    const view = latestStoredDastOutcome(await api.evidenceLedger('eng-1'))
    expect(view).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-local' } })
  })
})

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
