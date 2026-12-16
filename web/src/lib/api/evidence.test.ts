import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '.'
import { latestStoredDastOutcome } from '../dastStoredOutcome'

// The evidence ledger adapter maps the server's PascalCase evidence links, including whether a link
// arrived in an imported bundle, so history views can tell imported records from records sealed here.
describe('evidence ledger adapter', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })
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
