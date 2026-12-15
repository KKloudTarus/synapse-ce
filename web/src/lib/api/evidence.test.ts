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

  it('keeps an imported summary out of the stored DAST outcome', async () => {
    respond({ items: [link('ev-local', false), link('ev-imported', true)], intact: true, head: 'hash-ev-imported', verified: 2 })
    const view = latestStoredDastOutcome(await api.evidenceLedger('eng-1'))
    expect(view).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-local' } })
  })
})
