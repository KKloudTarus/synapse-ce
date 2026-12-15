import { describe, expect, it } from 'vitest'
import type { EvidenceItem, EvidenceLedger } from './types'
import { DAST_ACTIVE_KIND, DAST_PASSIVE_KIND, MAX_REASON_CHARS, latestStoredDastOutcome } from './dastStoredOutcome'

function b64(value: unknown): string {
  return btoa(typeof value === 'string' ? value : JSON.stringify(value))
}

function item(id: string, kind: string, content: unknown, storageRef = ''): EvidenceItem {
  return { id, kind, contentBase64: b64(content), hash: `hash-${id}`, previousHash: '', storageRef, createdBy: 'reviewer-fixture', createdAt: '2026-12-01T10:00:00Z' }
}

function ledger(items: EvidenceItem[], intact = true, error = ''): EvidenceLedger {
  return { items, intact, head: '', verified: items.length, error }
}

const PROOF = { check_id: 'xss.reflected', version: '1', normalized_endpoint: 'GET /q', hash: 'deadbeef' }
const OTHER_PROOF = { ...PROOF, check_id: 'header.hsts', hash: 'cafef00d' }

const INCOMPLETE_ACTIVE = { requests: 40, insertion_points: 12, skipped: 3, incomplete: true, reason: 'request budget exhausted', proofs: [PROOF], findings: [{ confirmed: true }, { confirmed: false }], rejected: 0 }

describe('latestStoredDastOutcome', () => {
  it('projects a stored incomplete active phase with its reason and counts', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE)]))
    expect(view).toEqual({
      state: 'record',
      outcome: { phase: 'active', incomplete: true, reason: 'request budget exhausted', requests: 40, insertionPoints: 12, skipped: 3, proofs: 1, confirmed: 1, evidenceId: 'ev-1', hash: 'hash-ev-1', sealedAt: '2026-12-01T10:00:00Z' },
    })
  })

  it('projects a completed passive proof set as complete', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-2', DAST_PASSIVE_KIND, [PROOF, OTHER_PROOF])]))
    expect(view).toMatchObject({ state: 'record', outcome: { phase: 'passive', incomplete: false, proofs: 2, requests: null, confirmed: null } })
  })

  it('takes the last DAST record in chain order and ignores unrelated kinds', () => {
    const view = latestStoredDastOutcome(ledger([
      item('ev-old', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE),
      item('ev-new', DAST_PASSIVE_KIND, []),
      item('ev-other', 'scan_summary', { ok: true }),
    ]))
    expect(view).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-new', incomplete: false } })
  })

  it('ignores an operator-captured artifact filed under a DAST kind', () => {
    const view = latestStoredDastOutcome(ledger([
      item('ev-sealed', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE),
      item('ev-upload', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, incomplete: false }, 'blob-sha'),
    ]))
    expect(view).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-sealed', incomplete: true } })
  })

  it('reports an empty ledger as empty', () => {
    expect(latestStoredDastOutcome(ledger([]))).toEqual({ state: 'empty' })
  })

  it('shows nothing from a chain that failed verification', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE)], false, 'link 3 hash mismatch'))
    expect(view).toEqual({ state: 'unverified', reason: 'link 3 hash mismatch' })
  })

  it.each([
    ['undecodable content', { ...item('ev-bad', DAST_ACTIVE_KIND, {}), contentBase64: '%%%' }],
    ['non-JSON content', item('ev-bad', DAST_ACTIVE_KIND, 'not json')],
    ['an active summary without an incomplete flag', item('ev-bad', DAST_ACTIVE_KIND, { requests: 4 })],
    ['a passive record that is not a proof list', item('ev-bad', DAST_PASSIVE_KIND, { proofs: [] })],
    ['a passive proof list holding null', item('ev-bad', DAST_PASSIVE_KIND, [null])],
    ['a passive proof list holding a number', item('ev-bad', DAST_PASSIVE_KIND, [42])],
    ['a passive proof without a check id', item('ev-bad', DAST_PASSIVE_KIND, [{ hash: 'deadbeef' }])],
    ['a passive proof with an empty hash', item('ev-bad', DAST_PASSIVE_KIND, [PROOF, { ...PROOF, hash: '' }])],
    ['an active proof list holding null', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: false, proofs: [null] })],
    ['an active proof list holding an empty record', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: false, proofs: [{}] })],
    ['an active proof collection that is not a list', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: false, proofs: 3 })],
  ])('reports %s as unreadable instead of guessing', (_name, record) => {
    expect(latestStoredDastOutcome(ledger([record]))).toEqual({ state: 'unreadable', evidenceId: 'ev-bad' })
  })

  it('bounds a long stored reason', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, reason: 'x'.repeat(1000) })]))
    expect(view.state).toBe('record')
    if (view.state === 'record') expect(view.outcome.reason).toHaveLength(MAX_REASON_CHARS)
  })

  it('keeps a missing count unknown instead of zero', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, { incomplete: true, reason: 'wall clock reached' })]))
    expect(view).toMatchObject({ state: 'record', outcome: { requests: null, insertionPoints: null, skipped: null, confirmed: null, proofs: null } })
  })

  it('shows zero proofs only for an explicit empty collection', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, { incomplete: false, proofs: [] })]))
    expect(view).toMatchObject({ state: 'record', outcome: { proofs: 0 } })
    const passive = latestStoredDastOutcome(ledger([item('ev-2', DAST_PASSIVE_KIND, [])]))
    expect(passive).toMatchObject({ state: 'record', outcome: { phase: 'passive', incomplete: false, proofs: 0 } })
  })

  it('skips an imported summary and keeps the latest one sealed here', () => {
    const local = item('ev-local', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE)
    const imported = { ...item('ev-imported', DAST_PASSIVE_KIND, [PROOF, OTHER_PROOF]), imported: true }
    expect(latestStoredDastOutcome(ledger([local, imported]))).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-local' } })
    expect(latestStoredDastOutcome(ledger([imported]))).toEqual({ state: 'empty' })
  })
})
