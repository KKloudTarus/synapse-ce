import { describe, expect, it } from 'vitest'
import type { EvidenceItem, EvidenceLedger } from './types'
import { DAST_ACTIVE_KIND, DAST_PASSIVE_KIND, DAST_STOPPED_KIND, MAX_REASON_CHARS, latestStoredDastOutcome, storedPhaseStatuses } from './dastStoredOutcome'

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
// Valid counts for a complete active phase, so a malformed proof case fails on its proofs alone.
const COMPLETE_COUNTS = { incomplete: false, requests: 4, insertion_points: 1, skipped: 0 }

const INCOMPLETE_ACTIVE = { requests: 40, insertion_points: 12, skipped: 3, incomplete: true, reason: 'request budget exhausted', proofs: [PROOF], findings: [{ confirmed: true }, { confirmed: false }], rejected: 0 }

describe('latestStoredDastOutcome', () => {
  it('projects a stored incomplete active phase with its reason and counts', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE)]))
    expect(view).toEqual({
      state: 'record',
      outcome: { phase: 'active', incomplete: true, reason: 'request budget exhausted', requests: 40, insertionPoints: 12, skipped: 3, proofs: 1, confirmed: 1, accounting: null, evidenceId: 'ev-1', hash: 'hash-ev-1', sealedAt: '2026-12-01T10:00:00Z' },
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

  it('uses the recorded link, rather than the neighboring passive record, to reopen both phases', () => {
    const stopped = item('ev-linked', DAST_STOPPED_KIND, { incomplete: true, reason: 'wall_clock', requests: 2, skipped: 1 })
    const unrelated = item('ev-unrelated', DAST_PASSIVE_KIND, [])
    const active = item('ev-last', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: [], passive_evidence_id: stopped.id })
    const view = latestStoredDastOutcome(ledger([stopped, unrelated, active]))
    expect(view).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-last', incomplete: false }, linkedPassive: { evidenceId: 'ev-linked', incomplete: true, reason: 'wall_clock', proofs: null } })
    const unlinked = item('ev-legacy', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: [] })
    const legacy = latestStoredDastOutcome(ledger([stopped, unlinked]))
    if (legacy.state !== 'record') throw new Error('Expected a valid legacy active record')
    expect(storedPhaseStatuses(legacy.outcome, legacy.linkedPassive).passive.state).toBe('unknown')
  })

  it('does not pair a linked phase that is imported, stored externally, or absent', () => {
    const passive = item('ev-linked', DAST_PASSIVE_KIND, [])
    const active = item('ev-last', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: [], passive_evidence_id: passive.id })
    for (const older of [[], [{ ...passive, imported: true }], [{ ...passive, storageRef: 'external' }]]) {
      const view = latestStoredDastOutcome(ledger([...older, active]))
      if (view.state !== 'record') throw new Error('Expected a valid active record')
      expect(storedPhaseStatuses(view.outcome, view.linkedPassive).passive.state).toBe('unknown')
    }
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
    ['an active proof list holding null', item('ev-bad', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: [null] })],
    ['an active proof list holding an empty record', item('ev-bad', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: [{}] })],
    ['an active proof collection that is not a list', item('ev-bad', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: 3 })],
    ['a passive proof with a whitespace-only check id', item('ev-bad', DAST_PASSIVE_KIND, [{ ...PROOF, check_id: '   ' }])],
    ['a passive proof with a whitespace-only hash', item('ev-bad', DAST_PASSIVE_KIND, [{ ...PROOF, hash: '\t\n' }])],
    ['an active proof with a whitespace-only check id', item('ev-bad', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: [{ ...PROOF, check_id: ' ' }] })],
    ['an active proof with a whitespace-only hash', item('ev-bad', DAST_ACTIVE_KIND, { ...COMPLETE_COUNTS, proofs: [{ ...PROOF, hash: '  ' }] })],
    ['a proof whose check id is not text', item('ev-bad', DAST_PASSIVE_KIND, [{ ...PROOF, check_id: 7 }])],
    ['a complete active phase that records a stop reason', item('ev-bad', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, incomplete: false, reason: 'request_budget' })],
    ['a complete active phase with a negative request count', item('ev-bad', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, incomplete: false, reason: '', requests: -1 })],
    ['an incomplete active phase with a negative skipped count', item('ev-bad', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, skipped: -3 })],
    ['a fractional insertion point count', item('ev-bad', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, insertion_points: 1.5 })],
    ['a request count stored as text', item('ev-bad', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, requests: '40' })],
    ['a reason that is not text', item('ev-bad', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, reason: 42 })],
    ['a findings value that is not a list', item('ev-bad', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, findings: 'none' })],
    ['a complete active phase that omits its proof list', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: false, requests: 4, insertion_points: 1, skipped: 0 })],
    ['a complete active phase with a null proof list', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: false, requests: 4, insertion_points: 1, skipped: 0, proofs: null })],
    ['a complete active phase that omits its insertion point count', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: false, requests: 4, skipped: 0, proofs: [] })],
    ['a complete active phase with a null request count', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: false, requests: null, insertion_points: 1, skipped: 0, proofs: [] })],
    ['an incomplete active phase that omits every count', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: true, reason: 'wall clock reached' })],
    ['an incomplete active phase with null counts', item('ev-bad', DAST_ACTIVE_KIND, { incomplete: true, reason: 'wall_clock', requests: null, insertion_points: null, skipped: null, proofs: [], findings: null })],
  ])('reports %s as unreadable instead of guessing', (_name, record) => {
    expect(latestStoredDastOutcome(ledger([record]))).toEqual({ state: 'unreadable', evidenceId: 'ev-bad' })
  })

  it('bounds a long stored reason', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, reason: 'x'.repeat(1000) })]))
    expect(view.state).toBe('record')
    if (view.state === 'record') expect(view.outcome.reason).toHaveLength(MAX_REASON_CHARS)
  })

  it('reads a complete active phase with no reason, or a null one, as complete', () => {
    for (const reason of [undefined, null, '']) {
      const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, { ...INCOMPLETE_ACTIVE, incomplete: false, reason })]))
      expect(view).toMatchObject({ state: 'record', outcome: { incomplete: false, reason: '', requests: 40 } })
    }
  })

  it('shows zero proofs only for an explicit empty collection', () => {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, { incomplete: false, requests: 4, insertion_points: 1, skipped: 0, proofs: [] })]))
    expect(view).toEqual({
      state: 'record',
      outcome: { phase: 'active', incomplete: false, reason: '', requests: 4, insertionPoints: 1, skipped: 0, proofs: 0, confirmed: null, accounting: null, evidenceId: 'ev-1', hash: 'hash-ev-1', sealedAt: '2026-12-01T10:00:00Z' },
    })
    const passive = latestStoredDastOutcome(ledger([item('ev-2', DAST_PASSIVE_KIND, [])]))
    expect(passive).toMatchObject({ state: 'record', outcome: { phase: 'passive', incomplete: false, proofs: 0 } })
  })

  it('accepts only a safe non-negative integer as a stored count', () => {
    const counts = { incomplete: false, insertion_points: 1, skipped: 0, proofs: [] }
    for (const requests of [0, Number.MAX_SAFE_INTEGER]) {
      const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, { ...counts, requests })]))
      expect(view).toMatchObject({ state: 'record', outcome: { requests } })
    }
    for (const requests of [1e20, Number.MAX_SAFE_INTEGER + 1]) {
      const view = latestStoredDastOutcome(ledger([item('ev-bad', DAST_ACTIVE_KIND, { ...counts, requests })]))
      expect(view).toEqual({ state: 'unreadable', evidenceId: 'ev-bad' })
    }
  })

  it('treats a truthy verdict that is not true as unverified', () => {
    const records = [item('ev-1', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE)]
    for (const intact of [1, 'true', {}]) {
      const view = latestStoredDastOutcome({ ...ledger(records), intact: intact as unknown as boolean })
      expect(view).toEqual({ state: 'unverified', reason: 'The evidence chain failed verification.' })
    }
  })

  it('skips an imported summary and keeps the latest one sealed here', () => {
    const local = item('ev-local', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE)
    const imported = { ...item('ev-imported', DAST_PASSIVE_KIND, [PROOF, OTHER_PROOF]), imported: true }
    expect(latestStoredDastOutcome(ledger([local, imported]))).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-local' } })
    expect(latestStoredDastOutcome(ledger([imported]))).toEqual({ state: 'imported', importedSummaries: 1 })
  })

  it('reports imported scan summaries when no local outcome is stored', () => {
    const importedActive = { ...item('ev-imp-a', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE), imported: true }
    const importedPassive = { ...item('ev-imp-p', DAST_PASSIVE_KIND, [PROOF]), imported: true }
    expect(latestStoredDastOutcome(ledger([importedActive, importedPassive]))).toEqual({ state: 'imported', importedSummaries: 2 })
  })

  it('makes no imported claim for an empty ledger or unrelated notes', () => {
    expect(latestStoredDastOutcome(ledger([]))).toEqual({ state: 'empty' })
    const notes = [
      item('ev-note', 'operator_note', { text: 'kickoff' }),
      { ...item('ev-imp-note', 'operator_note', { text: 'bundle' }), imported: true },
      // An imported artifact filed under a DAST kind carries a blob reference and is no summary.
      { ...item('ev-imp-blob', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE, 'blob-sha'), imported: true },
    ]
    expect(latestStoredDastOutcome(ledger(notes))).toEqual({ state: 'empty' })
  })

  it('keeps the latest local outcome when an import follows it', () => {
    const local = item('ev-local', DAST_ACTIVE_KIND, INCOMPLETE_ACTIVE)
    const later = { ...item('ev-imp', DAST_PASSIVE_KIND, []), imported: true }
    expect(latestStoredDastOutcome(ledger([local, later]))).toMatchObject({ state: 'record', outcome: { evidenceId: 'ev-local' } })
  })

  it('withholds an imported-only history when the chain is not verified', () => {
    const imported = { ...item('ev-imp', DAST_PASSIVE_KIND, []), imported: true }
    expect(latestStoredDastOutcome(ledger([imported], false, 'link 1 hash mismatch'))).toEqual({ state: 'unverified', reason: 'link 1 hash mismatch' })
  })

  it('keeps an unreadable latest local record unknown beside imported summaries', () => {
    const bad = { ...item('ev-bad', DAST_ACTIVE_KIND, {}), contentBase64: '%%%' }
    const imported = { ...item('ev-imp', DAST_PASSIVE_KIND, []), imported: true }
    expect(latestStoredDastOutcome(ledger([bad, imported]))).toEqual({ state: 'unreadable', evidenceId: 'ev-bad' })
  })
})

describe('stored active request split', () => {
  const SPLIT = { preparation_requests: 1, check_requests: 0, points_checked: 0, points_not_applicable: 1, points_already_confirmed: 0, points_not_reached: 0 }
  const RECORD = { requests: 1, insertion_points: 1, skipped: 0, incomplete: false, proofs: [], accounting: SPLIT }

  function read(content: unknown) {
    const view = latestStoredDastOutcome(ledger([item('ev-1', DAST_ACTIVE_KIND, content)]))
    if (view.state !== 'record') throw new Error('Expected a readable record')
    return view.outcome
  }

  it('marks a preparation-only phase as having sent no check request', () => {
    const outcome = read(RECORD)
    expect(outcome.requests).toBe(1)
    expect(outcome.accounting).toEqual({ preparationRequests: 1, checkRequests: 0, pointsChecked: 0, pointsNotApplicable: 1, pointsAlreadyConfirmed: 0, pointsNotReached: 0 })
    expect(storedPhaseStatuses(outcome).active).toEqual({ state: 'complete', reason: '', noCheckRequests: true })
  })

  it('does not mark a phase that sent check requests', () => {
    const outcome = read({ ...RECORD, requests: 3, accounting: { ...SPLIT, check_requests: 2, points_checked: 1, points_not_applicable: 0 } })
    expect(storedPhaseStatuses(outcome).active).toEqual({ state: 'complete', reason: '' })
  })

  it.each([
    ['missing', undefined],
    ['null', null],
    ['a list', []],
    ['missing a field', { ...SPLIT, points_not_reached: undefined }],
    ['holding a null field', { ...SPLIT, points_not_reached: null }],
    ['holding a negative field', { ...SPLIT, preparation_requests: 2, check_requests: -1 }],
    ['not adding up to the requests', { ...SPLIT, preparation_requests: 2 }],
    ['not adding up to the insertion points', { ...SPLIT, points_not_reached: 1 }],
    ['counting check requests without a checked point', { ...SPLIT, preparation_requests: 0, check_requests: 1 }],
  ])('keeps the record and its request count when the split is %s', (_name, accounting) => {
    const outcome = read({ ...RECORD, accounting })
    expect(outcome.requests).toBe(1)
    expect(outcome.accounting).toBeNull()
  })
})
