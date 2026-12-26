import type { EvidenceItem, EvidenceLedger } from './types'

// The evidence kinds the DAST scan workflow seals (internal/usecase/dastworkflow). A completed
// passive scan seals its proof set; the active phase seals its summary, which also records a
// budget-limited (incomplete) run and its reason.
export const DAST_PASSIVE_KIND = 'dast_scan_proofs'
export const DAST_ACTIVE_KIND = 'dast_active_proofs'
export const DAST_STOPPED_KIND = 'dast_passive_incomplete'

// A stored reason is shown, never trusted to be short.
export const MAX_REASON_CHARS = 240

export type DastPhase = 'passive' | 'active'

/** The stored split of an active phase. Names follow dastcheck.ActiveAccounting on the server. */
export interface StoredAccounting {
  preparationRequests: number
  checkRequests: number
  pointsChecked: number
  pointsNotApplicable: number
  pointsAlreadyConfirmed: number
  pointsNotReached: number
}

export interface DastPhaseStatus {
  // not_requested comes only from a live result; stored history cannot tell it from unknown.
  state: 'complete' | 'incomplete' | 'unknown' | 'not_requested'
  reason: string
  noCheckRequests?: true
}

export type DastPhaseStatuses = Record<DastPhase, DastPhaseStatus>

const PHASES = ['passive', 'active'] as const
const UNKNOWN_PHASE: DastPhaseStatus = { state: 'unknown', reason: '' }

export function phaseLabel(phase: DastPhase): string {
  return phase === 'active' ? 'Active checks' : 'Passive checks'
}

export function phaseStatus(incomplete: unknown, reason: unknown): DastPhaseStatus {
  if (typeof incomplete !== 'boolean') return UNKNOWN_PHASE
  return { state: incomplete ? 'incomplete' : 'complete', reason: incomplete && typeof reason === 'string' ? boundReason(reason) : '' }
}

export function scanCompletion(phases: DastPhaseStatuses): string {
  const incomplete = PHASES.filter((phase) => phases[phase].state === 'incomplete')
  const unknown = PHASES.filter((phase) => phases[phase].state === 'unknown')
  const unrecorded = unknown.length === 0 ? '' : ` No status was recorded for ${unknown.map((phase) => phaseLabel(phase).toLowerCase()).join(' or ')}.`
  if (incomplete.length > 0) {
    const details = incomplete.map((phase) => `${phaseLabel(phase)}: ${phases[phase].reason || 'no reason was recorded'}`)
    return `Scan incomplete. ${details.join('. ')}.${unrecorded}`
  }
  if (unknown.length > 0) return `Scan completion unknown.${unrecorded}`
  return phases.active.noCheckRequests ? 'Scan complete. No check request was sent.' : 'Scan complete.'
}

export interface StoredDastOutcome {
  phase: DastPhase
  incomplete: boolean
  reason: string
  // Always measured on an active record; null on a passive proof set, which stores no counts.
  requests: number | null
  insertionPoints: number | null
  skipped: number | null
  // Always measured: an active record without a proof list is unreadable. 0 only for an explicit
  // empty list.
  proofs: number | null
  confirmed: number | null
  // null when an active record has no usable split, and always on a passive record.
  accounting: StoredAccounting | null
  evidenceId: string
  hash: string
  sealedAt: string | null
}

export type StoredDastView =
  | { state: 'empty' }
  // A verified chain with no outcome sealed here, holding scan summaries that arrived in an
  // imported engagement bundle. They are another instance's history: the card names them and
  // shows no local verdict or counts.
  | { state: 'imported'; importedSummaries: number }
  | { state: 'unverified'; reason: string }
  | { state: 'unreadable'; evidenceId: string }
  | { state: 'record'; outcome: StoredDastOutcome; linkedPassive?: StoredDastOutcome }

export function storedPhaseStatuses(outcome: StoredDastOutcome, linkedPassive?: StoredDastOutcome): DastPhaseStatuses {
  const phases = { passive: UNKNOWN_PHASE, active: UNKNOWN_PHASE }
  phases[outcome.phase] = phaseStatus(outcome.incomplete, outcome.reason)
  if (outcome.phase === 'active' && outcome.accounting?.checkRequests === 0) phases.active = { ...phases.active, noCheckRequests: true }
  if (linkedPassive) phases.passive = phaseStatus(linkedPassive.incomplete, linkedPassive.reason)
  return phases
}

export function boundReason(reason: string): string {
  const trimmed = reason.trim()
  return trimmed.length > MAX_REASON_CHARS ? `${trimmed.slice(0, MAX_REASON_CHARS - 1)}…` : trimmed
}

function decodeContent(item: EvidenceItem): unknown {
  const bytes = Uint8Array.from(atob(item.contentBase64), (c) => c.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes))
}

// measured reads a stored active count. Only a present non-negative safe integer is a measurement.
// A missing, null, negative, fractional or text count returns undefined and the record is
// unreadable, the same rule as measuredCount in the server's report. A count above
// Number.MAX_SAFE_INTEGER is unreadable too: the browser cannot hold it exactly, and a value such
// as 1e20 is beyond what the server's integer decoder can represent.
function measured(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : undefined
}

// readAccounting returns the stored split only when it reconciles with the record's totals, the same
// rules as ActiveAccounting.reconciles on the server. A bad split never makes the record unreadable.
export function readAccounting(value: unknown, requests: number, insertionPoints: number): StoredAccounting | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const a = value as Record<string, unknown>
  const preparationRequests = measured(a.preparation_requests)
  const checkRequests = measured(a.check_requests)
  const pointsChecked = measured(a.points_checked)
  const pointsNotApplicable = measured(a.points_not_applicable)
  const pointsAlreadyConfirmed = measured(a.points_already_confirmed)
  const pointsNotReached = measured(a.points_not_reached)
  if (preparationRequests === undefined || checkRequests === undefined || pointsChecked === undefined) return null
  if (pointsNotApplicable === undefined || pointsAlreadyConfirmed === undefined || pointsNotReached === undefined) return null
  if (preparationRequests + checkRequests !== requests) return null
  if (pointsChecked + pointsNotApplicable + pointsAlreadyConfirmed + pointsNotReached !== insertionPoints) return null
  if (checkRequests < pointsChecked || (pointsChecked === 0) !== (checkRequests === 0)) return null
  return { preparationRequests, checkRequests, pointsChecked, pointsNotApplicable, pointsAlreadyConfirmed, pointsNotReached }
}

// blankField reports whether a stored string field is absent, not a string, empty or only
// whitespace, the same rule the server's report applies.
function blankField(value: unknown): boolean {
  return typeof value !== 'string' || value.trim() === ''
}

// A stored proof is a record carrying a check identifier and content hash that are not blank, the
// same rule the server's report applies. A null, scalar or field-less element is not a proof.
function isStoredProof(value: unknown): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const proof = value as Record<string, unknown>
  return !blankField(proof.check_id) && !blankField(proof.hash)
}

// proofCount counts a stored proof list. undefined marks a list holding something that is not a
// proof, so the record is unreadable rather than counted.
function proofCount(list: unknown[]): number | undefined {
  return list.every(isStoredProof) ? list.length : undefined
}

// readActive reads a sealed active outcome on the same terms as activePhase in the server's report
// (internal/usecase/dastworkflow/report_phase.go). The record must store the incomplete flag, all
// three counts and the proof list. A missing or null one leaves the phase status unknown, so the
// record is unreadable, never a complete card with the gap hidden. A stored value that cannot be
// true is unreadable too: a negative or fractional count, a reason that is not text, a findings
// value that is not a list, a proof list holding a non-proof, or a reason on a phase marked
// complete. An explicit empty proof list is a measured zero.
function readActive(content: unknown): Omit<StoredDastOutcome, 'evidenceId' | 'hash' | 'sealedAt'> | null {
  if (typeof content !== 'object' || content === null || Array.isArray(content)) return null
  const c = content as Record<string, unknown>
  if (typeof c.incomplete !== 'boolean') return null
  if (c.reason !== undefined && c.reason !== null && typeof c.reason !== 'string') return null
  const reason = typeof c.reason === 'string' ? c.reason : ''
  if (!c.incomplete && reason !== '') return null
  if (!Array.isArray(c.proofs)) return null
  const proofs = proofCount(c.proofs)
  if (proofs === undefined) return null
  if (c.findings !== undefined && c.findings !== null && !Array.isArray(c.findings)) return null
  const findings = Array.isArray(c.findings) ? c.findings : null
  const requests = measured(c.requests)
  const insertionPoints = measured(c.insertion_points)
  const skipped = measured(c.skipped)
  if (requests === undefined || insertionPoints === undefined || skipped === undefined) return null
  return {
    phase: 'active',
    incomplete: c.incomplete,
    reason: boundReason(reason),
    requests,
    insertionPoints,
    skipped,
    proofs,
    accounting: readAccounting(c.accounting, requests, insertionPoints),
    confirmed: findings ? findings.filter((f) => typeof f === 'object' && f !== null && (f as Record<string, unknown>).confirmed === true).length : null,
  }
}

function readPassive(content: unknown): Omit<StoredDastOutcome, 'evidenceId' | 'hash' | 'sealedAt'> | null {
  // The passive proof set is sealed only when the crawl completed, so it carries no incomplete flag.
  if (!Array.isArray(content)) return null
  const proofs = proofCount(content)
  if (proofs === undefined) return null
  return { phase: 'passive', incomplete: false, reason: '', requests: null, insertionPoints: null, skipped: null, proofs, confirmed: null, accounting: null }
}

function readStopped(content: unknown): Omit<StoredDastOutcome, 'evidenceId' | 'hash' | 'sealedAt'> | null {
  if (typeof content !== 'object' || content === null || Array.isArray(content)) return null
  const c = content as Record<string, unknown>
  const requests = measured(c.requests)
  const skipped = measured(c.skipped)
  if (c.incomplete !== true || requests === undefined || skipped === undefined) return null
  const reason = typeof c.reason === 'string' ? boundReason(c.reason) : ''
  return { phase: 'passive', incomplete: true, reason, requests, insertionPoints: null, skipped, proofs: null, confirmed: null, accounting: null }
}

function attachEvidence(item: EvidenceItem, outcome: Omit<StoredDastOutcome, 'evidenceId' | 'hash' | 'sealedAt'>): StoredDastOutcome {
  return { ...outcome, evidenceId: item.id, hash: item.hash, sealedAt: item.createdAt }
}

function readLinkedPassive(item: EvidenceItem): StoredDastOutcome | undefined {
  try {
    const content = decodeContent(item)
    const projected = item.kind === DAST_STOPPED_KIND ? readStopped(content) : readPassive(content)
    return projected ? attachEvidence(item, projected) : undefined
  } catch {
    return undefined
  }
}

/**
 * Projects the latest stored DAST scan outcome from the engagement's evidence ledger.
 *
 * Only summaries sealed on this instance count: an operator-captured artifact always carries a
 * blob storage reference, so a file uploaded under a DAST kind cannot pose as a scan outcome, and
 * a link that arrived in an imported bundle is another instance's history, not a scan run here.
 * When no local outcome exists but imported summaries do, the view says so instead of reporting an
 * empty history. Nothing is shown unless the server reported the chain as verified with an explicit true. A
 * record that cannot be decoded, or that the server's report would also reject, is reported as
 * unreadable with its evidence id rather than guessed at.
 */
export function latestStoredDastOutcome(ledger: EvidenceLedger): StoredDastView {
  // Only an explicit true verifies the chain. A truthy non-boolean is not a verdict.
  if (ledger.intact !== true) {
    const fallback =
      ledger.intactReported === false
        ? 'The server did not report whether the evidence chain verified.'
        : 'The evidence chain failed verification.'
    return { state: 'unverified', reason: boundReason(ledger.error || fallback) }
  }
  const records: EvidenceItem[] = []
  let importedSummaries = 0
  for (const item of ledger.items) {
    if ((item.kind !== DAST_PASSIVE_KIND && item.kind !== DAST_ACTIVE_KIND && item.kind !== DAST_STOPPED_KIND) || item.storageRef !== '') continue
    if (item.imported) importedSummaries++
    else records.push(item)
  }
  const latest = records.pop()
  if (!latest) return importedSummaries > 0 ? { state: 'imported', importedSummaries } : { state: 'empty' }
  let content: unknown
  try {
    content = decodeContent(latest)
  } catch {
    return { state: 'unreadable', evidenceId: latest.id }
  }
  const projected = latest.kind === DAST_ACTIVE_KIND ? readActive(content) : latest.kind === DAST_STOPPED_KIND ? readStopped(content) : readPassive(content)
  if (!projected) return { state: 'unreadable', evidenceId: latest.id }
  const outcome = attachEvidence(latest, projected)
  if (outcome.phase === 'active') {
    const passiveID = (content as Record<string, unknown>).passive_evidence_id
    // Only a link in the sealed active record associates an earlier passive record with this run.
    const passive = typeof passiveID === 'string' && passiveID !== ''
      ? records.find((item) => item.id === passiveID && item.kind !== DAST_ACTIVE_KIND)
      : undefined
    const linkedPassive = passive && readLinkedPassive(passive)
    if (linkedPassive) return { state: 'record', outcome, linkedPassive }
  }
  return { state: 'record', outcome }
}
