import type { EvidenceItem, EvidenceLedger } from './types'

// The evidence kinds the DAST scan workflow seals (internal/usecase/dastworkflow). A completed
// passive scan seals its proof set; the active phase seals its summary, which also records a
// budget-limited (incomplete) run and its reason.
export const DAST_PASSIVE_KIND = 'dast_scan_proofs'
export const DAST_ACTIVE_KIND = 'dast_active_proofs'

// A stored reason is shown, never trusted to be short.
export const MAX_REASON_CHARS = 240

export type DastPhase = 'passive' | 'active'

export interface StoredDastOutcome {
  phase: DastPhase
  incomplete: boolean
  reason: string
  requests: number | null
  insertionPoints: number | null
  skipped: number | null
  // null when the record stores no proof collection; 0 only for an explicit empty one.
  proofs: number | null
  confirmed: number | null
  evidenceId: string
  hash: string
  sealedAt: string | null
}

export type StoredDastView =
  | { state: 'empty' }
  | { state: 'unverified'; reason: string }
  | { state: 'unreadable'; evidenceId: string }
  | { state: 'record'; outcome: StoredDastOutcome }

export function boundReason(reason: string): string {
  const trimmed = reason.trim()
  return trimmed.length > MAX_REASON_CHARS ? `${trimmed.slice(0, MAX_REASON_CHARS - 1)}…` : trimmed
}

function decodeContent(item: EvidenceItem): unknown {
  const bytes = Uint8Array.from(atob(item.contentBase64), (c) => c.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes))
}

function count(value: unknown): number | null {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0 ? value : null
}

// A stored proof is a record carrying a nonempty check identifier and content hash, the same rule
// the server's report applies. A null, scalar or field-less element is not a proof.
function isStoredProof(value: unknown): boolean {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const proof = value as Record<string, unknown>
  return typeof proof.check_id === 'string' && proof.check_id !== '' && typeof proof.hash === 'string' && proof.hash !== ''
}

// proofCount counts a stored proof list. undefined marks a list holding something that is not a
// proof, so the record is unreadable rather than counted.
function proofCount(list: unknown[]): number | undefined {
  return list.every(isStoredProof) ? list.length : undefined
}

function readActive(content: unknown): Omit<StoredDastOutcome, 'evidenceId' | 'hash' | 'sealedAt'> | null {
  if (typeof content !== 'object' || content === null || Array.isArray(content)) return null
  const c = content as Record<string, unknown>
  if (typeof c.incomplete !== 'boolean') return null
  let proofs: number | null = null
  if (Array.isArray(c.proofs)) {
    const counted = proofCount(c.proofs)
    if (counted === undefined) return null
    proofs = counted
  } else if (c.proofs !== undefined && c.proofs !== null) {
    return null
  }
  const findings = Array.isArray(c.findings) ? c.findings : null
  return {
    phase: 'active',
    incomplete: c.incomplete,
    reason: typeof c.reason === 'string' ? boundReason(c.reason) : '',
    requests: count(c.requests),
    insertionPoints: count(c.insertion_points),
    skipped: count(c.skipped),
    proofs,
    confirmed: findings ? findings.filter((f) => typeof f === 'object' && f !== null && (f as Record<string, unknown>).confirmed === true).length : null,
  }
}

function readPassive(content: unknown): Omit<StoredDastOutcome, 'evidenceId' | 'hash' | 'sealedAt'> | null {
  // The passive proof set is sealed only when the crawl completed, so it carries no incomplete flag.
  if (!Array.isArray(content)) return null
  const proofs = proofCount(content)
  if (proofs === undefined) return null
  return { phase: 'passive', incomplete: false, reason: '', requests: null, insertionPoints: null, skipped: null, proofs, confirmed: null }
}

/**
 * Projects the latest stored DAST scan outcome from the engagement's evidence ledger.
 *
 * Only summaries sealed on this instance count: an operator-captured artifact always carries a
 * blob storage reference, so a file uploaded under a DAST kind cannot pose as a scan outcome, and
 * a link that arrived in an imported bundle is another instance's history, not a scan run here.
 * Nothing from a chain that failed verification is shown, and a record that cannot be decoded is
 * reported as unreadable rather than guessed at.
 */
export function latestStoredDastOutcome(ledger: EvidenceLedger): StoredDastView {
  if (!ledger.intact) {
    return { state: 'unverified', reason: boundReason(ledger.error || 'The evidence chain failed verification.') }
  }
  let latest: EvidenceItem | null = null
  for (const item of ledger.items) {
    if ((item.kind === DAST_PASSIVE_KIND || item.kind === DAST_ACTIVE_KIND) && item.storageRef === '' && !item.imported) latest = item
  }
  if (!latest) return { state: 'empty' }
  let content: unknown
  try {
    content = decodeContent(latest)
  } catch {
    return { state: 'unreadable', evidenceId: latest.id }
  }
  const projected = latest.kind === DAST_ACTIVE_KIND ? readActive(content) : readPassive(content)
  if (!projected) return { state: 'unreadable', evidenceId: latest.id }
  return { state: 'record', outcome: { ...projected, evidenceId: latest.id, hash: latest.hash, sealedAt: latest.createdAt } }
}
