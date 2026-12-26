import { req } from './client'
import { phaseStatus, readAccounting, type DastPhaseStatus, type DastPhaseStatuses } from '../dastStoredOutcome'

// The authenticated DAST scanner and the per-judgment runtime-verification workflow. Requests carry
// json tags (snake_case). Proposals have a lowercase envelope with PascalCase nested
// action/decision fields; older envelopes and runner results use PascalCase.

export interface DastScanInput {
  target: string
  ratePerSec?: number
  concurrency?: number
  maxDepth?: number
  maxPages?: number
  maxRequests?: number
  wallClock?: string
  selectedCheckIds?: string[]
}

/** A proposed action awaiting a human decision (from a scan or a runtime-verification proposal). */
export interface DastProposal {
  actionId: string
  tool: string
  action: string
  targetKind: string
  targetValue: string
  egressPreview: string
  risk: string
  rationale: string
  proposedAt: string
  decisionState: string
  decidedBy: string
  decisionReason: string
}

export interface DastDecision {
  actionId: string
  state: string
  decidedBy: string
  reason: string
  decidedAt: string
}

export type DastClaimSupport = 'supported' | 'unverified' | 'unknown'

export interface DastProof {
  checkId: string
  version: string
  normalizedEndpoint: string
  hash: string
  // Set only when the server reports claim eligibility. A proof without structural evidence is
  // sealed but left unconfirmed, so it is not an established finding.
  support?: DastClaimSupport
  confirmed?: boolean
}

export interface DastScanResult {
  digest: string
  incomplete: boolean
  reason: string
  phases: DastPhaseStatuses
  requestCount: number
  coverageCount: number
  proofs: DastProof[]
}

export interface DastRun {
  id: string
  status: string
  verdict: string
  httpStatus: number
  evidenceId: string
  errorCode: string
  startedAt: string
  finishedAt: string
  // What the run's custody evidence supports when the record does not say how the run ended. Present
  // on the status route only; null on the submit reply.
  outcome: DastRunOutcome | null
}

export interface DastRunOutcome {
  state: 'pending' | 'committed' | 'failed' | 'unresolved'
  reason: string
  receiptId: string
  resultEvidenceId: string
}

export interface RuntimeVerifyInput {
  url: string
  method: string
  expectedStatus: number
  expectedBodyContains?: string
  scoreIfConfirmed: number
  scoreIfRefuted: number
  version: number
  rationale?: string
}

/** The outcome of running a runtime verification: either a durable run to poll, or an in-memory result. */
export interface RuntimeVerifyOutcome {
  durable: boolean
  run: DastRun | null
  proof: string
  status: number
  evidenceId: string
}

function mapProposal(raw: any): DastProposal {
  const action = raw?.action ?? raw?.Action ?? {}
  const decision = raw?.decision ?? raw?.Decision ?? {}
  return {
    actionId: action?.ID ?? '',
    tool: action?.Tool ?? '',
    action: action?.Action ?? '',
    targetKind: action?.Target?.Kind ?? '',
    targetValue: action?.Target?.Value ?? '',
    egressPreview: action?.EgressPreview ?? '',
    risk: action?.Risk ?? '',
    rationale: action?.Rationale ?? '',
    proposedAt: action?.ProposedAt ?? '',
    decisionState: decision?.State ?? 'pending',
    decidedBy: decision?.DecidedBy ?? '',
    decisionReason: decision?.Reason ?? '',
  }
}

function mapDecision(raw: any): DastDecision {
  return {
    actionId: raw?.ActionID ?? '',
    state: raw?.State ?? '',
    decidedBy: raw?.DecidedBy ?? '',
    reason: raw?.Reason ?? '',
    decidedAt: raw?.DecidedAt ?? '',
  }
}

function mapRun(raw: any): DastRun {
  return {
    id: raw?.id ?? '',
    status: raw?.status ?? '',
    verdict: raw?.verdict ?? '',
    httpStatus: raw?.http_status ?? 0,
    evidenceId: raw?.evidence_id ?? '',
    errorCode: raw?.error_code ?? '',
    startedAt: raw?.started_at ?? '',
    finishedAt: raw?.finished_at ?? '',
    outcome: raw?.outcome
      ? {
          state: raw.outcome.state ?? 'unresolved',
          reason: raw.outcome.reason ?? '',
          receiptId: raw.outcome.receipt_id ?? '',
          resultEvidenceId: raw.outcome.result_evidence_id ?? '',
        }
      : null,
  }
}

function mapScanResult(raw: any): DastScanResult {
  const reported = raw?.phase_status
  const activePhase = reported ? mapPhaseStatus(reported.active) : phaseStatus(raw?.active?.incomplete, raw?.active?.reason)
  const split = readAccounting(raw?.active?.accounting, raw?.active?.requests, raw?.active?.insertion_points)
  const active = activePhase.state !== 'not_requested' && split?.checkRequests === 0 ? { ...activePhase, noCheckRequests: true as const } : activePhase
  return {
    digest: raw?.config_sha256 ?? '',
    incomplete: Boolean(raw?.incomplete),
    reason: raw?.reason ?? '',
    phases: {
      passive: reported ? mapPhaseStatus(reported.passive) : phaseStatus(raw?.incomplete, raw?.reason),
      active,
    },
    requestCount: Array.isArray(raw?.surface?.Requests) ? raw.surface.Requests.length : 0,
    coverageCount: Array.isArray(raw?.coverage?.Entries) ? raw.coverage.Entries.length : 0,
    proofs: mapProofs(raw),
  }
}

function mapPhaseStatus(raw: any): DastPhaseStatus {
  if (raw?.state === 'not_requested') return { state: 'not_requested', reason: '' }
  const incomplete = raw?.state === 'incomplete' ? true : raw?.state === 'complete' ? false : undefined
  return phaseStatus(incomplete, raw?.reason)
}

function claimSupport(value: unknown): DastClaimSupport {
  return value === 'supported' || value === 'unverified' ? value : 'unknown'
}

// The current server sends the check version as a number; older fixtures and servers sent a string.
// Both become the string the public type declares; anything else is unknown.
function proofVersion(value: unknown): string {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  return typeof value === 'string' ? value : ''
}

interface ClaimState {
  support: DastClaimSupport
  confirmed: boolean
}

// usableHash reports whether a stored proof hash can associate a claim with a proof. A missing,
// empty or whitespace-only hash identifies nothing.
function usableHash(value: unknown): value is string {
  return typeof value === 'string' && value.trim() !== ''
}

// claimStates keys each claim by its usable proof hash. Claims that repeat a hash with a different
// support or confirmation disagree, so that hash maps to null and no proof is confirmed through it.
function claimStates(claims: any[]): Map<string, ClaimState | null> {
  const byHash = new Map<string, ClaimState | null>()
  for (const c of claims) {
    const key = c?.proof_hash
    if (!usableHash(key)) continue
    const state: ClaimState = { support: claimSupport(c.support), confirmed: c.confirmed === true }
    if (!byHash.has(key)) {
      byHash.set(key, state)
      continue
    }
    const seen = byHash.get(key)
    if (!seen || seen.support !== state.support || seen.confirmed !== state.confirmed) byHash.set(key, null)
  }
  return byHash
}

// sharedHashes returns the usable hashes that more than one distinct proof carries. A proof's identity
// is its check, version and endpoint; repeating one identical proof does not make its hash shared.
// A claim keyed by a shared hash cannot say which proof it belongs to.
function sharedHashes(proofs: DastProof[]): Set<string> {
  const identities = new Map<string, string>()
  const shared = new Set<string>()
  for (const proof of proofs) {
    if (!usableHash(proof.hash)) continue
    const identity = JSON.stringify([proof.checkId, proof.version, proof.normalizedEndpoint])
    const seen = identities.get(proof.hash)
    if (seen === undefined) identities.set(proof.hash, identity)
    else if (seen !== identity) shared.add(proof.hash)
  }
  return shared
}

// identified reports whether a proof row names its check, version and endpoint. A row carrying only
// a hash does not say which proof a claim would confirm.
function identified(proof: DastProof): boolean {
  return usableHash(proof.checkId) && usableHash(proof.version) && usableHash(proof.normalizedEndpoint)
}

function mapProofs(raw: any): DastProof[] {
  const rawProofs: any[] = Array.isArray(raw?.proofs) ? raw.proofs : []
  // A server that predates claim eligibility sends no claims; leave support unset rather than guess.
  const claims: any[] | null = Array.isArray(raw?.claims) ? raw.claims : null
  const proofs: DastProof[] = rawProofs.map((p: any) => ({
    checkId: p?.check_id ?? '',
    version: proofVersion(p?.version),
    normalizedEndpoint: p?.normalized_endpoint ?? '',
    hash: typeof p?.hash === 'string' ? p.hash : '',
  }))
  if (!claims) return proofs
  const byHash = claimStates(claims)
  const shared = sharedHashes(proofs)
  for (const proof of proofs) {
    // Only a usable hash that names one identified proof, with one consistent claim, can confirm a
    // proof. A missing or blank hash, a row without its check, version or endpoint, a hash two
    // distinct proofs share, or claims that disagree leave the proof unknown and unconfirmed. A claim is confirmed only when its support is supported: an
    // unverified or unknown claim stays unconfirmed even if its stored flag says true, because the
    // flag alone cannot outrank the support it contradicts.
    const claim = usableHash(proof.hash) && identified(proof) && !shared.has(proof.hash) ? byHash.get(proof.hash) : undefined
    proof.support = claim ? claim.support : 'unknown'
    proof.confirmed = claim ? claim.confirmed && claim.support === 'supported' : false
  }
  return proofs
}

function scanBody(input: DastScanInput) {
  return {
    target: input.target,
    session: {},
    crawler: {
      seeds: input.target ? [{ Method: 'GET', URL: input.target }] : [],
      rate_per_sec: input.ratePerSec ?? 2,
      concurrency: input.concurrency ?? 2,
      max_depth: input.maxDepth ?? 3,
      max_pages: input.maxPages ?? 50,
      max_requests: input.maxRequests ?? 200,
      wall_clock: input.wallClock ?? '30s',
    },
    selected_check_ids: input.selectedCheckIds ?? [],
  }
}

function runtimeBody(input: RuntimeVerifyInput) {
  return {
    url: input.url,
    method: input.method || 'GET',
    expected_status: input.expectedStatus,
    expected_body_contains: input.expectedBodyContains ?? '',
    score_if_confirmed: input.scoreIfConfirmed,
    score_if_refuted: input.scoreIfRefuted,
    version: input.version,
    rationale: input.rationale ?? '',
  }
}

export const dastApi = {
  proposeDastScan: async (engagementId: string, input: DastScanInput): Promise<DastProposal> =>
    mapProposal(await req(`/engagements/${encodeURIComponent(engagementId)}/dast/proposals`, { method: 'POST', body: JSON.stringify(scanBody(input)) })),

  runDastScan: async (engagementId: string, actionId: string, input: DastScanInput): Promise<DastScanResult> =>
    mapScanResult(await req(`/engagements/${encodeURIComponent(engagementId)}/dast/proposals/${encodeURIComponent(actionId)}/run`, { method: 'POST', body: JSON.stringify(scanBody(input)) })),

  getDastRun: async (engagementId: string, runId: string): Promise<DastRun> =>
    mapRun(await req(`/engagements/${encodeURIComponent(engagementId)}/dast/runs/${encodeURIComponent(runId)}`)),

  // Approve or deny a proposed action (a scan or a runtime-verification probe). Separation of duties:
  // the reviewer here must not be the operator who proposed it.
  decideDastApproval: async (engagementId: string, actionId: string, approve: boolean, reason: string): Promise<DastDecision> =>
    mapDecision(await req(`/engagements/${encodeURIComponent(engagementId)}/dast/approvals/${encodeURIComponent(actionId)}/decide`, { method: 'POST', body: JSON.stringify({ approve, reason }) })),

  proposeRuntimeVerification: async (engagementId: string, judgmentId: string, input: RuntimeVerifyInput): Promise<DastProposal> =>
    mapProposal(await req(`/engagements/${encodeURIComponent(engagementId)}/judgments/${encodeURIComponent(judgmentId)}/runtime-verification/proposals`, { method: 'POST', body: JSON.stringify(runtimeBody(input)) })),

  runRuntimeVerification: async (engagementId: string, judgmentId: string, actionId: string, input: RuntimeVerifyInput): Promise<RuntimeVerifyOutcome> => {
    const raw = await req(`/engagements/${encodeURIComponent(engagementId)}/judgments/${encodeURIComponent(judgmentId)}/runtime-verification/proposals/${encodeURIComponent(actionId)}/run`, { method: 'POST', body: JSON.stringify(runtimeBody(input)) })
    // Durable path answers a dastrun.Run (snake_case, has an id/status); the in-memory path answers a
    // runner Result (PascalCase Proof/Status/Evidence).
    if (raw && (raw.status !== undefined || raw.id !== undefined) && raw.Proof === undefined) {
      return { durable: true, run: mapRun(raw), proof: '', status: 0, evidenceId: '' }
    }
    return { durable: false, run: null, proof: raw?.Proof ?? '', status: raw?.Status ?? 0, evidenceId: raw?.Evidence ?? '' }
  },
}
