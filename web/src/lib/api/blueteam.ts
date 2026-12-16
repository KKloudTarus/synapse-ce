import { req } from './client'
import { ApiError } from './errors'

/**
 * Blue-team governed response (#425) + the offensive kill switch. The response loop is admission-gated,
 * human-approved, audited, and reversible. Routes register only when the fleet
 * subsystem is enabled, so the client treats a 404 as "not enabled".
 */
export type ResponseKind = 'isolate_host' | 'quarantine_file' | 'stop_process'
export type ResponseState = 'pending' | 'applied' | 'reverted' | 'cancelled' | 'violation'
export type ResponseApprovalState = 'pending' | 'approved' | 'denied' | 'timeout' | 'consumed'

export interface ResponseFingerprint {
  kind: string
  process_asset_id?: string
  process_entity_id?: string
  file_path?: string
  file_device?: number
  file_inode?: number
  file_hash?: string
  host_id?: string
  netpol_generation?: number
}

export interface ResponseRecord {
  id: string
  kind: string
  target: string
  state: string
  approver?: string
  verification?: string
  evidenceId?: string
  targetKind?: string
  fingerprint?: ResponseFingerprint
  submittedBy?: string
  reversalRequestedBy?: string
  approvalState?: ResponseApprovalState
}

export interface ResponsePlanStep {
  label: string
  argv: string[]
  blastRadius: string
}

export interface ResponsePlan {
  kind: string
  target: string
  steps: ResponsePlanStep[]
}

/** The durable response dispatch fence. `unknown` asserts neither a halt nor its absence. */
export type ResponseDispatchHalt = 'confirmed' | 'absent' | 'unknown'

/** A command dispatched before the halt whose effect still awaits independent verification. */
export interface ResponsePendingVerification {
  actionId: string
  reversal: boolean
  state: string
}

export interface ResponseHaltOutcome {
  dispatchHalt: ResponseDispatchHalt
  generation: number
  halted: number
  pendingVerification: ResponsePendingVerification[]
  verificationKnown: boolean
  failures: number
}

export interface ResponseHaltStatus {
  dispatchHalt: ResponseDispatchHalt
  generation: number
  pendingVerification: ResponsePendingVerification[]
  verificationKnown: boolean
  error?: string
}

export interface HaltResult {
  halted: boolean
  withinBound: boolean
  durationMs: number
  ordersHalted?: string[]
  chainsHalted?: string[]
  /** The response layer, absent when it is not wired. */
  responseHalt?: ResponseHaltOutcome
}

function mapDispatchHalt(v: unknown): ResponseDispatchHalt {
  // Anything the server did not state as confirmed or absent reads as unknown, never as either.
  return v === 'confirmed' || v === 'absent' ? v : 'unknown'
}

function mapPendingVerification(v: unknown): ResponsePendingVerification[] {
  if (!Array.isArray(v)) return []
  return v.map((p: any) => ({ actionId: String(p?.action_id ?? ''), reversal: p?.reversal === true, state: String(p?.state ?? '') }))
}

function mapResponseHalt(r: any): ResponseHaltOutcome | undefined {
  if (!r || typeof r !== 'object') return undefined
  return {
    dispatchHalt: mapDispatchHalt(r.dispatch_halt),
    generation: typeof r.generation === 'number' ? r.generation : 0,
    halted: typeof r.halted === 'number' ? r.halted : 0,
    pendingVerification: mapPendingVerification(r.pending_verification),
    verificationKnown: r.verification_known === true,
    failures: typeof r.failures === 'number' ? r.failures : 0,
  }
}

function mapHaltStatus(r: any): ResponseHaltStatus {
  return {
    dispatchHalt: mapDispatchHalt(r?.dispatch_halt),
    generation: typeof r?.generation === 'number' ? r.generation : 0,
    pendingVerification: mapPendingVerification(r?.pending_verification),
    verificationKnown: r?.verification_known === true,
    error: typeof r?.error === 'string' && r.error !== '' ? r.error : undefined,
  }
}

function mapHaltResult(r: any): HaltResult {
  return {
    halted: r?.halted === true, withinBound: r?.within_bound === true, durationMs: r?.duration_ms ?? 0,
    ordersHalted: r?.orders_halted, chainsHalted: r?.chains_halted, responseHalt: mapResponseHalt(r?.response_halt),
  }
}

function isHaltBody(body: unknown): boolean {
  return !!body && typeof body === 'object' && 'halted' in body
}

function mapRecord(r: any): ResponseRecord {
  return {
    id: r?.id ?? '',
    kind: r?.kind ?? '',
    target: r?.target ?? '',
    state: r?.state ?? '',
    approver: r?.approver || undefined,
    verification: r?.verification || undefined,
    evidenceId: r?.evidence_id || undefined,
    targetKind: typeof r?.target_kind === 'string' ? r.target_kind : undefined,
    fingerprint: r?.fingerprint && typeof r.fingerprint === 'object' ? r.fingerprint : undefined,
    submittedBy: r?.submitted_by || undefined,
    reversalRequestedBy: r?.reversal_requested_by || undefined,
    approvalState: ['pending', 'approved', 'denied', 'timeout', 'consumed'].includes(r?.approval_state) ? r.approval_state : undefined,
  }
}

function mapPlan(r: any): ResponsePlan {
  return {
    kind: r?.kind ?? '',
    target: r?.target ?? '',
    steps: Array.isArray(r?.steps)
      ? r.steps.map((s: any) => ({ label: s?.label ?? '', argv: Array.isArray(s?.argv) ? s.argv : [], blastRadius: s?.blast_radius ?? '' }))
      : [],
  }
}

export interface ApplyOutcome {
  record: ResponseRecord
  pending: boolean // The record is awaiting approval; verification has its own status.
}

// Purple-team coverage (#426): for each executed attack technique, whether the expected detection fired.
// covered = executed and detected; gap = executed but undetected (produces a work item); unknown = not
// executed this run; out_of_reach = the platform cannot emulate it.
export type PurpleVerdict = 'out_of_reach' | 'unknown' | 'covered' | 'gap'

export interface PurpleCoverageRow {
  runId: string
  assetId: string
  techniqueId: string
  taxonomyRef: string
  expected: string
  actual: string[]
  verdict: PurpleVerdict
  computedAt: string
}

export interface PurpleWorkItem {
  techniqueId: string
  taxonomyRef: string
  missingDetection: string
}

// The coverage records carry no JSON tags server-side, so the wire keys are PascalCase; tolerate a
// snake_case shape too in case tags are added later.
function mapPurpleRow(r: any): PurpleCoverageRow {
  return {
    runId: r?.RunID ?? r?.run_id ?? '',
    assetId: r?.AssetID ?? r?.asset_id ?? '',
    techniqueId: r?.TechniqueID ?? r?.technique_id ?? '',
    taxonomyRef: r?.TaxonomyRef ?? r?.taxonomy_ref ?? '',
    expected: r?.Expected ?? r?.expected ?? '',
    actual: Array.isArray(r?.Actual) ? r.Actual : Array.isArray(r?.actual) ? r.actual : [],
    verdict: (r?.Verdict ?? r?.verdict ?? 'unknown') as PurpleVerdict,
    computedAt: r?.ComputedAt ?? r?.computed_at ?? '',
  }
}

function mapPurpleWorkItem(r: any): PurpleWorkItem {
  return {
    techniqueId: r?.TechniqueID ?? r?.technique_id ?? '',
    taxonomyRef: r?.TaxonomyRef ?? r?.taxonomy_ref ?? '',
    missingDetection: r?.MissingDetection ?? r?.missing_detection ?? '',
  }
}

export const blueteamApi = {
  /** null when the deployment does not expose governed response (route 404). */
  listResponses: async (state?: ResponseState, signal?: AbortSignal): Promise<ResponseRecord[] | null> => {
    try {
      const q = state ? `?state=${encodeURIComponent(state)}` : ''
      const res = await req(`/blueteam/response${q}`, { signal })
      return Array.isArray(res?.responses) ? res.responses.map(mapRecord) : []
    } catch (e: any) {
      if (e?.status === 404) return null
      throw e
    }
  },
  planResponse: async (engagementId: string, body: { kind: ResponseKind; target: string; target_kind?: string; fingerprint?: ResponseFingerprint }): Promise<ResponsePlan> =>
    mapPlan(await req(`/blueteam/engagements/${encodeURIComponent(engagementId)}/response/plan`, { method: 'POST', body: JSON.stringify(body) })),
  applyResponse: async (engagementId: string, body: { kind: ResponseKind; target: string; target_kind?: string; fingerprint?: ResponseFingerprint }): Promise<ApplyOutcome> => {
    // The apply route returns the record for both 202 (recorded, awaiting a second human) and 200 (applied);
    // the record's state distinguishes them.
    const record = mapRecord(await req(`/blueteam/engagements/${encodeURIComponent(engagementId)}/response/apply`, { method: 'POST', body: JSON.stringify(body) }))
    return { record, pending: record.approvalState === 'pending' }
  },
  decideResponse: async (id: string, body: { approve: boolean; reason: string }): Promise<ResponseRecord> =>
    mapRecord(await req(`/blueteam/response/${encodeURIComponent(id)}/decide`, { method: 'POST', body: JSON.stringify(body) })),
  revertResponse: async (id: string, body: { target: string; target_kind: string; fingerprint: ResponseFingerprint }): Promise<ResponseRecord> =>
    mapRecord(await req(`/blueteam/response/${encodeURIComponent(id)}/revert`, { method: 'POST', body: JSON.stringify(body) })),
  // Purple-team coverage trend for an engagement (all coverage records across runs). Returns [] when the
  // feature is not enabled (the route answers an empty set rather than 404).
  purpleCoverage: async (engagementId: string): Promise<PurpleCoverageRow[]> => {
    const r = await req(`/engagements/${encodeURIComponent(engagementId)}/purple-coverage`)
    return Array.isArray(r?.coverage) ? r.coverage.map(mapPurpleRow) : []
  },
  // The gap work items (one per undetected technique) for a single run.
  purpleWorkItems: async (engagementId: string, runId: string): Promise<PurpleWorkItem[]> => {
    const r = await req(
      `/engagements/${encodeURIComponent(engagementId)}/purple-coverage?run=${encodeURIComponent(runId)}`,
    )
    return Array.isArray(r?.work_items) ? r.work_items.map(mapPurpleWorkItem) : []
  },
  /** Run adversary emulation against a target asset, producing purple coverage. PermOperate. Returns a
   *  small summary; the coverage itself is read back through purpleCoverage. */
  runEmulation: async (
    engagementId: string,
    target: string,
  ): Promise<{ runId: string; techniques: number; executed: number }> => {
    const r = await req(`/engagements/${encodeURIComponent(engagementId)}/emulation`, {
      method: 'POST',
      body: JSON.stringify({ target }),
    })
    // demu.Run carries no json tags, so keys are the capitalized Go field names; read defensively.
    const run = r?.run ?? {}
    const coverage: unknown[] = Array.isArray(run.Coverage) ? run.Coverage : Array.isArray(run.coverage) ? run.coverage : []
    const executed = coverage.filter((c) => {
      const rec = c as Record<string, unknown>
      return rec?.Executed === true || rec?.executed === true
    }).length
    return { runId: run.ID ?? run.id ?? '', techniques: coverage.length, executed }
  },
  /** Rehearse a governed exploitation chain (no-host simulation). PermOperate. Returns the chain's
   *  terminal state; every rehearsal is a simulation and touches no host. */
  rehearseChain: async (
    engagementId: string,
    steps: { technique: string; target: string; blastRadius: string; cleanup?: string[]; cleanupVerification?: string }[],
  ): Promise<{ chainId: string; state: string; steps: number; simulated: boolean }> => {
    const r = await req(`/engagements/${encodeURIComponent(engagementId)}/exploitation/rehearsals`, {
      method: 'POST',
      body: JSON.stringify({
        steps: steps.map((s) => ({
          technique: s.technique,
          target: s.target,
          blast_radius: s.blastRadius,
          cleanup: s.cleanup ?? [],
          cleanup_verification: s.cleanupVerification ?? '',
        })),
      }),
    })
    return { chainId: r?.chain_id ?? '', state: r?.state ?? '', steps: r?.steps ?? 0, simulated: r?.simulated === true }
  },
  /** Halt every offensive path fleet-wide (kill switch). PermAdminister. A partial halt answers 500 with
   *  the result attached; that body is returned so the operator sees what was durably halted. */
  haltOffensive: async (reason: string): Promise<HaltResult> => {
    try {
      return mapHaltResult(await req('/redteam/halt', { method: 'POST', body: JSON.stringify({ reason }) }))
    } catch (e) {
      if (e instanceof ApiError && e.status === 500 && isHaltBody(e.body)) return mapHaltResult(e.body)
      throw e
    }
  },
  /** Read the stored response halt state back. Null when the response subsystem is not enabled. A 503
   *  carries only what storage confirmed, with dispatch_halt unknown when the fence could not be read. */
  responseHaltStatus: async (signal?: AbortSignal): Promise<ResponseHaltStatus | null> => {
    try {
      return mapHaltStatus(await req('/blueteam/response/halt', { signal }))
    } catch (e) {
      if (e instanceof ApiError && e.status === 404) return null
      if (e instanceof ApiError && e.status === 503 && e.body && typeof e.body === 'object') return mapHaltStatus(e.body)
      throw e
    }
  },
}
