import type { Capability, CapabilityOperation, CapabilityOperationKey } from '../types'
import { req } from './client'
import { ApiError } from './errors'

/**
 * Optional-subsystem catalog. Wire shape: `capabilityView` in
 * internal/adapter/httpapi/capability_handler.go, resolved from
 * internal/usecase/capabilities/service.go.
 *
 * A disabled subsystem and a crashed one both answer 404 on their routes, so the dashboard cannot
 * tell them apart without this. The route itself is optional: a server built before it answers 404
 * here too. That is not an error to surface — it means "this deployment does not report
 * capabilities", and every caller falls back to showing everything.
 */
const OPERATION_KEYS: readonly CapabilityOperationKey[] = ['history', 'verification', 'execution']

/** Reason recorded when one report names the same operation, or capability, with different answers. */
export const CONFLICTING_REPORT = 'conflicting_report'

/**
 * Reason recorded for a single row that contradicts itself: `available` with a reason. The contract
 * (`CapabilityOperation.reason` in api/openapi.yaml) omits the reason when the operation is
 * available, so a row carrying one cannot be read as either answer.
 */
export const INCONSISTENT_REPORT = 'inconsistent_report'

/**
 * Collapses rows that name the same operation. Identical rows keep their answer; rows that disagree
 * become `unknown`, so neither answer is offered and the result does not depend on row order.
 */
export function mergeOperation(a: CapabilityOperation, b: CapabilityOperation): CapabilityOperation {
  if (a.state === b.state && a.reason === b.reason) return a
  return { key: a.key, state: 'unknown', reason: CONFLICTING_REPORT }
}

// An operation key this client does not know is dropped; a state it does not know becomes
// `unknown`, which is never offered as an action. An `available` row that also carries a reason
// becomes `unknown` too, since the contract sends no reason with `available`. The result is in
// OPERATION_KEYS order with one row per key, whatever order and repetition the server sent.
function mapOperations(raw: any): CapabilityOperation[] {
  if (!Array.isArray(raw)) return []
  const byKey = new Map<CapabilityOperationKey, CapabilityOperation>()
  for (const op of raw) {
    if (!OPERATION_KEYS.includes(op?.key)) continue
    const key = op.key as CapabilityOperationKey
    const state = op?.state === 'available' || op?.state === 'unavailable' ? op.state : 'unknown'
    const row: CapabilityOperation =
      state === 'available' && op?.reason !== undefined
        ? { key, state: 'unknown', reason: INCONSISTENT_REPORT }
        : { key, state, reason: typeof op?.reason === 'string' ? op.reason : '' }
    const seen = byKey.get(key)
    byKey.set(key, seen ? mergeOperation(seen, row) : row)
  }
  return OPERATION_KEYS.flatMap((key) => byKey.get(key) ?? [])
}

// A server that predates operations omits the field, and only then does the capability carry no
// `operations`. Any other value, including an empty, malformed or wholly unrecognised list, is a
// modern report: an operation it does not name is never offered as an action.
function mapCapability(raw: any): Capability {
  const reported = raw?.operations !== undefined
  const operations = reported ? mapOperations(raw.operations) : []
  return {
    key: raw?.key ?? '',
    name: raw?.name ?? '',
    enabled: raw?.enabled === true,
    switch: raw?.switch ?? '',
    requires: Array.isArray(raw?.requires) ? raw.requires : [],
    values: Array.isArray(raw?.values) ? raw.values : [],
    planned: raw?.planned === true,
    ...(reported ? { operations } : {}),
  }
}

export const capabilitiesApi = {
  /**
   * Returns null only when the route answers 404: a server that does not report capabilities, which
   * callers read as "assume all on". Any other failure (unreachable, another error status, or a body
   * without a capability list) rejects, so a caller can tell a failed read from that legacy answer.
   */
  listCapabilities: async (): Promise<Capability[] | null> => {
    let res: any
    try {
      res = await req('/capabilities')
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null
      throw err
    }
    const list = res?.capabilities
    if (!Array.isArray(list)) throw new Error('The capability catalog response has no capability list.')
    return list.map(mapCapability).filter((c: Capability) => c.key !== '')
  },
}
