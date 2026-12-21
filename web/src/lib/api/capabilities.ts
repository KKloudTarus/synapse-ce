import type { Capability, CapabilityOperation, CapabilityOperationKey, CapabilityReadiness } from '../types'
import { ApiError, getWithTimeout } from './client'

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
    readiness: mapReadiness(raw?.readiness),
  }
}

const readinessStates = new Set(['available', 'unavailable', 'unknown'])
const readinessSources = new Set(['configuration', 'this_process', 'none'])

/**
 * The state and source pairs `project` in internal/usecase/capabilities/readiness.go emits.
 * Configuration alone only ever rules a subsystem out, `none` never claims a state, and only this
 * process's own observation can report `available`.
 */
const readinessPairs = new Set([
  'configuration/unavailable',
  'this_process/available',
  'this_process/unavailable',
  'this_process/unknown',
  'none/unknown',
])

/** The longest `reason` the published contract allows (`CapabilityReadiness.reason` in api/openapi.yaml). */
const readinessReasonMax = 200

/**
 * An RFC 3339 `date-time`: a full date, a full time and an offset. `Date.parse` alone accepts partial
 * forms such as a bare date, and rolls an impossible day such as 2026-04-31 into the next month, so
 * every field is range-checked here before the value is parsed. The server writes `time.RFC3339`
 * (`newReadinessView` in internal/adapter/httpapi/capability_handler.go), whose parser rejects the
 * same out-of-range fields, including a leap second.
 */
const rfc3339DateTime =
  /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?(?:[Zz]|[+-](\d{2}):(\d{2}))$/

/** Days in `month` (1 to 12) of the proleptic Gregorian `year`. */
function daysInMonth(year: number, month: number): number {
  if (month === 2) {
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0
    return leap ? 29 : 28
  }
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31
}

function isDateTime(value: unknown): value is string {
  if (typeof value !== 'string') return false
  const m = rfc3339DateTime.exec(value)
  if (!m) return false
  const [year, month, day, hour, minute, second] = m.slice(1, 7).map(Number)
  if (month < 1 || month > 12) return false
  if (day < 1 || day > daysInMonth(year, month)) return false
  if (hour > 23 || minute > 59 || second > 59) return false
  if (m[8] !== undefined && (Number(m[8]) > 23 || Number(m[9]) > 59)) return false
  return Number.isFinite(Date.parse(value))
}

/**
 * A reason the server could have sent: `validReason` in internal/usecase/capabilities/readiness.go
 * requires one line of visible text of at most 200 characters (Unicode code points, as Go's
 * `utf8.RuneCountInString` counts them), so blank, multiline or tabbed text is malformed.
 */
function isReason(value: unknown): value is string {
  if (typeof value !== 'string') return false
  if (value.trim() === '' || [...value].length > readinessReasonMax) return false
  return !/[\t\n\v\f\r\u0085\u2028\u2029]/.test(value)
}

/** `observed_age_seconds` is a non-negative int64 in the contract, so a fraction is malformed. */
function isAgeSeconds(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

/**
 * Only an omitted readiness field (an older server) stays absent, so callers fall back to `enabled`.
 * Anything outside the published contract (`CapabilityReadiness` in api/openapi.yaml) maps to
 * `unknown` with source `none` and no observation, so it never confirms a subsystem ready:
 * - an explicit `null`, or a value that is not an object;
 * - a missing or non-string `reason`, a blank one, one with a line break or tab, or one longer
 *   than the contract allows;
 * - a state, source or pairing the server does not emit;
 * - an `observed_at` that is not a full RFC 3339 date-time, or an `observed_age_seconds` that is not
 *   a non-negative integer;
 * - only one of `observed_at` and `observed_age_seconds`: the contract sends both or neither;
 * - a `none` entry with an observation, or a `this_process` entry without one.
 */
function mapReadiness(raw: any): CapabilityReadiness | undefined {
  if (raw === undefined) return undefined
  const unreadable = (reason: string): CapabilityReadiness => ({
    state: 'unknown',
    source: 'none',
    reason,
    observedAt: '',
    observedAgeSeconds: null,
  })
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return unreadable('')
  if (!isReason(raw.reason)) return unreadable('')
  const reason: string = raw.reason
  const state = typeof raw.state === 'string' && readinessStates.has(raw.state) ? raw.state : ''
  const source = typeof raw.source === 'string' && readinessSources.has(raw.source) ? raw.source : ''
  if (!state || !source || !readinessPairs.has(`${source}/${state}`)) return unreadable(reason)
  const timeSent = raw.observed_at !== undefined
  const ageSent = raw.observed_age_seconds !== undefined
  if (timeSent !== ageSent) return unreadable(reason)
  if (source === 'none' && timeSent) return unreadable(reason)
  if (timeSent && (!isDateTime(raw.observed_at) || !isAgeSeconds(raw.observed_age_seconds))) return unreadable(reason)
  if (source === 'this_process' && !timeSent) return unreadable(reason)
  return {
    state,
    source,
    reason,
    observedAt: timeSent ? raw.observed_at : '',
    observedAgeSeconds: timeSent ? raw.observed_age_seconds : null,
  }
}

export const capabilitiesApi = {
  /** Only a missing route confirms a legacy deployment. Unreadable catalogs confirm no actions. */
  listCapabilities: async (): Promise<Capability[] | null> => {
    try {
      const res = await getWithTimeout('/capabilities', 'Capability catalog')
      const list = res?.capabilities
      if (!Array.isArray(list)) throw new Error('Invalid capability catalog')
      return list.map(mapCapability).filter((c: Capability) => c.key !== '')
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) return null
      throw error
    }
  },
}
