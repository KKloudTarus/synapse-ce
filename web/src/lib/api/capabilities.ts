import type { Capability, CapabilityReadiness } from '../types'
import { req } from './client'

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
function mapCapability(raw: any): Capability {
  return {
    key: raw?.key ?? '',
    name: raw?.name ?? '',
    enabled: raw?.enabled === true,
    switch: raw?.switch ?? '',
    requires: Array.isArray(raw?.requires) ? raw.requires : [],
    values: Array.isArray(raw?.values) ? raw.values : [],
    planned: raw?.planned === true,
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

/**
 * Only an omitted readiness field (an older server) stays absent, so callers fall back to `enabled`.
 * Anything else this build cannot read maps to `unknown` with source `none` and no observation, so
 * it never confirms a subsystem ready:
 * - an explicit `null`, or a value that is not an object;
 * - a state, source or pairing the server does not emit;
 * - a `this_process` entry without a parseable `observed_at` and a finite, non-negative
 *   `observed_age_seconds`. The server always sends both for this source (`newReadinessView` in
 *   internal/adapter/httpapi/capability_handler.go).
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
  const reason = typeof raw.reason === 'string' ? raw.reason : ''
  const state = typeof raw.state === 'string' && readinessStates.has(raw.state) ? raw.state : ''
  const source = typeof raw.source === 'string' && readinessSources.has(raw.source) ? raw.source : ''
  if (!state || !source || !readinessPairs.has(`${source}/${state}`)) return unreadable(reason)
  const observedAt = typeof raw.observed_at === 'string' ? raw.observed_at : ''
  const age = raw.observed_age_seconds
  const ageReadable = typeof age === 'number' && Number.isFinite(age) && age >= 0
  if (source === 'this_process' && (observedAt === '' || !Number.isFinite(Date.parse(observedAt)) || !ageReadable)) {
    return unreadable(reason)
  }
  return {
    state,
    source,
    reason,
    observedAt,
    observedAgeSeconds: ageReadable ? age : null,
  }
}

export const capabilitiesApi = {
  /** Returns null when the deployment does not report capabilities; callers then assume all on. */
  listCapabilities: async (): Promise<Capability[] | null> => {
    try {
      const res = await req('/capabilities')
      const list = res?.capabilities
      if (!Array.isArray(list)) return null
      return list.map(mapCapability).filter((c: Capability) => c.key !== '')
    } catch {
      return null
    }
  },
}
