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
 * Absent readiness (an older server) stays absent, so callers fall back to `enabled`. Present but
 * unsupported readiness maps to `unknown`: metadata this build cannot read never confirms a
 * subsystem ready.
 */
function mapReadiness(raw: any): CapabilityReadiness | undefined {
  if (raw === undefined || raw === null) return undefined
  const state = typeof raw?.state === 'string' && readinessStates.has(raw.state) ? raw.state : 'unknown'
  const source = typeof raw?.source === 'string' && readinessSources.has(raw.source) ? raw.source : 'none'
  const age = raw?.observed_age_seconds
  return {
    state,
    source,
    reason: typeof raw?.reason === 'string' ? raw.reason : '',
    observedAt: typeof raw?.observed_at === 'string' ? raw.observed_at : '',
    observedAgeSeconds: typeof age === 'number' && Number.isFinite(age) && age >= 0 ? age : null,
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
