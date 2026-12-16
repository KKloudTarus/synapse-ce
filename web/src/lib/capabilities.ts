import { useEffect, useState } from 'react'
import { api } from './api'
import type { Capability } from './types'

/**
 * Deployment capability catalog, shared until the operator refreshes it.
 *
 * `GET /api/v1/capabilities` (internal/adapter/httpapi/capability_handler.go) reports which
 * optional subsystems this server switched on. A subsystem that is off answers 404 on its routes,
 * which is indistinguishable from a crash, so navigation to it should say "off, set this switch"
 * rather than offer a link that 404s.
 *
 * A missing route (`null`) preserves legacy behavior. A failed request (`undefined`) preserves
 * navigation and history, but cannot establish readiness for actions.
 */
export type CapabilityIndex = Map<string, Capability> | null | undefined

let pending: Promise<CapabilityIndex> | null = null
const refreshListeners = new Set<() => void>()

export function loadCapabilities(): Promise<CapabilityIndex> {
  pending ??= (async (): Promise<CapabilityIndex> => {
    try {
      const list = await api.listCapabilities()
      return list === null ? null : new Map(list.map((c) => [c.key, c]))
    } catch {
      return undefined
    }
  })()
  return pending
}

/** The next read fetches a fresh catalog, shared by concurrent readers. */
export function resetCapabilityCache(): void {
  pending = null
  for (const refresh of refreshListeners) refresh()
}

/**
 * The capability that gates a nav target, or null when the deployment reports it enabled, does not
 * report capabilities at all, or does not know the key. All three mean "render the live link".
 * A delivery worker can be unavailable while the API still serves notification history and settings.
 * `unknown` keeps the link: the routes exist, only the work behind them is unconfirmed.
 */
export function disabledCapability(index: CapabilityIndex, key: string | undefined): Capability | null {
  if (!index || !key) return null
  const capability = index.get(key)
  if (!capability) return null
  if (capability.enabled && (key === 'notifications' || capability.readiness?.state !== 'unavailable')) return null
  return capability
}

/**
 * Whether an action that makes the subsystem do work may be offered. Only a reported `available`
 * state allows it; `unknown` and `unavailable` do not. A server that predates readiness falls back
 * to `enabled`, and a deployment that reports no catalog keeps today's "assume on" behaviour.
 */
export function capabilityActionable(index: CapabilityIndex, key: string): boolean {
  if (index === null) return true
  const capability = index?.get(key)
  if (!capability || !capability.enabled) return false
  return capability.readiness === undefined || capability.readiness.state === 'available'
}

/**
 * Why an action that makes the subsystem do work is not offered, or null when it may be. Every
 * screen that offers such an action reads this one decision, so they agree with
 * `capabilityActionable`, including a catalog that is present but leaves the key out.
 */
export function capabilityActionBlocked(index: CapabilityIndex, key: string): string | null {
  if (index === undefined) return 'The capability catalog is unavailable. Refresh to check readiness.'
  if (capabilityActionable(index, key)) return null
  const capability = index?.get(key)
  if (!capability) return `This server's capability catalog does not list ${key}, so actions that start work are not offered.`
  return capabilityHint(capability)
}

/** Missing type information leaves all types available. An explicit empty list disables them all. */
export function notificationChannelTypes(index: CapabilityIndex): string[] | null {
  const types = index?.get('notifications.channel_types')
  return types?.enabled ? types.values : null
}

export const PROVIDERS_DISABLED_SWITCH = 'SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED'

export function disabledChannelTypeReason(type: string, types: string[] | null): string | null {
  if (!types || types.includes(type)) return null
  return `The operator disabled ${type} channels for this deployment (${PROVIDERS_DISABLED_SWITCH}), so this channel delivers nothing until it is turned back on.`
}

/** Observation age is a snapshot, not a clock that keeps ticking on the page. */
export function capabilityHint(capability: Capability): string {
  if (capability.enabled && capability.readiness) {
    const { state, reason, observedAgeSeconds: age } = capability.readiness
    const name = capability.key === 'notifications' ? 'Notification delivery' : capability.name
    const status = state === 'available' ? 'is available'
      : state === 'unavailable' ? 'is switched on but not available'
        : 'is switched on, but its readiness is unconfirmed'
    const observed = age == null ? '' : ` Observed ${age} second${age === 1 ? '' : 's'} before this catalog was read.`
    return `${name} ${status}.${reason ? ` ${reason}` : ''}${observed}`
  }
  if (capability.key === 'docpublish' && !capability.planned && !capability.switch) {
    return 'This deployment needs durable PostgreSQL persistence before documentation publishing is available.'
  }
  if (capability.planned || !capability.switch) return `${capability.name} is not available in this build yet.`
  const unmet = capability.requires.length > 0 ? ` It also needs: ${capability.requires.join(', ')}.` : ''
  return `${capability.name} is disabled. Set ${capability.switch}=true on the API and restart it.${unmet}`
}

export function useCapabilities(): CapabilityIndex {
  const [index, setIndex] = useState<CapabilityIndex>(null)
  useEffect(() => {
    function refresh() {
      const request = loadCapabilities()
      request.then((next) => {
        if (request === pending && refreshListeners.has(refresh)) setIndex(next)
      })
    }
    refreshListeners.add(refresh)
    refresh()
    return () => { refreshListeners.delete(refresh) }
  }, [])
  return index
}
