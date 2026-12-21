import { useEffect, useState } from 'react'
import { api } from './api'
import { CONFLICTING_REPORT, INCONSISTENT_REPORT, mergeOperation } from './api/capabilities'
import type { Capability, CapabilityOperation, CapabilityOperationKey } from './types'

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

/**
 * One settled catalog read. `failed` is true when the read did not complete (unreachable, an error
 * status other than 404, or a malformed body), so actions never treat it as a confirmed legacy server.
 */
export interface CapabilityRead {
  index: CapabilityIndex
  failed: boolean
}

let pending: Promise<CapabilityIndex> | null = null
const refreshListeners = new Set<() => void>()

const OPERATION_KEYS: readonly CapabilityOperationKey[] = ['history', 'verification', 'execution']

/**
 * Two rows for one capability key. Rows that agree collapse to one. Rows that disagree keep the
 * first row's name, switch and dependencies for display, but every decision is order-independent:
 * `enabled` only when both rows say so, `planned` when either does, readiness only when both rows
 * report the same one (otherwise an unconfirmed `unknown`), and the result always carries an
 * operations report in which an operation keeps its answer only when both rows report it the same
 * way. An operation one row omits, or a row without operations against one with them, reads as
 * conflicting, so neither ordering offers an action the other would withhold.
 */
function mergeCapability(a: Capability, b: Capability): Capability {
  if (JSON.stringify(a) === JSON.stringify(b)) return a
  const operations: CapabilityOperation[] = []
  for (const key of OPERATION_KEYS) {
    const left = a.operations?.find((o) => o.key === key)
    const right = b.operations?.find((o) => o.key === key)
    if (!left && !right) continue
    operations.push(left && right ? mergeOperation(left, right) : { key, state: 'unknown', reason: CONFLICTING_REPORT })
  }
  const readiness = JSON.stringify(a.readiness) === JSON.stringify(b.readiness)
    ? a.readiness
    : { state: 'unknown' as const, source: 'none' as const, reason: '', observedAt: '', observedAgeSeconds: null }
  return { ...a, enabled: a.enabled && b.enabled, planned: a.planned || b.planned, readiness, operations }
}

/** The catalog keyed by capability. A repeated key is merged by `mergeCapability`, never last-wins. */
export function indexCapabilities(list: Capability[]): Map<string, Capability> {
  const index = new Map<string, Capability>()
  for (const capability of list) {
    const seen = index.get(capability.key)
    index.set(capability.key, seen ? mergeCapability(seen, capability) : capability)
  }
  return index
}

export function loadCapabilities(): Promise<CapabilityIndex> {
  pending ??= (async (): Promise<CapabilityIndex> => {
    try {
      const list = await api.listCapabilities()
      return list === null ? null : indexCapabilities(list)
    } catch {
      return undefined
    }
  })()
  return pending
}

/** The shared catalog read, with a failed read told apart from a server that reports no catalog. */
export function loadCapabilityRead(): Promise<CapabilityRead> {
  return loadCapabilities().then((index) => ({ index, failed: index === undefined }))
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

/**
 * The reported operation behind a capability, or null when the deployment does not report
 * capabilities, does not know the key, or reports no operations for it (an older server).
 */
export function capabilityOperation(index: CapabilityIndex, key: string, op: CapabilityOperationKey): CapabilityOperation | null {
  return index?.get(key)?.operations?.find((o) => o.key === op) ?? null
}

/**
 * Whether an action may be offered. Only two answers confirm an older server and keep today's
 * behaviour (offer it and let the route answer): no catalog at all (the route answered 404), or a
 * catalog entry for this capability without an operations field. A failed read, or a catalog that
 * does not list the capability, including an empty one, confirms neither and offers nothing. Once
 * the entry reports operations, an action is offered only when its operation is listed as
 * `available`: an omitted, `unknown`, `unavailable`, conflicting or self-contradictory operation
 * never shows a button whose route may not be registered. This describes registration only; the
 * route still enforces the caller's permission.
 */
export function operationOffered(index: CapabilityIndex, key: string, op: CapabilityOperationKey): boolean {
  if (index === null) return true
  const capability = index?.get(key)
  if (!capability) return false
  if (capability.operations === undefined) return true
  return capabilityOperation(index, key, op)?.state === 'available'
}

/**
 * Whether recorded history should be shown. Reading never starts work, so only an explicit
 * `unavailable` hides it; `unknown`, unreported and a failed catalog read keep the history view.
 */
export function historyVisible(index: CapabilityIndex, key: string): boolean {
  return capabilityOperation(index, key, 'history')?.state !== 'unavailable'
}

const OPERATION_REASONS: Record<string, string> = {
  judgments_disabled: 'the judgment lifecycle is off (SYNAPSE_JUDGMENTS_ENABLED)',
  no_egress_enforcement: 'this API cannot enforce scope egress in its sandbox',
  dispatch_only: 'this API only dispatches work and never runs the scanner',
  durable_verifier_not_configured: 'the durable verifier queue or its grant authority is not configured',
  not_reported: 'the server did not report whether it is available',
  [CONFLICTING_REPORT]: 'the server reported it more than once with different answers',
  [INCONSISTENT_REPORT]: 'the server reported it as available together with a reason it is not, so its state is unknown',
  catalog_unreadable: 'the capability catalog could not be read',
}

/** One sentence explaining why an operation is not offered, for a note next to the disabled action. */
export function operationHint(operation: CapabilityOperation | null, label: string): string {
  if (!operation || operation.state === 'available') return ''
  const why = Object.hasOwn(OPERATION_REASONS, operation.reason) ? OPERATION_REASONS[operation.reason] : undefined
  if (!why && operation.state === 'unknown') {
    return `The server did not confirm whether ${label.charAt(0).toLowerCase()}${label.slice(1)} is available here.`
  }
  return `${label} is not available here: ${why ?? 'the server reported it as unavailable'}.`
}

/**
 * One catalog read as React state. `loading` stays true until the first probe settles, so a caller
 * can tell "not known yet" from a settled `index` of null. `failed` then tells a read that did not
 * complete from a deployment that reports no catalog.
 */
export interface CapabilityCatalog {
  loading: boolean
  index: CapabilityIndex
  failed: boolean
}

export function useCapabilityCatalog(): CapabilityCatalog {
  const [catalog, setCatalog] = useState<CapabilityCatalog>({ loading: true, index: null, failed: false })
  useEffect(() => {
    function refresh() {
      const request = loadCapabilities()
      request.then((next) => {
        if (request === pending && refreshListeners.has(refresh)) setCatalog({ loading: false, index: next, failed: next === undefined })
      })
    }
    refreshListeners.add(refresh)
    refresh()
    return () => { refreshListeners.delete(refresh) }
  }, [])
  return catalog
}

/**
 * The catalog index alone. While the first probe is pending it is null, which callers read as
 * "assume on"; that suits navigation, never an action. Gate actions with `catalogOperationOffered`.
 */
export function useCapabilities(): CapabilityIndex {
  return useCapabilityCatalog().index
}

/**
 * Whether an action may be offered from a catalog read. Nothing is offered while the read is
 * pending, so a control never shows enabled and then disables when the answer arrives, and nothing
 * is offered after a failed read. Once a read completes, `operationOffered` decides, including the
 * fallback for a confirmed legacy server.
 */
export function catalogOperationOffered(catalog: CapabilityCatalog, key: string, op: CapabilityOperationKey): boolean {
  return !catalog.loading && !catalog.failed && operationOffered(catalog.index, key, op)
}

/** The note beside an action that is not offered, including while the catalog read is pending. */
export function catalogOperationHint(catalog: CapabilityCatalog, key: string, op: CapabilityOperationKey, label: string): string {
  if (catalog.loading) return `Checking whether ${label.charAt(0).toLowerCase()}${label.slice(1)} is available here.`
  if (catalog.failed) return operationHint({ key: op, state: 'unknown', reason: 'catalog_unreadable' }, label)
  const reported = capabilityOperation(catalog.index, key, op)
  if (reported === null && !operationOffered(catalog.index, key, op)) {
    return operationHint({ key: op, state: 'unknown', reason: 'not_reported' }, label)
  }
  return operationHint(reported, label)
}
