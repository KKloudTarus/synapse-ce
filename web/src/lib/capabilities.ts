import { useEffect, useState } from 'react'
import { api } from './api'
import type { Capability, CapabilityOperation, CapabilityOperationKey } from './types'

/**
 * Deployment capability catalog, read once per page load.
 *
 * `GET /api/v1/capabilities` (internal/adapter/httpapi/capability_handler.go) reports which
 * optional subsystems this server switched on. A subsystem that is off answers 404 on its routes,
 * which is indistinguishable from a crash, so navigation to it should say "off, set this switch"
 * rather than offer a link that 404s.
 *
 * `null` means the deployment does not report capabilities: an older server, or a build with the
 * catalog unwired. Every caller treats that as "assume everything is on" and keeps today's
 * behaviour, so a dashboard never hides a working subsystem because a probe failed.
 */
export type CapabilityIndex = Map<string, Capability> | null

let pending: Promise<CapabilityIndex> | null = null

export function loadCapabilities(): Promise<CapabilityIndex> {
  // Navigation must render whatever this probe does, so nothing it can throw escapes: a build
  // without the client, a rejected promise, a malformed body all mean "assume everything is on".
  pending ??= (async (): Promise<CapabilityIndex> => {
    try {
      const list = await api.listCapabilities()
      return list === null ? null : new Map(list.map((c) => [c.key, c]))
    } catch {
      return null
    }
  })()
  return pending
}

/** Test seam: drops the per-page cache so a suite can serve a different catalog. */
export function resetCapabilityCache(): void {
  pending = null
}

/**
 * The capability that gates a nav target, or null when the deployment reports it enabled, does not
 * report capabilities at all, or does not know the key. All three mean "render the live link".
 */
export function disabledCapability(index: CapabilityIndex, key: string | undefined): Capability | null {
  if (!index || !key) return null
  const capability = index.get(key)
  if (!capability || capability.enabled) return null
  return capability
}

/** One sentence naming the switch an operator sets, for a tooltip on a disabled nav item. */
export function capabilityHint(capability: Capability): string {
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
 * Whether an action may be offered. A server that reports nothing keeps today's behaviour (offer
 * it and let the route answer). A reported operation is offered only when it is `available`, so an
 * `unknown` or `unavailable` operation never shows a button whose route was not registered. This
 * describes registration only; the route still enforces the caller's permission.
 */
export function operationOffered(index: CapabilityIndex, key: string, op: CapabilityOperationKey): boolean {
  const reported = capabilityOperation(index, key, op)
  return reported === null || reported.state === 'available'
}

/**
 * Whether recorded history should be shown. Reading never starts work, so only an explicit
 * `unavailable` hides it; `unknown` and unreported keep the history view.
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
}

/** One sentence explaining why an operation is not offered, for a note next to the disabled action. */
export function operationHint(operation: CapabilityOperation | null, label: string): string {
  if (!operation || operation.state === 'available') return ''
  const why = OPERATION_REASONS[operation.reason] ?? 'the server reported it as unavailable'
  return `${label} is not available here: ${why}.`
}

/**
 * One catalog read as React state. `loading` stays true until the probe settles, so a caller can
 * tell "not known yet" from a settled `index` of null (a deployment that reports no catalog).
 */
export interface CapabilityCatalog {
  loading: boolean
  index: CapabilityIndex
}

export function useCapabilityCatalog(): CapabilityCatalog {
  const [catalog, setCatalog] = useState<CapabilityCatalog>({ loading: true, index: null })
  useEffect(() => {
    let live = true
    loadCapabilities().then((index) => {
      if (live) setCatalog({ loading: false, index })
    })
    return () => {
      live = false
    }
  }, [])
  return catalog
}

/**
 * The catalog index alone. While the probe is pending it is null, which callers read as "assume
 * on"; that suits navigation, never an action. Gate actions with `catalogOperationOffered`.
 */
export function useCapabilities(): CapabilityIndex {
  return useCapabilityCatalog().index
}

/**
 * Whether an action may be offered from a catalog read. Nothing is offered while the read is
 * pending, so a control never shows enabled and then disables when the answer arrives. Once it
 * settles, `operationOffered` decides, including the legacy "no catalog" fallback.
 */
export function catalogOperationOffered(catalog: CapabilityCatalog, key: string, op: CapabilityOperationKey): boolean {
  return !catalog.loading && operationOffered(catalog.index, key, op)
}

/** The note beside an action that is not offered, including while the catalog read is pending. */
export function catalogOperationHint(catalog: CapabilityCatalog, key: string, op: CapabilityOperationKey, label: string): string {
  if (catalog.loading) return `Checking whether ${label.charAt(0).toLowerCase()}${label.slice(1)} is available here.`
  return operationHint(capabilityOperation(catalog.index, key, op), label)
}
