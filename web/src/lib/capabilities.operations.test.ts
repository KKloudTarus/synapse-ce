import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from './api'
import { capabilityOperation, catalogOperationHint, catalogOperationOffered, historyVisible, loadCapabilities, operationHint, operationOffered, resetCapabilityCache } from './capabilities'
import type { Capability, CapabilityOperation } from './types'

// Read-only catalog fixtures for the `dast` operations (GET /api/v1/capabilities).
const base = { key: 'dast', name: 'Governed DAST', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED', requires: ['sandbox', 'judgments'] }
const ops = (h: string, v: string, e: string, reasons: Record<string, string> = {}) => [
  { key: 'history', state: h, ...(reasons.history ? { reason: reasons.history } : {}) },
  { key: 'verification', state: v, ...(reasons.verification ? { reason: reasons.verification } : {}) },
  { key: 'execution', state: e, ...(reasons.execution ? { reason: reasons.execution } : {}) },
]
const FIXTURES = {
  full: { ...base, operations: ops('available', 'available', 'available') },
  verificationOnly: { ...base, operations: ops('available', 'available', 'unavailable', { execution: 'dispatch_only' }) },
  unavailable: { ...base, enabled: false, operations: ops('available', 'unavailable', 'unavailable', { verification: 'judgments_disabled', execution: 'judgments_disabled' }) },
  historyWithdrawn: { ...base, operations: ops('unavailable', 'unavailable', 'unavailable', { history: 'judgments_disabled', verification: 'judgments_disabled', execution: 'judgments_disabled' }) },
  unknown: { ...base, operations: ops('unknown', 'unknown', 'unknown', { history: 'not_reported', verification: 'not_reported', execution: 'not_reported' }) },
  unreported: base,
}

function serve(capability: object) {
  vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ capabilities: [capability] }) } as Response)
}

describe('capability operations', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    resetCapabilityCache()
  })

  it.each([
    ['full', true, true, true],
    ['verificationOnly', true, true, false],
    ['unavailable', true, false, false],
    ['historyWithdrawn', false, false, false],
    ['unknown', true, false, false],
    ['unreported', true, true, true],
  ] as const)('%s: history %s, verification %s, execution %s', async (name, history, verification, execution) => {
    serve(FIXTURES[name])
    const index = await loadCapabilities()
    expect(historyVisible(index, 'dast')).toBe(history)
    expect(operationOffered(index, 'dast', 'verification')).toBe(verification)
    expect(operationOffered(index, 'dast', 'execution')).toBe(execution)
  })

  it('keeps today’s behaviour when the deployment reports no catalog', () => {
    expect(operationOffered(null, 'dast', 'execution')).toBe(true)
    expect(historyVisible(null, 'dast')).toBe(true)
    expect(capabilityOperation(null, 'dast', 'execution')).toBeNull()
  })

  it('treats an unrecognised state as unknown and drops an unrecognised key', async () => {
    serve({ ...base, operations: [{ key: 'execution', state: 'degraded' }, { key: 'delete', state: 'available' }] })
    const list = (await api.listCapabilities()) as Capability[]
    expect(list[0].operations).toEqual([{ key: 'execution', state: 'unknown', reason: '' }])
  })

  it('omits operations when the server sends none', async () => {
    serve(base)
    const list = (await api.listCapabilities()) as Capability[]
    expect(list[0]).not.toHaveProperty('operations')
  })

  it('explains an unavailable operation and stays silent for an available one', () => {
    const dispatch: CapabilityOperation = { key: 'execution', state: 'unavailable', reason: 'dispatch_only' }
    expect(operationHint(dispatch, 'Starting a DAST scan')).toBe('Starting a DAST scan is not available here: this API only dispatches work and never runs the scanner.')
    expect(operationHint({ key: 'execution', state: 'available', reason: '' }, 'x')).toBe('')
    expect(operationHint(null, 'x')).toBe('')
    expect(operationHint({ key: 'execution', state: 'unknown', reason: 'something new' }, 'X')).toBe('X is not available here: the server reported it as unavailable.')
  })

  it('offers nothing while the catalog read is pending, and falls back only once it settles', () => {
    const unavailable = new Map<string, Capability>([[
      'dast',
      { ...base, values: [], planned: false, operations: [{ key: 'execution', state: 'unavailable', reason: 'dispatch_only' }] } as Capability,
    ]])
    expect(catalogOperationOffered({ loading: true, index: null }, 'dast', 'execution')).toBe(false)
    expect(catalogOperationHint({ loading: true, index: null }, 'dast', 'execution', 'Starting a DAST scan')).toBe(
      'Checking whether starting a DAST scan is available here.',
    )
    expect(catalogOperationOffered({ loading: false, index: null }, 'dast', 'execution')).toBe(true)
    expect(catalogOperationHint({ loading: false, index: null }, 'dast', 'execution', 'Starting a DAST scan')).toBe('')
    expect(catalogOperationOffered({ loading: false, index: unavailable }, 'dast', 'execution')).toBe(false)
    expect(catalogOperationHint({ loading: false, index: unavailable }, 'dast', 'execution', 'Starting a DAST scan')).toContain('only dispatches work')
  })
})
