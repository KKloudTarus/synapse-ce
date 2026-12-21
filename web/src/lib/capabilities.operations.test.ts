import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from './api'
import { capabilityActionable, capabilityOperation, catalogOperationHint, catalogOperationOffered, historyVisible, loadCapabilities, loadCapabilityRead, operationHint, operationOffered, resetCapabilityCache } from './capabilities'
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
  serveAll([capability])
}

function serveAll(capabilities: object[]) {
  vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ capabilities }) } as Response)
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
    expect(operationHint({ key: 'execution', state: 'unavailable', reason: '' }, 'X')).toBe('X is not available here: the server reported it as unavailable.')
  })

  it.each(['', 'something new', 'toString'])('keeps availability unknown without a recognised reason (%j)', (reason) => {
    expect(operationHint({ key: 'verification', state: 'unknown', reason }, 'Runtime verification')).toBe(
      'The server did not confirm whether runtime verification is available here.',
    )
  })

  it('offers nothing while the catalog read is pending, and falls back only once it settles', () => {
    const unavailable = new Map<string, Capability>([[
      'dast',
      { ...base, values: [], planned: false, operations: [{ key: 'execution', state: 'unavailable', reason: 'dispatch_only' }] } as Capability,
    ]])
    expect(catalogOperationOffered({ loading: true, index: null, failed: false }, 'dast', 'execution')).toBe(false)
    expect(catalogOperationHint({ loading: true, index: null, failed: false }, 'dast', 'execution', 'Starting a DAST scan')).toBe(
      'Checking whether starting a DAST scan is available here.',
    )
    expect(catalogOperationOffered({ loading: false, index: null, failed: false }, 'dast', 'execution')).toBe(true)
    expect(catalogOperationHint({ loading: false, index: null, failed: false }, 'dast', 'execution', 'Starting a DAST scan')).toBe('')
    expect(catalogOperationOffered({ loading: false, index: unavailable, failed: false }, 'dast', 'execution')).toBe(false)
    expect(catalogOperationHint({ loading: false, index: unavailable, failed: false }, 'dast', 'execution', 'Starting a DAST scan')).toContain('only dispatches work')
  })

  it.each([
    ['history only', { ...base, operations: [{ key: 'history', state: 'available' }] }],
    ['empty list', { ...base, operations: [] }],
    ['explicit null', { ...base, operations: null }],
    ['not a list', { ...base, operations: { execution: 'available' } }],
    ['only unrecognised keys', { ...base, operations: [{ key: 'delete', state: 'available' }] }],
  ] as const)('a modern %s report offers no action it does not list as available', async (_name, capability) => {
    serve(capability)
    const index = await loadCapabilities()
    expect(index?.get('dast')?.operations).toBeDefined()
    expect(operationOffered(index, 'dast', 'verification')).toBe(false)
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
    expect(historyVisible(index, 'dast')).toBe(true)
    const catalog = { loading: false, index, failed: false }
    expect(catalogOperationOffered(catalog, 'dast', 'execution')).toBe(false)
    expect(catalogOperationHint(catalog, 'dast', 'execution', 'Starting a DAST scan')).toBe(
      'Starting a DAST scan is not available here: the server did not report whether it is available.',
    )
  })

  it('keeps a listed available operation offered in a partial report', async () => {
    serve({ ...base, operations: [{ key: 'verification', state: 'available' }] })
    const index = await loadCapabilities()
    expect(operationOffered(index, 'dast', 'verification')).toBe(true)
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
  })

  it.each([
    ['unreachable', () => vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('network down'))],
    ['server error', () => vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({ ok: false, status: 500, json: async () => ({ error: 'internal' }) } as Response)],
    ['malformed body', () => vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ nope: true }) } as Response)],
  ] as const)('a failed read (%s) offers no action and says the catalog could not be read', async (_name, arrange) => {
    arrange()
    const read = await loadCapabilityRead()
    expect(read).toEqual({ index: undefined, failed: true })
    const catalog = { loading: false, ...read }
    expect(catalogOperationOffered(catalog, 'dast', 'execution')).toBe(false)
    expect(catalogOperationOffered(catalog, 'dast', 'verification')).toBe(false)
    expect(catalogOperationHint(catalog, 'dast', 'execution', 'Starting a DAST scan')).toBe(
      'Starting a DAST scan is not available here: the capability catalog could not be read.',
    )
  })

  it('offers actions on a confirmed legacy server whose catalog route answers 404', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce({ ok: false, status: 404, json: async () => ({ error: 'not found' }) } as Response)
    const read = await loadCapabilityRead()
    expect(read).toEqual({ index: null, failed: false })
    const catalog = { loading: false, ...read }
    expect(catalogOperationOffered(catalog, 'dast', 'execution')).toBe(true)
    expect(catalogOperationHint(catalog, 'dast', 'execution', 'Starting a DAST scan')).toBe('')
  })

  it('offers actions on a catalog that predates operations', async () => {
    serve(base)
    const read = await loadCapabilityRead()
    expect(read.failed).toBe(false)
    expect(read.index?.get('dast')?.operations).toBeUndefined()
    expect(catalogOperationOffered({ loading: false, ...read }, 'dast', 'execution')).toBe(true)
  })

  it.each([
    ['an empty catalog', []],
    ['a catalog that lists only another capability', [{ key: 'sandbox', name: 'Sandboxed tool execution', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED' }]],
  ] as const)('%s confirms no legacy entry and offers no action', async (_name, capabilities) => {
    serveAll([...capabilities])
    const read = await loadCapabilityRead()
    expect(read.failed).toBe(false)
    expect(read.index).not.toBeNull()
    expect(read.index?.has('dast')).toBe(false)
    expect(operationOffered(read.index, 'dast', 'execution')).toBe(false)
    expect(operationOffered(read.index, 'dast', 'verification')).toBe(false)
    const catalog = { loading: false, ...read }
    expect(catalogOperationOffered(catalog, 'dast', 'execution')).toBe(false)
    expect(catalogOperationHint(catalog, 'dast', 'execution', 'Starting a DAST scan')).toBe(
      'Starting a DAST scan is not available here: the server did not report whether it is available.',
    )
    // Reading recorded history never starts work, so an unlisted capability keeps the history view.
    expect(historyVisible(read.index, 'dast')).toBe(true)
  })

  it('keeps offering actions for a matching legacy entry listed beside other capabilities', async () => {
    serveAll([{ key: 'sandbox', name: 'Sandboxed tool execution', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED' }, base])
    const read = await loadCapabilityRead()
    expect(read.index?.get('dast')?.operations).toBeUndefined()
    expect(catalogOperationOffered({ loading: false, ...read }, 'dast', 'execution')).toBe(true)
    expect(catalogOperationHint({ loading: false, ...read }, 'dast', 'execution', 'Starting a DAST scan')).toBe('')
  })

  const conflictingOperationRows = [
    { key: 'history', state: 'available' },
    { key: 'execution', state: 'available' },
    { key: 'execution', state: 'unavailable', reason: 'dispatch_only' },
  ]

  it.each([
    ['available first', conflictingOperationRows],
    ['unavailable first', [...conflictingOperationRows].reverse()],
  ] as const)('duplicate operation rows that disagree offer nothing (%s)', async (_name, operations) => {
    serve({ ...base, operations })
    const index = await loadCapabilities()
    expect(index?.get('dast')?.operations).toEqual([
      { key: 'history', state: 'available', reason: '' },
      { key: 'execution', state: 'unknown', reason: 'conflicting_report' },
    ])
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
    expect(historyVisible(index, 'dast')).toBe(true)
    expect(catalogOperationHint({ loading: false, index, failed: false }, 'dast', 'execution', 'Starting a DAST scan')).toBe(
      'Starting a DAST scan is not available here: the server reported it more than once with different answers.',
    )
  })

  it('keeps the answer of duplicate operation rows that agree', async () => {
    serve({ ...base, operations: [{ key: 'execution', state: 'available' }, { key: 'execution', state: 'available' }] })
    const index = await loadCapabilities()
    expect(index?.get('dast')?.operations).toEqual([{ key: 'execution', state: 'available', reason: '' }])
    expect(operationOffered(index, 'dast', 'execution')).toBe(true)
  })

  it.each([
    ['full then verification only', [FIXTURES.full, FIXTURES.verificationOnly]],
    ['verification only then full', [FIXTURES.verificationOnly, FIXTURES.full]],
  ] as const)('duplicate capability rows that disagree withhold the contested action (%s)', async (_name, rows) => {
    serveAll([...rows])
    const index = await loadCapabilities()
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
    expect(capabilityOperation(index, 'dast', 'execution')).toEqual({ key: 'execution', state: 'unknown', reason: 'conflicting_report' })
    // Both rows report verification and history available, so those answers stand.
    expect(operationOffered(index, 'dast', 'verification')).toBe(true)
    expect(historyVisible(index, 'dast')).toBe(true)
  })

  it.each([
    ['legacy row first', [FIXTURES.unreported, FIXTURES.verificationOnly]],
    ['modern row first', [FIXTURES.verificationOnly, FIXTURES.unreported]],
  ] as const)('a legacy row duplicated by a modern row offers no action either row disputes (%s)', async (_name, rows) => {
    serveAll([...rows])
    const index = await loadCapabilities()
    expect(index?.get('dast')?.operations).toBeDefined()
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
    expect(operationOffered(index, 'dast', 'verification')).toBe(false)
    expect(historyVisible(index, 'dast')).toBe(true)
  })

  it.each([
    ['enabled first', [base, { ...base, enabled: false }]],
    ['disabled first', [{ ...base, enabled: false }, base]],
  ] as const)('duplicate legacy rows that disagree on enabled offer nothing and read as disabled (%s)', async (_name, rows) => {
    serveAll([...rows])
    const index = await loadCapabilities()
    expect(index?.get('dast')?.enabled).toBe(false)
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
  })

  const ready = { state: 'available', source: 'this_process', reason: 'Observed wired.', observed_at: '2026-12-15T09:00:00Z', observed_age_seconds: 3 }
  const notReady = { state: 'unavailable', source: 'this_process', reason: 'Observed not wired.', observed_at: '2026-12-15T09:00:00Z', observed_age_seconds: 3 }
  it.each([
    ['ready first', [{ ...base, readiness: ready }, { ...base, readiness: notReady }]],
    ['not ready first', [{ ...base, readiness: notReady }, { ...base, readiness: ready }]],
    ['readiness omitted first', [base, { ...base, readiness: ready }]],
  ] as const)('duplicate rows that disagree on readiness confirm nothing (%s)', async (_name, rows) => {
    serveAll([...rows])
    const index = await loadCapabilities()
    expect(index?.get('dast')?.readiness?.state).toBe('unknown')
    expect(capabilityActionable(index, 'dast')).toBe(false)
  })

  it('reads an available row that carries a reason as unknown and explains it', async () => {
    serve({ ...base, operations: [{ key: 'execution', state: 'available', reason: 'dispatch_only' }] })
    const index = await loadCapabilities()
    expect(historyVisible(index, 'dast')).toBe(true)
    expect(capabilityOperation(index, 'dast', 'execution')).toEqual({ key: 'execution', state: 'unknown', reason: 'inconsistent_report' })
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
    expect(operationHint(capabilityOperation(index, 'dast', 'execution'), 'Starting a DAST scan')).toBe(
      'Starting a DAST scan is not available here: the server reported it as available together with a reason it is not, so its state is unknown.',
    )
  })

  it.each([
    ['an empty reason', ''],
    ['a null reason', null],
    ['an unrecognised reason', 'something_new'],
  ] as const)('reads an available row with %s as unknown', async (_name, reason) => {
    serve({ ...base, operations: [{ key: 'verification', state: 'available', reason }] })
    const index = await loadCapabilities()
    expect(capabilityOperation(index, 'dast', 'verification')).toEqual({ key: 'verification', state: 'unknown', reason: 'inconsistent_report' })
    expect(operationOffered(index, 'dast', 'verification')).toBe(false)
  })

  it('keeps unrelated operations when one row contradicts itself', async () => {
    serve({
      ...base,
      operations: [
        { key: 'history', state: 'available' },
        { key: 'verification', state: 'available' },
        { key: 'execution', state: 'available', reason: 'dispatch_only' },
      ],
    })
    const index = await loadCapabilities()
    expect(historyVisible(index, 'dast')).toBe(true)
    expect(operationOffered(index, 'dast', 'verification')).toBe(true)
    expect(operationHint(capabilityOperation(index, 'dast', 'verification'), 'Verifying')).toBe('')
    expect(operationOffered(index, 'dast', 'execution')).toBe(false)
  })

  it('keeps an available row without a reason offered', async () => {
    serve({ ...base, operations: [{ key: 'execution', state: 'available' }] })
    const index = await loadCapabilities()
    expect(capabilityOperation(index, 'dast', 'execution')).toEqual({ key: 'execution', state: 'available', reason: '' })
    expect(operationOffered(index, 'dast', 'execution')).toBe(true)
    expect(operationHint(capabilityOperation(index, 'dast', 'execution'), 'Starting a DAST scan')).toBe('')
  })

  it('reads a history row that contradicts itself as unknown and keeps history readable', async () => {
    serve({ ...base, operations: [{ key: 'history', state: 'available', reason: 'judgments_disabled' }] })
    const index = await loadCapabilities()
    expect(capabilityOperation(index, 'dast', 'history')).toEqual({ key: 'history', state: 'unknown', reason: 'inconsistent_report' })
    expect(historyVisible(index, 'dast')).toBe(true)
  })

  it('collapses identical duplicate capability rows without changing their answer', async () => {
    serveAll([FIXTURES.full, FIXTURES.full])
    const index = await loadCapabilities()
    expect(operationOffered(index, 'dast', 'execution')).toBe(true)
    expect(operationOffered(index, 'dast', 'verification')).toBe(true)
  })
})
