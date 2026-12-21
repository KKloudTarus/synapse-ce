import { beforeEach, describe, expect, it, vi } from 'vitest'
import { req } from './client'
import { blueteamApi } from './blueteam'
import { ApiError } from './errors'

vi.mock('./client', () => ({ req: vi.fn() }))

describe('governed response API', () => {
  beforeEach(() => vi.resetAllMocks())

  it('retains a consumed approval state from the response ledger', async () => {
    vi.mocked(req).mockResolvedValue({ responses: [{ id: 'r', approval_state: 'consumed' }] })
    expect(await blueteamApi.listResponses()).toMatchObject([{ id: 'r', approvalState: 'consumed' }])
  })

  it('retains the durable target binding and serializes apply, decision and reversal', async () => {
    const target = `pe_${'a'.repeat(32)}`
    const fingerprint = { kind: 'process', process_asset_id: 'asset-1', process_entity_id: target }
    vi.mocked(req).mockResolvedValue({ id: 'r', kind: 'stop_process', target, state: 'applied', target_kind: 'process', fingerprint, submitted_by: 'alice', reversal_requested_by: 'bob', approval_state: 'approved' })
    const body = { kind: 'stop_process' as const, target, target_kind: 'process', fingerprint }
    const { record } = await blueteamApi.applyResponse('eng-1', body)
    expect(req).toHaveBeenLastCalledWith('/blueteam/engagements/eng-1/response/apply', { method: 'POST', body: JSON.stringify(body) })
    expect(record).toMatchObject({ targetKind: 'process', fingerprint, submittedBy: 'alice', reversalRequestedBy: 'bob', approvalState: 'approved' })
    await blueteamApi.decideResponse('r', { approve: false, reason: 'no' })
    expect(req).toHaveBeenLastCalledWith('/blueteam/response/r/decide', { method: 'POST', body: JSON.stringify({ approve: false, reason: 'no' }) })
    await blueteamApi.revertResponse('r', { target, target_kind: 'process', fingerprint })
    expect(req).toHaveBeenLastCalledWith('/blueteam/response/r/revert', { method: 'POST', body: JSON.stringify({ target, target_kind: 'process', fingerprint }) })
  })

  it('returns the partial halt body from a 500 so durable response dispatch stays visible', async () => {
    vi.mocked(req).mockRejectedValue(new ApiError(500, 'HTTP 500', {
      halted: false, within_bound: true, duration_ms: 12,
      response_halt: { dispatch_halt: 'confirmed', generation: 2, halted: 1, pending_verification: [{ action_id: 'prior', reversal: false, state: 'verifying' }], verification_known: true, failures: 0 },
    }))
    const r = await blueteamApi.haltOffensive('stop')
    expect(r.halted).toBe(false)
    expect(r.responseHalt).toEqual({
      dispatchHalt: 'confirmed', generation: 2, halted: 1, verificationKnown: true, failures: 0,
      pendingVerification: [{ actionId: 'prior', reversal: false, state: 'verifying' }],
    })
  })

  it('rethrows a halt failure that carries no halt result', async () => {
    vi.mocked(req).mockRejectedValue(new ApiError(500, 'internal', { error: 'internal' }))
    await expect(blueteamApi.haltOffensive('stop')).rejects.toThrow('internal')
  })

  it.each([
    ['an unexpected dispatch value', { dispatch_halt: 'halted' }],
    ['a missing dispatch value', {}],
  ])('reads %s as unknown, never confirmed or absent', async (_name, body) => {
    vi.mocked(req).mockResolvedValue(body)
    expect((await blueteamApi.responseHaltStatus())?.dispatchHalt).toBe('unknown')
  })

  it('passes the cancellation signal to a filtered ledger read', async () => {
    const { signal } = new AbortController()
    vi.mocked(req).mockResolvedValueOnce({ responses: [] })
    await blueteamApi.listResponses('pending', signal)
    expect(req).toHaveBeenLastCalledWith('/blueteam/response?state=pending', { signal })
  })

  it('passes the cancellation signal to the status read', async () => {
    const { signal } = new AbortController()
    vi.mocked(req).mockResolvedValueOnce({})
    await blueteamApi.responseHaltStatus(signal)
    expect(req).toHaveBeenLastCalledWith('/blueteam/response/halt', { signal })
  })

  it('reads the halt status back, keeping a 503 body and treating 404 as not enabled', async () => {
    vi.mocked(req).mockResolvedValueOnce({ dispatch_halt: 'confirmed', generation: 3, pending_verification: [{ action_id: 'prior', reversal: true, state: 'rollback_verifying' }], verification_known: true })
    expect(await blueteamApi.responseHaltStatus()).toEqual({
      dispatchHalt: 'confirmed', generation: 3, verificationKnown: true, error: undefined,
      pendingVerification: [{ actionId: 'prior', reversal: true, state: 'rollback_verifying' }],
    })
    expect(req).toHaveBeenLastCalledWith('/blueteam/response/halt', { signal: undefined })
    vi.mocked(req).mockRejectedValueOnce(new ApiError(503, 'unavailable', { dispatch_halt: 'unknown', generation: 0, pending_verification: [], verification_known: false, error: 'response halt status could not be read completely' }))
    expect(await blueteamApi.responseHaltStatus()).toMatchObject({ dispatchHalt: 'unknown', verificationKnown: false, error: 'response halt status could not be read completely' })
    vi.mocked(req).mockRejectedValueOnce(new ApiError(404, 'not found'))
    expect(await blueteamApi.responseHaltStatus()).toBeNull()
  })
})
