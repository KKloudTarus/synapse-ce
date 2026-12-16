import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, type ResponseRecord } from '../../lib/api'
import { ResponseOps } from './ResponseOps'

vi.mock('../../lib/api', () => ({
  api: {
    listResponses: vi.fn(),
    listEngagements: vi.fn().mockResolvedValue([]),
    planResponse: vi.fn(),
    applyResponse: vi.fn(),
    revertResponse: vi.fn(),
    decideResponse: vi.fn(),
    haltOffensive: vi.fn(),
    responseHaltStatus: vi.fn(),
  },
  ApiError: class ApiError extends Error {
    constructor(public status: number, message: string) {
      super(message)
    }
  },
}))

describe('ResponseOps', () => {
  beforeEach(() => { vi.resetAllMocks(); vi.mocked(api.listEngagements).mockResolvedValue([]); vi.mocked(api.responseHaltStatus).mockResolvedValue(null); Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: vi.fn() }) })

  it('renders governed responses, the verification notice, and the kill switch', async () => {
    vi.mocked(api.listResponses).mockResolvedValue([
      { id: 'resp-1', kind: 'isolate_host', target: 'host-web-01', state: 'applied', approver: 'alice', verification: 'succeeded' },
    ] as never)
    vi.mocked(api.listEngagements).mockResolvedValue([] as never)
    render(<ResponseOps />)
    expect(await screen.findByText('isolate host')).toBeInTheDocument()
    expect(screen.getByText('host-web-01')).toBeInTheDocument()
    expect(screen.getByText(/Check verification/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Halt offensive work/ })).toBeInTheDocument()
  })

  it.each(['succeeded', 'timeout'])('refreshes pending verification to %s and stops polling', async (result) => {
    let verification = 'pending'
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'applied' ? [{ id: 'r', kind: 'isolate_host', target: 'host', state: 'applied', verification }] : [])
    vi.useFakeTimers()
    await act(async () => { render(<ResponseOps />) })
    expect(screen.getByText('host')).toBeInTheDocument()
    verification = result
    await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
    expect(screen.getByText(result)).toBeInTheDocument()
    const count = vi.mocked(api.listResponses).mock.calls.length
    await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
    expect(api.listResponses).toHaveBeenCalledTimes(count)
    vi.useRealTimers()
  })

  it.each([false, true])('keeps polling through approval and execution handoffs (reversal=%s)', async (reversal) => {
    let phase = 0
    vi.mocked(api.listResponses).mockImplementation(async (state) => {
      const currentState = phase === 5 ? (reversal ? 'reverted' : 'applied') : (reversal || phase >= 3 ? 'applied' : 'pending')
      return state === currentState ? [{
        id: 'handoff', kind: 'stop_process', target: 'process', state: currentState,
        approvalState: phase === 0 ? 'pending' : phase === 1 ? 'approved' : 'consumed',
        reversalRequestedBy: reversal ? 'alice' : undefined,
        verification: phase === 5 ? 'succeeded' : phase === 4 ? 'pending' : reversal ? 'succeeded' : undefined,
      }] : []
    })
    vi.useFakeTimers()
    try {
      await act(async () => { render(<ResponseOps />) })
      for (phase = 1; phase <= 4; phase++) {
        const count = vi.mocked(api.listResponses).mock.calls.length
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(vi.mocked(api.listResponses).mock.calls.length).toBeGreaterThan(count)
      }
      expect(screen.getByRole('cell', { name: 'pending' })).toBeInTheDocument()
      await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
      expect(screen.getByText('succeeded')).toBeInTheDocument()
      const count = vi.mocked(api.listResponses).mock.calls.length
      await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
      expect(api.listResponses).toHaveBeenCalledTimes(count)
    } finally { vi.useRealTimers() }
  })

  it('shows an external approval and eventual reversal without reloading', async () => {
    let phase = 0
    vi.mocked(api.listResponses).mockImplementation(async (state) => {
      if (phase === 0 && state === 'applied') return [{ id: 'r', kind: 'stop_process', target: 'host', state: 'applied', approvalState: 'pending', reversalRequestedBy: 'alice' }]
      if (phase === 1 && state === 'applied') return [{ id: 'r', kind: 'stop_process', target: 'host', state: 'applied', approvalState: 'approved', reversalRequestedBy: 'alice', verification: 'pending' }]
      if (phase === 2 && state === 'reverted') return [{ id: 'r', kind: 'stop_process', target: 'host', state: 'reverted', approvalState: 'consumed', reversalRequestedBy: 'alice', verification: 'succeeded' }]
      return []
    })
    vi.useFakeTimers()
    await act(async () => { render(<ResponseOps />) })
    expect(screen.getByRole('button', { name: 'Approve' })).toBeInTheDocument()
    phase = 1
    await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
    expect(screen.getByText('Reversal approval: approved')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    phase = 2
    await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
    expect(screen.getByText('Reversal approval: consumed')).toBeInTheDocument()
    expect(screen.getByText('succeeded')).toBeInTheDocument()
    vi.useRealTimers()
  })

  it('ignores older refresh results and stops polling on unmount', async () => {
    let resolveOld!: (value: never[]) => void
    vi.mocked(api.listResponses).mockResolvedValue([])
    const { unmount } = render(<ResponseOps />)
    await screen.findByText('No response actions')
    vi.mocked(api.listResponses).mockImplementationOnce(() => new Promise((resolve) => { resolveOld = resolve }))
    fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'applied' ? [{ id: 'new', kind: 'isolate_host', target: 'new host', state: 'applied', verification: 'pending' }] : [])
    fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
    expect(await screen.findByText('new host')).toBeInTheDocument()
    await act(async () => resolveOld([{ id: 'old', kind: 'isolate_host', target: 'old host', state: 'pending' }] as never[]))
    expect(screen.queryByText('old host')).not.toBeInTheDocument()
    const clearTimer = vi.spyOn(window, 'clearTimeout')
    unmount()
    expect(clearTimer).toHaveBeenCalled()
    clearTimer.mockRestore()
  })

  it('retries a failed refresh and shows consumed approval as nonactionable', async () => {
    vi.mocked(api.listResponses).mockRejectedValueOnce(new Error('Ledger unavailable')).mockResolvedValue([])
    render(<ResponseOps />)
    expect(await screen.findByText('Ledger unavailable')).toBeInTheDocument()
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'pending' ? [{ id: 'r', kind: 'stop_process', target: 'process', state: 'pending', approvalState: 'consumed' }] : [])
    fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
    expect(await screen.findByText('Approval: consumed')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    expect(screen.queryByText('Ledger unavailable')).not.toBeInTheDocument()
  })

  it('says so when governed response is not enabled', async () => {
    vi.mocked(api.listResponses).mockResolvedValue(null as never)
    vi.mocked(api.listEngagements).mockResolvedValue([] as never)
    render(<ResponseOps />)
    expect(await screen.findByText('Governed response is not enabled on this deployment')).toBeInTheDocument()
  })

  it('plans and applies the exact process and asset binding', async () => {
    const processId = `pe_${'a'.repeat(32)}`
    vi.mocked(api.listResponses).mockResolvedValue([])
    vi.mocked(api.listEngagements).mockResolvedValue([{ id: 'eng-1', name: 'Test' }] as never)
    vi.mocked(api.planResponse).mockResolvedValue({ kind: 'stop_process', target: processId, steps: [] })
    vi.mocked(api.applyResponse).mockResolvedValue({ record: { id: 'r', kind: 'stop_process', target: processId, state: 'pending' }, pending: true })
    render(<ResponseOps />)
    await screen.findByRole('combobox', { name: 'Response action' })
    fireEvent.click(screen.getByRole('combobox', { name: 'Response action' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Stop process' }))
    fireEvent.change(screen.getByLabelText('Process entity ID'), { target: { value: processId } })
    fireEvent.change(screen.getByLabelText('Process asset ID'), { target: { value: 'asset-1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Plan (dry run)' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Apply through the gate' }))
    const body = { kind: 'stop_process', target: processId, target_kind: 'process', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } }
    await waitFor(() => expect(api.applyResponse).toHaveBeenCalledWith('eng-1', body))
    expect(api.planResponse).toHaveBeenCalledWith('eng-1', body)
    expect(await screen.findByText('Recorded, awaiting a second human approval')).toBeInTheDocument()
  })

  it('discards a plan that resolves after its process asset changes', async () => {
    let resolve!: (value: { kind: string; target: string; steps: [] }) => void
    const processId = `pe_${'b'.repeat(32)}`
    vi.mocked(api.listResponses).mockResolvedValue([])
    vi.mocked(api.listEngagements).mockResolvedValue([{ id: 'eng-1', name: 'Test' }] as never)
    vi.mocked(api.planResponse).mockReturnValue(new Promise((done) => { resolve = done }))
    render(<ResponseOps />)
    fireEvent.click(await screen.findByRole('combobox', { name: 'Response action' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Stop process' }))
    fireEvent.change(screen.getByLabelText('Process entity ID'), { target: { value: processId } })
    fireEvent.change(screen.getByLabelText('Process asset ID'), { target: { value: 'asset-1' } })
    await waitFor(() => expect(screen.getByRole('button', { name: 'Plan (dry run)' })).toBeEnabled())
    fireEvent.click(screen.getByRole('button', { name: 'Plan (dry run)' }))
    fireEvent.change(screen.getByLabelText('Process asset ID'), { target: { value: 'asset-2' } })
    await act(async () => resolve({ kind: 'stop_process', target: processId, steps: [] }))
    expect(screen.queryByRole('button', { name: 'Apply through the gate' })).not.toBeInTheDocument()
    expect(api.applyResponse).not.toHaveBeenCalled()
  })

  it('shows binding to reviewers and records an explicit denial', async () => {
    const processId = `pe_${'c'.repeat(32)}`
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'pending' ? [{ id: 'r-1', kind: 'stop_process', target: processId, state: 'pending', approvalState: 'pending', submittedBy: 'alice', targetKind: 'process', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } }] : [])
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.decideResponse).mockResolvedValue({ id: 'r-1', kind: 'stop_process', target: processId, state: 'cancelled' })
    render(<ResponseOps />)
    expect(await screen.findByText('Asset: asset-1')).toBeInTheDocument()
    expect(screen.getByText('Scope: process')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Decision reason for r-1'), { target: { value: 'Not approved' } })
    fireEvent.click(screen.getByRole('button', { name: 'Deny' }))
    await waitFor(() => expect(api.decideResponse).toHaveBeenCalledWith('r-1', { approve: false, reason: 'Not approved' }))
  })

  it('reloads the ledger after an apply conflict so a stored cancellation appears without resubmitting', async () => {
    const processId = `pe_${'e'.repeat(32)}`
    let stored: ResponseRecord[] = []
    vi.mocked(api.listResponses).mockImplementation(async (s) => stored.filter((r) => r.state === s))
    vi.mocked(api.listEngagements).mockResolvedValue([{ id: 'eng-1', name: 'Test' }] as never)
    vi.mocked(api.planResponse).mockResolvedValue({ kind: 'stop_process', target: processId, steps: [] })
    const { ApiError } = await import('../../lib/api')
    const halted = 'this request did not dispatch response r-9 because tenant response dispatch is halted; no execution attempt is journaled for it and it is cancelled'
    vi.mocked(api.applyResponse).mockImplementation(async () => {
      stored = [{ id: 'r-9', kind: 'stop_process', target: processId, state: 'cancelled', approvalState: 'approved', submittedBy: 'alice', targetKind: 'process', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } }]
      throw new ApiError(409, halted)
    })
    render(<ResponseOps />)
    await screen.findByRole('combobox', { name: 'Response action' })
    // The page opens with no stored rows, so nothing is outstanding and polling stays off.
    await waitFor(() => expect(api.listResponses).toHaveBeenCalledTimes(5))
    fireEvent.click(screen.getByRole('combobox', { name: 'Response action' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Stop process' }))
    fireEvent.change(screen.getByLabelText('Process entity ID'), { target: { value: processId } })
    fireEvent.change(screen.getByLabelText('Process asset ID'), { target: { value: 'asset-1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Plan (dry run)' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Apply through the gate' }))
    expect(await screen.findByText(halted)).toBeInTheDocument()
    await waitFor(() => expect(api.listResponses).toHaveBeenCalledTimes(10))
    await waitFor(() => expect(screen.getByText('cancelled', { selector: 'td' })).toBeInTheDocument())
    expect(api.applyResponse).toHaveBeenCalledTimes(1)
    expect(screen.getByText(halted)).toBeInTheDocument()
  })

  it('keeps a halt conflict visible and reloads the action into its cancelled state', async () => {
    const processId = `pe_${'d'.repeat(32)}`
    let state: 'pending' | 'cancelled' = 'pending'
    const record = (): ResponseRecord => ({ id: 'r-3', kind: 'stop_process', target: processId, state, approvalState: state === 'pending' ? 'pending' : 'approved', submittedBy: 'alice', targetKind: 'process', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } })
    vi.mocked(api.listResponses).mockImplementation(async (s) => s === state ? [record()] : [])
    const { ApiError } = await import('../../lib/api')
    const halted = 'this request did not dispatch response r-3 because tenant response dispatch is halted; no execution attempt is journaled for it and it is cancelled'
    vi.mocked(api.decideResponse).mockImplementation(async () => { state = 'cancelled'; throw new ApiError(409, halted) })
    render(<ResponseOps />)
    fireEvent.click(await screen.findByRole('button', { name: 'Approve' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(halted)
    await waitFor(() => expect(screen.getByText('cancelled', { selector: 'td' })).toBeInTheDocument())
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent(halted)
  })

  /**
   * Holds every list read issued while `held` is true until the test releases or fails them.
   * `rows` receives the state filter as `listResponses` does: `undefined` for an unfiltered read.
   */
  function holdReads(rows: (state: string | undefined) => ResponseRecord[]) {
    let held = false
    let release: () => void = () => {}
    let fail: (e: Error) => void = () => {}
    let gate: Promise<void> = Promise.resolve()
    vi.mocked(api.listResponses).mockImplementation(async (s) => {
      if (held) await gate
      return rows(s)
    })
    return {
      hold() {
        held = true
        gate = new Promise<void>((resolve, reject) => { release = resolve; fail = reject })
      },
      release: () => act(async () => { held = false; release() }),
      fail: (e: Error) => act(async () => { held = false; fail(e) }),
    }
  }

  it('keeps a conflicted record nonactionable through a pending and a failed refresh, then recovers', async () => {
    const processId = `pe_${'a'.repeat(32)}`
    const record: ResponseRecord = { id: 'r-5', kind: 'stop_process', target: processId, state: 'pending', approvalState: 'pending', submittedBy: 'alice', targetKind: 'process', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } }
    const reads = holdReads((s) => s === undefined || s === 'pending' ? [record] : [])
    const { ApiError } = await import('../../lib/api')
    const halted = 'this request did not dispatch response r-5 because tenant response dispatch is halted'
    vi.mocked(api.decideResponse).mockRejectedValue(new ApiError(409, halted))
    render(<ResponseOps />)
    const approve = await screen.findByRole('button', { name: 'Approve' })

    reads.hold()
    fireEvent.click(approve)
    expect(await screen.findByText(halted)).toBeInTheDocument()
    // Pending refresh: the old row stays on screen without its controls.
    await waitFor(() => expect(vi.mocked(api.listResponses).mock.calls.length).toBeGreaterThanOrEqual(10))
    expect(screen.getByText(/Confirming the current state/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Deny' })).not.toBeInTheDocument()

    // Failed refresh: the retained row still offers nothing and says how to retry.
    await reads.fail(new Error('Ledger unavailable'))
    expect(await screen.findByText('Ledger unavailable')).toBeInTheDocument()
    expect(screen.getByText(/Current state could not be read/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()

    // Recovery: a read that completes after the conflict confirms the state and restores the controls.
    fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
    expect(await screen.findByRole('button', { name: 'Approve' })).toBeInTheDocument()
    expect(screen.queryByText(/Confirming the current state/)).not.toBeInTheDocument()
    expect(screen.queryByText(/Current state could not be read/)).not.toBeInTheDocument()
    expect(screen.getByText(halted)).toBeInTheDocument()
    expect(api.decideResponse).toHaveBeenCalledTimes(1)
  })

  it('keeps a decided record nonactionable until the refresh after the decision completes', async () => {
    const processId = `pe_${'b'.repeat(32)}`
    let approvalState: 'pending' | 'approved' = 'pending'
    const record = (): ResponseRecord => ({ id: 'r-6', kind: 'stop_process', target: processId, state: 'pending', approvalState, submittedBy: 'alice', targetKind: 'process', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } })
    const reads = holdReads((s) => s === undefined || s === 'pending' ? [record()] : [])
    vi.mocked(api.decideResponse).mockImplementation(async () => { approvalState = 'approved'; return record() })
    render(<ResponseOps />)
    const approve = await screen.findByRole('button', { name: 'Approve' })

    reads.hold()
    fireEvent.click(approve)
    expect(await screen.findByText(/Confirming the current state/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()

    await reads.release()
    expect(await screen.findByText('Approval: approved')).toBeInTheDocument()
    expect(screen.queryByText(/Confirming the current state/)).not.toBeInTheDocument()
    expect(api.decideResponse).toHaveBeenCalledTimes(1)
  })

  it('clears a conflict explanation once a later action on that record succeeds', async () => {
    const processId = `pe_${'c'.repeat(32)}`
    const fingerprint = { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId }
    let state: 'applied' | 'reverted' = 'applied'
    const record = (): ResponseRecord => ({ id: 'r-4', kind: 'stop_process', target: processId, state, approvalState: 'approved', targetKind: 'process', fingerprint })
    vi.mocked(api.listResponses).mockImplementation(async (s) => s === state ? [record()] : [])
    vi.mocked(api.listEngagements).mockResolvedValue([])
    const { ApiError } = await import('../../lib/api')
    const blocked = 'Reversal blocked by halt'
    vi.mocked(api.revertResponse)
      .mockImplementationOnce(async () => { throw new ApiError(409, blocked) })
      .mockImplementationOnce(async () => { state = 'reverted'; return record() })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    render(<ResponseOps />)

    fireEvent.click(await screen.findByRole('button', { name: 'Revert' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(blocked)
    // Each load reads five state lists; the 409 triggers a second load, which must keep the note.
    await waitFor(() => expect(vi.mocked(api.listResponses).mock.calls.length).toBeGreaterThanOrEqual(10))
    expect(screen.getByRole('alert')).toHaveTextContent(blocked)

    fireEvent.click(await screen.findByRole('button', { name: 'Revert' }))
    await waitFor(() => expect(screen.getByText('reverted', { selector: 'td' })).toBeInTheDocument())
    expect(screen.queryByText(blocked)).not.toBeInTheDocument()
    expect(api.revertResponse).toHaveBeenCalledTimes(2)
    vi.restoreAllMocks()
  })

  it('allows a reviewer to resume a requested reversal and surfaces a refused decision', async () => {
    const processId = `pe_${'e'.repeat(32)}`
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'applied' ? [{ id: 'r-2', kind: 'stop_process', target: processId, state: 'applied', targetKind: 'process', approvalState: 'pending', reversalRequestedBy: 'alice', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } }] : [])
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.decideResponse).mockRejectedValue(new Error('A distinct reviewer is required'))
    render(<ResponseOps />)
    expect(await screen.findByText('Reversal requested by alice')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('A distinct reviewer is required')
    expect(api.decideResponse).toHaveBeenCalledWith('r-2', { approve: true, reason: '' })
    expect(api.revertResponse).not.toHaveBeenCalled()
  })

  it('hides reversal decisions after denial and reload while retaining the requester', async () => {
    const processId = `pe_${'f'.repeat(32)}`
    let approvalState: 'pending' | 'denied' = 'pending'
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'applied' ? [{ id: 'reversal', kind: 'stop_process', target: processId, state: 'applied', targetKind: 'process', approvalState, reversalRequestedBy: 'alice', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } }] : [])
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.decideResponse).mockImplementation(async () => { approvalState = 'denied'; return { id: 'reversal', kind: 'stop_process', target: processId, state: 'applied' } })
    render(<ResponseOps />)
    fireEvent.click(await screen.findByRole('button', { name: 'Deny' }))
    expect(await screen.findByText('Reversal approval: denied')).toBeInTheDocument()
    expect(screen.getByText('Reversal requested by alice')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Deny' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Revert' })).not.toBeInTheDocument()
  })

  it('does not ask for another decision after reversal approval while verification is pending', async () => {
    const processId = `pe_${'1'.repeat(32)}`
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'applied' ? [{ id: 'reversal', kind: 'stop_process', target: processId, state: 'applied', targetKind: 'process', approvalState: 'approved', reversalRequestedBy: 'alice', verification: 'pending', fingerprint: { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId } }] : [])
    vi.mocked(api.listEngagements).mockResolvedValue([])
    render(<ResponseOps />)
    expect(await screen.findByText('Reversal approval: approved')).toBeInTheDocument()
    expect(screen.getByText('Reversal requested by alice')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Deny' })).not.toBeInTheDocument()
  })

  it('does not guess that an unavailable approval state is pending', async () => {
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'pending' ? [{ id: 'r', kind: 'stop_process', target: `pe_${'2'.repeat(32)}`, state: 'pending' }] : [])
    vi.mocked(api.listEngagements).mockResolvedValue([])
    render(<ResponseOps />)
    expect(await screen.findByText('Approval: unavailable')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Deny' })).not.toBeInTheDocument()
  })

  it('does not offer a plan for a malformed process ID', async () => {
    vi.mocked(api.listResponses).mockResolvedValue([])
    vi.mocked(api.listEngagements).mockResolvedValue([{ id: 'eng-1', name: 'Test' }] as never)
    render(<ResponseOps />)
    fireEvent.click(await screen.findByRole('combobox', { name: 'Response action' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Stop process' }))
    fireEvent.change(screen.getByLabelText('Process entity ID'), { target: { value: `pe_${'A'.repeat(32)}` } })
    fireEvent.change(screen.getByLabelText('Process asset ID'), { target: { value: 'asset-1' } })
    expect(screen.getByRole('button', { name: 'Plan (dry run)' })).toBeDisabled()
    expect(api.planResponse).not.toHaveBeenCalled()
  })

  it('refuses reversal without the persisted binding and sends it when present', async () => {
    const processId = `pe_${'d'.repeat(32)}`
    const fingerprint = { kind: 'process', process_asset_id: 'asset-1', process_entity_id: processId }
    vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'applied' ? [
      { id: 'missing', kind: 'stop_process', target: processId, state: 'applied' },
      { id: 'bound', kind: 'stop_process', target: processId, state: 'applied', targetKind: 'process', fingerprint },
    ] : [])
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.revertResponse).mockResolvedValue({ id: 'bound', kind: 'stop_process', target: processId, state: 'applied' })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    render(<ResponseOps />)
    expect(await screen.findByText('Target binding unavailable; cannot revert.')).toBeInTheDocument()
    const buttons = screen.getAllByRole('button', { name: 'Revert' })
    expect(buttons[0]).toBeDisabled()
    fireEvent.click(buttons[1]!)
    await waitFor(() => expect(api.revertResponse).toHaveBeenCalledWith('bound', { target: processId, target_kind: 'process', fingerprint }))
    vi.restoreAllMocks()
  })

  describe('response halt state', () => {
    const pending = [{ actionId: 'prior', reversal: false, state: 'verifying' }]

    it('shows a stored confirmed halt beside the commands awaiting verification', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValue({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/1 command awaits verification/)).toBeInTheDocument()
    })

    it('distinguishes an unknown fence from a confirmed halt and from no halt', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValue({ dispatchHalt: 'unknown', generation: 0, pendingVerification: [], verificationKnown: false })
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halt state unknown')).toBeInTheDocument()
      expect(screen.queryByText(/Response dispatch halted/)).not.toBeInTheDocument()
    })

    it('shows commands awaiting verification even when no halt is stored', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValue({
        dispatchHalt: 'absent', generation: 0, verificationKnown: true,
        pendingVerification: [...pending, { actionId: 'undo', reversal: true, state: 'rollback_verifying' }],
      })
      render(<ResponseOps />)
      expect(await screen.findByText(/2 commands await verification/)).toBeInTheDocument()
      expect(screen.getByText('Response dispatch not halted')).toBeInTheDocument()
      expect(screen.queryByText(/Response dispatch halted/)).not.toBeInTheDocument()
      const summary = screen.getByText('Verification details')
      expect(screen.getByText(/prior · Apply · verifying/)).not.toBeVisible()
      fireEvent.click(summary)
      expect(screen.getByText(/prior · Apply · verifying/)).toBeVisible()
      expect(screen.getByText(/undo · Reversal · rollback_verifying/)).toBeVisible()
      expect(screen.queryByText(/before the halt/i)).not.toBeInTheDocument()
    })

    it('shows nothing about response dispatch when no halt or pending verification is stored', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValue({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true })
      render(<ResponseOps />)
      await waitFor(() => expect(api.responseHaltStatus).toHaveBeenCalled())
      await waitFor(() => expect(screen.queryByText(/Reading response halt state/)).not.toBeInTheDocument())
      expect(screen.queryByText(/Response dispatch/)).not.toBeInTheDocument()
    })

    it('shows the loading and error states of the readback', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      let fail: (e: Error) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValue(new Promise((_, reject) => { fail = reject }))
      render(<ResponseOps />)
      expect(await screen.findByText(/Reading response halt state/)).toBeInTheDocument()
      await act(async () => { fail(new Error('forbidden')) })
      expect(await screen.findByText('Response halt state unavailable: forbidden')).toBeInTheDocument()
    })

    it('reports an incomplete verification read even when no halt is stored', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValue({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: false })
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch not halted')).toBeInTheDocument()
      expect(screen.getByText(/verification state could not be read/)).toBeInTheDocument()
      expect(screen.queryByText(/Response dispatch halted/)).not.toBeInTheDocument()
    })

    it('keeps the independently read status when a halt request is denied', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValue({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
      const { ApiError } = await import('../../lib/api')
      vi.mocked(api.haltOffensive).mockRejectedValue(new ApiError(403, 'Forbidden'))
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))
      expect(await screen.findByText(/Forbidden/)).toBeInTheDocument()
      expect(api.responseHaltStatus).toHaveBeenCalledTimes(1)
      expect(screen.getByText('Response dispatch halted (generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/1 command awaits verification/)).toBeInTheDocument()
      expect(screen.queryByText(/Response halt state unavailable/)).not.toBeInTheDocument()
    })

    it.each(['empty', 'newly terminal'])('polls until verification clears when the ledger is %s', async (ledger) => {
      vi.useFakeTimers()
      try {
        let terminal = false
        vi.mocked(api.listResponses).mockImplementation(async (state) => ledger !== 'empty' && state === 'applied'
          ? [{ id: 'finished', kind: 'isolate_host', target: 'host', state: 'applied', verification: terminal ? 'succeeded' : 'pending' }]
          : [])
        const status = { dispatchHalt: 'absent' as const, generation: 0, pendingVerification: pending, verificationKnown: true }
        vi.mocked(api.responseHaltStatus).mockResolvedValue(status)
        await act(async () => { render(<ResponseOps />) })
        expect(screen.getByText(/1 command awaits verification/)).toBeInTheDocument()
        terminal = true
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(2)
        let finish!: (value: typeof status) => void
        vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
        await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
        await act(async () => { finish({ ...status, pendingVerification: [] }) })
        expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
        await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
        const ledgerReads = ledger === 'empty' ? 5 : 10
        expect(api.listResponses).toHaveBeenCalledTimes(ledgerReads)
        await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' })) })
        expect(api.listResponses).toHaveBeenCalledTimes(ledgerReads + 5)
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(4)
      } finally { vi.useRealTimers() }
    })

    it.each(['confirmed', 'absent', 'unknown'] as const)('polls a partial %s list with pending items through an empty partial read', async (dispatchHalt) => {
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        const status = { dispatchHalt, generation: dispatchHalt === 'confirmed' ? 3 : 0, pendingVerification: pending, verificationKnown: false }
        vi.mocked(api.responseHaltStatus)
          .mockResolvedValueOnce(status)
          .mockResolvedValueOnce({ ...status, pendingVerification: [] })
          .mockResolvedValue({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: [], verificationKnown: true })
        await act(async () => { render(<ResponseOps />) })
        expect(screen.getByText(/at least 1 command awaits verification/i)).toBeVisible()
        expect(screen.getByText(/list may be incomplete/i)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.getByText(/verification state could not be read/)).toBeVisible()
        expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
        fireEvent.click(screen.getByText('Last known verification details (at least 1)'))
        expect(screen.getByText(/prior · Apply · verifying/)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.getByText('Response dispatch halted (generation 3)')).toBeVisible()
        expect(screen.getByText('No commands await verification.')).toHaveAttribute('role', 'status')
        expect(screen.queryByText(/Last known verification|prior · Apply/)).not.toBeInTheDocument()
        expect(screen.queryByText(/verification state could not be read/)).not.toBeInTheDocument()
        await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
      } finally { vi.useRealTimers() }
    })

    it('continues polling known pending work across an empty partial read, then stops on recovery', async () => {
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        const status = { dispatchHalt: 'absent' as const, generation: 0, pendingVerification: [], verificationKnown: true }
        vi.mocked(api.responseHaltStatus)
          .mockResolvedValueOnce({ ...status, pendingVerification: pending })
          .mockResolvedValueOnce({ ...status, verificationKnown: false })
          .mockResolvedValue(status)
        await act(async () => { render(<ResponseOps />) })
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.getByText(/verification state could not be read/)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.queryByText(/Response dispatch/)).not.toBeInTheDocument()
        await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
      } finally { vi.useRealTimers() }
    })

    it('polls new partial pending work even when the last confirmed generation stays visible', async () => {
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        const clear = { dispatchHalt: 'confirmed' as const, generation: 3, pendingVerification: [], verificationKnown: true }
        vi.mocked(api.responseHaltStatus).mockResolvedValueOnce(clear)
          .mockResolvedValueOnce({ ...partial, pendingVerification: pending }).mockResolvedValue(clear)
        await act(async () => { render(<ResponseOps />) })
        await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' })) })
        expect(screen.getByText(/last confirmed generation 3/)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.getByText('Response dispatch halted (generation 3)')).toBeVisible()
        expect(api.listResponses).toHaveBeenCalledTimes(10)
      } finally { vi.useRealTimers() }
    })

    it('does not poll an incomplete empty status without prior pending work', async () => {
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        vi.mocked(api.responseHaltStatus).mockResolvedValue(partial)
        await act(async () => { render(<ResponseOps />) })
        await act(async () => { await vi.advanceTimersByTimeAsync(40000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(1)
      } finally { vi.useRealTimers() }
    })

    it('bounds a stuck status read, refreshes the ledger and ignores the late response', async () => {
      vi.useFakeTimers()
      try {
        let finish!: (value: typeof partial) => void
        let signal: AbortSignal | undefined
        vi.mocked(api.responseHaltStatus).mockImplementationOnce((requestSignal) => {
          signal = requestSignal
          return new Promise((resolve) => { finish = resolve })
        })
        let verification = 'pending'
        vi.mocked(api.listResponses).mockImplementation(async (state) => state === 'applied'
          ? [{ id: 'work', kind: 'isolate_host', target: 'host', state: 'applied', verification }] : [])
        await act(async () => { render(<ResponseOps />) })
        verification = 'succeeded'
        await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
        expect(signal?.aborted).toBe(true)
        expect(screen.getByText(/timed out/i)).toBeVisible()
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(1)
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.getByText('succeeded')).toBeVisible()
        await act(async () => { finish(partial) })
        expect(screen.queryByText(/Response dispatch halt state unknown/)).not.toBeInTheDocument()
      } finally { vi.useRealTimers() }
    })

    it('aborts outstanding ledger and status reads when leaving the current organization', async () => {
      vi.mocked(api.listResponses).mockImplementation(() => new Promise(() => {}))
      vi.mocked(api.responseHaltStatus).mockImplementation(() => new Promise(() => {}))
      const { unmount } = render(<ResponseOps />)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(api.responseHaltStatus).toHaveBeenCalledTimes(2)
      unmount()
      for (const [signal] of vi.mocked(api.responseHaltStatus).mock.calls) expect(signal?.aborted).toBe(true)
      for (const [, signal] of vi.mocked(api.listResponses).mock.calls) expect(signal?.aborted).toBe(true)
    })

    it('retains the last confirmed generation and pending history on a later 404 only for this mount', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
      const { unmount } = render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeVisible()
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(await screen.findByText('Response dispatch halted (last confirmed generation 3)')).toBeVisible()
      expect(screen.getByText(/newest read incomplete.*showing the last confirmed state/)).toBeVisible()
      expect(screen.getByText(/1 command awaits verification/)).toBeVisible()
      unmount()
      await act(async () => { render(<ResponseOps />) })
      expect(screen.queryByText(/Response dispatch|awaits verification/)).not.toBeInTheDocument()
    })

    it('bounds a stalled ledger list so verification polling resumes and late rows stay hidden', async () => {
      vi.useFakeTimers()
      try {
        let finish!: (rows: ResponseRecord[]) => void
        vi.mocked(api.listResponses).mockResolvedValue([]).mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
        const clear = { dispatchHalt: 'confirmed' as const, generation: 3, pendingVerification: [], verificationKnown: true }
        vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ ...clear, pendingVerification: pending }).mockResolvedValue(clear)
        await act(async () => { render(<ResponseOps />) })
        expect(screen.getByText(/1 command awaits verification/)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
        expect(screen.getByText(/ledger.*timed out/i)).toBeVisible()
        for (const [, signal] of vi.mocked(api.listResponses).mock.calls) expect(signal?.aborted).toBe(true)
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(1)
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(2)
        await act(async () => { finish([{ id: 'old', kind: 'isolate_host', target: 'old host', state: 'pending' }]) })
        expect(screen.queryByText('old host')).not.toBeInTheDocument()
        await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' })) })
        expect(screen.getByText('No response actions')).toBeVisible()
        expect(screen.queryByText(/ledger.*timed out/i)).not.toBeInTheDocument()
      } finally { vi.useRealTimers() }
    })

    it.each(['transport failure', 'timeout'])('keeps confirmed details visibly stale after a status %s and recovers', async (failure) => {
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        const clear = { dispatchHalt: 'confirmed' as const, generation: 3, pendingVerification: [], verificationKnown: true }
        const status = vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ ...clear, pendingVerification: pending })
        if (failure === 'timeout') status.mockReturnValueOnce(new Promise(() => {}))
        else status.mockRejectedValueOnce(new Error('offline'))
        status.mockResolvedValue(clear)
        await act(async () => { render(<ResponseOps />) })
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        if (failure === 'timeout') await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
        expect(screen.getByText(/Response halt state unavailable/)).toBeVisible()
        expect(screen.getByText('Response dispatch halted (last confirmed generation 3)')).toBeVisible()
        fireEvent.click(screen.getByText('Verification details'))
        expect(screen.getByText(/prior · Apply · verifying/)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.getByText('Response dispatch halted (generation 3)')).toBeVisible()
        expect(screen.queryByText(/unavailable|awaits verification/)).not.toBeInTheDocument()
      } finally { vi.useRealTimers() }
    })

    it.each([401, 403])('discards pending history on a %s status response even after another incomplete read', async (code) => {
      const { ApiError } = await import('../../lib/api')
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus)
        .mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
        .mockRejectedValueOnce(new ApiError(code, 'denied'))
        .mockResolvedValueOnce(partial)
      render(<ResponseOps />)
      expect(await screen.findByText(/1 command awaits verification/)).toBeVisible()
      const refresh = screen.getByRole('button', { name: 'Refresh responses' })
      fireEvent.click(refresh)
      expect(await screen.findByText(/Response halt state unavailable: denied/)).toBeVisible()
      expect(screen.queryByText('Verification details')).not.toBeInTheDocument()
      await act(async () => { fireEvent.click(refresh) })
      expect(screen.queryByText(/generation 3|prior · Apply/)).not.toBeInTheDocument()
    })

    it.each([
      ['absent', false, true], ['absent', true, true], ['confirmed', false, true], ['confirmed', true, true],
      ['absent', true, false], ['confirmed', true, false],
    ] as const)('orders pending history independently of an incomplete %s read (late=%s, complete=%s)', async (dispatchHalt, late, complete) => {
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        const clear = { dispatchHalt, generation: dispatchHalt === 'confirmed' ? 3 : 0, pendingVerification: [], verificationKnown: true }
        let finish!: (value: Awaited<ReturnType<typeof api.responseHaltStatus>>) => void
        vi.mocked(api.responseHaltStatus)
          .mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
          .mockResolvedValueOnce({ ...clear, verificationKnown: false })
          .mockResolvedValue(clear)
        await act(async () => { render(<ResponseOps />) })
        const resolvePending = () => act(async () => { finish({ ...clear, pendingVerification: pending, verificationKnown: complete }) })
        if (!late) await resolvePending()
        await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' })) })
        if (late) await resolvePending()
        expect(screen.getByText(/verification state could not be read/)).toBeVisible()
        expect(screen.queryByText(/command awaits verification/)).not.toBeInTheDocument()
        fireEvent.click(screen.getByText(complete ? 'Last known verification details (1)' : 'Last known verification details (at least 1)'))
        expect(screen.getByText(/prior · Apply · verifying/)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.queryByText(/Last known verification|prior · Apply/)).not.toBeInTheDocument()
        expect(screen.getByText('No commands await verification.')).toHaveAttribute('role', 'status')
        await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
        expect(api.listResponses).toHaveBeenCalledTimes(10)
      } finally { vi.useRealTimers() }
    })

    it.each(['confirmed', 'absent'] as const)('uses the latest nonempty partial %s observation after an unavailable read', async (dispatchHalt) => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      const first = { dispatchHalt, generation: dispatchHalt === 'confirmed' ? 3 : 0, pendingVerification: pending, verificationKnown: true }
      const latest = { ...first, pendingVerification: [{ ...pending[0]!, actionId: 'latest' }], verificationKnown: false }
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce(first).mockResolvedValueOnce(latest).mockResolvedValueOnce(null)
      render(<ResponseOps />)
      expect(await screen.findByText(/1 command awaits verification/)).toBeVisible()
      const refresh = screen.getByRole('button', { name: 'Refresh responses' })
      await act(async () => { fireEvent.click(refresh) })
      await act(async () => { fireEvent.click(refresh) })
      expect(screen.queryByText(/awaits verification|Response dispatch not halted/)).not.toBeInTheDocument()
      fireEvent.click(screen.getByText('Last known verification details (at least 1)'))
      expect(screen.getByText(/latest · Apply · verifying/)).toBeVisible()
      expect(screen.queryByText(/prior · Apply/)).not.toBeInTheDocument()
    })

    it.each(['404', 'transport failure', 'unknown'])('retains history without asserting an earlier absence after %s', async (failure) => {
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        const clear = { dispatchHalt: 'absent' as const, generation: 0, pendingVerification: [], verificationKnown: true }
        const status = vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ ...clear, pendingVerification: pending })
        if (failure === 'transport failure') status.mockRejectedValueOnce(new Error('offline'))
        else status.mockResolvedValueOnce(failure === '404' ? null : partial)
        status.mockResolvedValue(clear)
        await act(async () => { render(<ResponseOps />) })
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.queryByText('Response dispatch not halted')).not.toBeInTheDocument()
        expect(screen.getByText(/Response dispatch halt state unknown|Response halt state unavailable/)).toBeVisible()
        fireEvent.click(screen.getByText('Last known verification details (1)'))
        expect(screen.getByText(/prior · Apply · verifying/)).toBeVisible()
        await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
        expect(screen.queryByText(/Last known verification|prior · Apply/)).not.toBeInTheDocument()
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
      } finally { vi.useRealTimers() }
    })

    it.each([
      ['complete empty', true], ['new generation', true], ['denied', true],
      ['complete empty', false], ['new generation', false], ['denied', false],
    ] as const)('does not revive older pending history after a %s read (complete=%s)', async (boundary, complete) => {
      const { ApiError } = await import('../../lib/api')
      vi.useFakeTimers()
      try {
        vi.mocked(api.listResponses).mockResolvedValue([])
        const clear = { dispatchHalt: 'confirmed' as const, generation: 3, pendingVerification: [], verificationKnown: true }
        let finish!: (value: Awaited<ReturnType<typeof api.responseHaltStatus>>) => void
        const status = vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
        if (boundary === 'denied') status.mockRejectedValueOnce(new ApiError(403, 'denied'))
        else status.mockResolvedValueOnce(clear)
        status.mockResolvedValueOnce({ ...clear, generation: boundary === 'new generation' ? 4 : 3, verificationKnown: false })
        await act(async () => { render(<ResponseOps />) })
        const refresh = screen.getByRole('button', { name: 'Refresh responses' })
        await act(async () => { fireEvent.click(refresh) })
        await act(async () => { fireEvent.click(refresh) })
        await act(async () => { finish({ ...clear, pendingVerification: pending, verificationKnown: complete }) })
        expect(screen.queryByText(/Last known verification|prior · Apply|awaits verification/)).not.toBeInTheDocument()
        await act(async () => { await vi.advanceTimersByTimeAsync(20000) })
        expect(api.responseHaltStatus).toHaveBeenCalledTimes(3)
      } finally { vi.useRealTimers() }
    })

    it('keeps last known details separate during an incomplete journal read and clears them on recovery', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      const clear = { dispatchHalt: 'confirmed' as const, generation: 3, pendingVerification: [], verificationKnown: true }
      vi.mocked(api.responseHaltStatus)
        .mockResolvedValueOnce({ ...clear, pendingVerification: pending })
        .mockResolvedValueOnce({ ...clear, verificationKnown: false, error: 'journal unavailable' })
        .mockRejectedValueOnce(new Error('offline'))
        .mockResolvedValueOnce(clear)
      render(<ResponseOps />)
      expect(await screen.findByText(/1 command awaits verification/)).toBeVisible()
      const refresh = screen.getByRole('button', { name: 'Refresh responses' })
      await act(async () => { fireEvent.click(refresh) })
      expect(screen.getByText('Response dispatch halted (generation 3)')).toBeVisible()
      expect(screen.getByText(/verification state could not be read/)).toBeVisible()
      expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
      fireEvent.click(screen.getByText('Last known verification details (1)'))
      expect(screen.getByText(/prior · Apply · verifying/)).toBeVisible()
      await act(async () => { fireEvent.click(refresh) })
      expect(screen.getByText('Response dispatch halted (last confirmed generation 3)')).toBeVisible()
      expect(screen.getByText(/prior · Apply · verifying/)).toBeVisible()
      await act(async () => { fireEvent.click(refresh) })
      expect(screen.queryByText(/Last known verification|prior · Apply|could not be read/)).not.toBeInTheDocument()
    })

    it.each(['lost reply', 'unknown outcome'])('refreshes a last confirmed generation after a %s with no outstanding work', async (outcome) => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      const clear = { dispatchHalt: 'confirmed' as const, generation: 3, pendingVerification: [], verificationKnown: true }
      let finish!: (value: typeof clear) => void
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce(clear)
        .mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
      if (outcome === 'lost reply') vi.mocked(api.haltOffensive).mockRejectedValueOnce(new Error('offline'))
      else vi.mocked(api.haltOffensive).mockResolvedValueOnce({
        halted: false, withinBound: true, durationMs: 9, responseHalt: { ...partial, halted: 0, failures: 1 },
      })
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeVisible()
      await act(async () => { fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ })) })
      expect(screen.getByText('Response dispatch halted (last confirmed generation 3)')).toBeVisible()
      expect(api.responseHaltStatus).toHaveBeenCalledTimes(2)
      await act(async () => { finish({ ...clear, generation: 4 }) })
      expect(screen.getByText('Response dispatch halted (generation 4)')).toBeVisible()
      expect(screen.queryByText(/last confirmed/)).not.toBeInTheDocument()
    })

    it('invalidates a prior absence and checks status after a legacy aggregate result', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      let finish!: (value: Awaited<ReturnType<typeof api.responseHaltStatus>>) => void
      vi.mocked(api.responseHaltStatus)
        .mockResolvedValueOnce({ dispatchHalt: 'absent', generation: 0, pendingVerification: pending, verificationKnown: true })
        .mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
      vi.mocked(api.haltOffensive).mockResolvedValueOnce({ halted: true, withinBound: true, durationMs: 8 })
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch not halted')).toBeVisible()
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))
      expect(await screen.findByText('Halted (8 ms)')).toBeVisible()
      expect(screen.queryByText('Response dispatch not halted')).not.toBeInTheDocument()
      expect(screen.getByText('Response dispatch halt state unknown')).toBeVisible()
      expect(api.responseHaltStatus).toHaveBeenCalledTimes(2)
      await act(async () => { finish({ dispatchHalt: 'confirmed', generation: 4, pendingVerification: [], verificationKnown: true }) })
      expect(screen.getByText('Response dispatch halted (generation 4)')).toBeVisible()
    })

    const haltResult = {
      halted: false, withinBound: true, durationMs: 9,
      responseHalt: { dispatchHalt: 'confirmed' as const, generation: 2, halted: 1, pendingVerification: pending, verificationKnown: true, failures: 0 },
    }

    it.each([
      ['resolves as absent', (settle: { resolve: (v: unknown) => void; reject: (e: Error) => void }) => settle.resolve({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true })],
      ['rejects', (settle: { resolve: (v: unknown) => void; reject: (e: Error) => void }) => settle.reject(new Error('journal read failed'))],
    ])('keeps a newer halt confirmation when the older status read %s afterwards', async (_label, finish) => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      const settle = { resolve: (_v: unknown) => {}, reject: (_e: Error) => {} }
      vi.mocked(api.responseHaltStatus).mockReturnValue(new Promise((resolve, reject) => { settle.resolve = resolve as never; settle.reject = reject }) as never)
      vi.mocked(api.haltOffensive).mockResolvedValue(haltResult)
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      expect(await screen.findByText(/Reading response halt state/)).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))
      expect(await screen.findByText('Response dispatch halted (generation 2)')).toBeInTheDocument()

      await act(async () => { finish(settle) })
      expect(screen.getByText('Response dispatch halted (generation 2)')).toBeInTheDocument()
      expect(screen.getByText(/1 command awaits verification/)).toBeInTheDocument()
      expect(screen.queryByText(/Response halt state unavailable/)).not.toBeInTheDocument()
      vi.restoreAllMocks()
    })

    it('applies a status read that settles before the halt result, then the halt result', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValue({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true })
      vi.mocked(api.haltOffensive).mockResolvedValue(haltResult)
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      await waitFor(() => expect(screen.queryByText(/Reading response halt state/)).not.toBeInTheDocument())
      expect(screen.queryByText(/Response dispatch/)).not.toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))
      expect(await screen.findByText('Response dispatch halted (generation 2)')).toBeInTheDocument()
      vi.restoreAllMocks()
    })

    it('reads the halt state again on refresh and drops an older read that settles last', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
      render(<ResponseOps />)
      expect(await screen.findByText(/1 command awaits verification/)).toBeInTheDocument()

      let resolveOld: (v: unknown) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { resolveOld = resolve }) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: [], verificationKnown: true })
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      await waitFor(() => expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument())
      expect(screen.getByText('Response dispatch halted (generation 3)')).toBeInTheDocument()

      await act(async () => { resolveOld({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true }) })
      expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
    })

    const partial = { dispatchHalt: 'unknown' as const, generation: 0, pendingVerification: [], verificationKnown: false }

    it('keeps the last confirmed generation and reports a newer incomplete read, then clears it on a complete read', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/1 command awaits verification/)).toBeInTheDocument()
      expect(screen.queryByText(/verification state could not be read/)).not.toBeInTheDocument()

      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce(partial)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(await screen.findByText('Response dispatch halted (last confirmed generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/newest read incomplete: verification state could not be read; showing the last confirmed state/)).toBeInTheDocument()
      expect(screen.queryByText('Response dispatch halt state unknown')).not.toBeInTheDocument()

      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: [], verificationKnown: true })
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeInTheDocument()
      expect(screen.queryByText(/verification state could not be read/)).not.toBeInTheDocument()
      expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
    })

    it('reports a newer incomplete read that settles before an older confirmed read', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true })
      render(<ResponseOps />)
      await waitFor(() => expect(screen.queryByText(/Reading response halt state/)).not.toBeInTheDocument())

      let resolveOld: (v: unknown) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { resolveOld = resolve }) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce(partial)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(await screen.findByText('Response dispatch halt state unknown')).toBeInTheDocument()
      expect(screen.queryByText('Response dispatch not halted')).not.toBeInTheDocument()

      await act(async () => { resolveOld({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true }) })
      expect(screen.getByText('Response dispatch halted (last confirmed generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/newest read incomplete: verification state could not be read/)).toBeInTheDocument()
    })

    it('keeps a newer unknown halt result when an older absent read arrives last', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      let resolveOld: (v: unknown) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { resolveOld = resolve }) as never)
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce(partial)
      vi.mocked(api.haltOffensive).mockResolvedValueOnce({
        halted: false, withinBound: true, durationMs: 9,
        responseHalt: { ...partial, halted: 0, failures: 1 },
      })
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      fireEvent.click(await screen.findByRole('button', { name: /Halt offensive work/ }))
      expect(await screen.findByText('Response dispatch halt state unknown')).toBeInTheDocument()
      await act(async () => { resolveOld({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true }) })
      expect(screen.getByText('Response dispatch halt state unknown')).toBeInTheDocument()
      expect(screen.queryByText('Response dispatch not halted')).not.toBeInTheDocument()
    })

    it('ignores an older failed read after a newer incomplete read settles first', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeInTheDocument()

      let rejectOld: (e: Error) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((_resolve, reject) => { rejectOld = reject }) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce(partial)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(await screen.findByText('Response dispatch halted (last confirmed generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/newest read incomplete: verification state could not be read/)).toBeInTheDocument()

      await act(async () => { rejectOld(new Error('old read')) })
      expect(screen.queryByText(/old read/)).not.toBeInTheDocument()
      expect(screen.queryByText(/Response halt state unavailable/)).not.toBeInTheDocument()
      expect(screen.getByText('Response dispatch halted (last confirmed generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/newest read incomplete: verification state could not be read/)).toBeInTheDocument()
    })

    it('replaces an older failed read with a newer incomplete read that settles after it', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: pending, verificationKnown: true })
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeInTheDocument()

      let rejectOld: (e: Error) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((_resolve, reject) => { rejectOld = reject }) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      let resolveNew: (v: unknown) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { resolveNew = resolve }) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))

      await act(async () => { rejectOld(new Error('old read')) })
      expect(await screen.findByText(/Response halt state unavailable: old read/)).toBeInTheDocument()

      await act(async () => { resolveNew(partial) })
      expect(screen.queryByText(/old read/)).not.toBeInTheDocument()
      expect(screen.getByText('Response dispatch halted (last confirmed generation 3)')).toBeInTheDocument()
      expect(screen.getByText(/newest read incomplete: verification state could not be read/)).toBeInTheDocument()
    })

    /** Holds the halt response so a test can settle it after other reads. The ledger stays empty, so polling never runs. */
    function deferHalt() {
      let settle: (v: unknown) => void = () => {}
      vi.mocked(api.haltOffensive).mockReturnValue(new Promise((resolve) => { settle = resolve }) as never)
      return (v: unknown) => act(async () => { settle(v) })
    }

    it.each(['unknown result', 'transport failure'])('invalidates an overlapping absent read after a halt %s', async (outcome) => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      const absent = { dispatchHalt: 'absent' as const, generation: 0, pendingVerification: pending, verificationKnown: true }
      vi.mocked(api.responseHaltStatus).mockResolvedValue(absent)
      let settle!: () => void
      vi.mocked(api.haltOffensive).mockReturnValueOnce(new Promise((resolve, reject) => {
        settle = () => outcome === 'transport failure'
          ? reject(new Error('offline'))
          : resolve({ ...haltResult, responseHalt: { ...haltResult.responseHalt, ...partial } })
      }))
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      expect(await screen.findByText('Response dispatch not halted')).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))
      const refresh = screen.getByRole('button', { name: 'Refresh responses' })
      await act(async () => { fireEvent.click(refresh) })
      expect(api.responseHaltStatus).toHaveBeenCalledTimes(2)
      let finishOld!: (value: typeof absent) => void
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { finishOld = resolve }))
      fireEvent.click(refresh)
      let finishNew!: (value: typeof absent) => void
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { finishNew = resolve }))
      await act(async () => { settle() })
      expect(api.responseHaltStatus).toHaveBeenCalledTimes(4)
      expect(screen.getByText('Response dispatch halt state unknown')).toBeInTheDocument()
      expect(screen.queryByText('Response dispatch not halted')).not.toBeInTheDocument()
      await act(async () => { finishOld(absent) })
      expect(screen.getByText('Response dispatch halt state unknown')).toBeInTheDocument()
      await act(async () => { finishNew(absent) })
      expect(await screen.findByText('Response dispatch not halted')).toBeInTheDocument()
    })

    it('keeps a higher generation from a refresh when an older halt response arrives last', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true })
      const settleHalt = deferHalt()
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      await waitFor(() => expect(screen.queryByText(/Reading response halt state/)).not.toBeInTheDocument())
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))

      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 3, pendingVerification: [], verificationKnown: true })
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(await screen.findByText('Response dispatch halted (generation 3)')).toBeInTheDocument()

      await settleHalt(haltResult)
      expect(screen.getByText('Halt reported incomplete')).toBeInTheDocument()
      expect(screen.getByText('Response dispatch halted (generation 3)')).toBeInTheDocument()
      expect(screen.queryByText('Response dispatch halted (generation 2)')).not.toBeInTheDocument()
      expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
      vi.restoreAllMocks()
    })

    it('keeps fresher verification from a later refresh at the same generation', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true })
      const settleHalt = deferHalt()
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      await waitFor(() => expect(screen.queryByText(/Reading response halt state/)).not.toBeInTheDocument())
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))

      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'confirmed', generation: 2, pendingVerification: [], verificationKnown: true })
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      expect(await screen.findByText('Response dispatch halted (generation 2)')).toBeInTheDocument()
      expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()

      await settleHalt(haltResult)
      expect(screen.getByText('Response dispatch halted (generation 2)')).toBeInTheDocument()
      expect(screen.queryByText(/awaits verification/)).not.toBeInTheDocument()
      vi.restoreAllMocks()
    })

    it('keeps the halt result over an earlier-started refresh at the same generation', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.responseHaltStatus).mockResolvedValueOnce({ dispatchHalt: 'absent', generation: 0, pendingVerification: [], verificationKnown: true })
      vi.mocked(api.haltOffensive).mockResolvedValue(haltResult)
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      await waitFor(() => expect(screen.queryByText(/Reading response halt state/)).not.toBeInTheDocument())

      let resolveOld: (v: unknown) => void = () => {}
      vi.mocked(api.responseHaltStatus).mockReturnValueOnce(new Promise((resolve) => { resolveOld = resolve }) as never)
      fireEvent.click(screen.getByRole('button', { name: 'Refresh responses' }))
      fireEvent.click(screen.getByRole('button', { name: /Halt offensive work/ }))
      expect(await screen.findByText(/1 command awaits verification/)).toBeInTheDocument()

      await act(async () => { resolveOld({ dispatchHalt: 'confirmed', generation: 2, pendingVerification: [], verificationKnown: true }) })
      expect(screen.getByText('Response dispatch halted (generation 2)')).toBeInTheDocument()
      expect(screen.getByText(/1 command awaits verification/)).toBeInTheDocument()
      vi.restoreAllMocks()
    })

    it('keeps the incomplete aggregate and shows the durable dispatch halt after a partial halt', async () => {
      vi.mocked(api.listResponses).mockResolvedValue([])
      vi.mocked(api.haltOffensive).mockResolvedValue({
        halted: false, withinBound: true, durationMs: 9,
        responseHalt: { dispatchHalt: 'confirmed', generation: 2, halted: 1, pendingVerification: pending, verificationKnown: true, failures: 0 },
      })
      vi.spyOn(window, 'confirm').mockReturnValue(true)
      render(<ResponseOps />)
      fireEvent.click(await screen.findByRole('button', { name: /Halt offensive work/ }))
      expect(await screen.findByText('Halt reported incomplete')).toBeInTheDocument()
      expect(screen.getByText('Response dispatch halted (generation 2)')).toBeInTheDocument()
      expect(screen.getByText(/1 command awaits verification/)).toBeInTheDocument()
    })
  })
})
