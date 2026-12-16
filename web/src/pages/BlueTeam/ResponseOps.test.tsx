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
  },
  ApiError: class ApiError extends Error {
    constructor(public status: number, message: string) {
      super(message)
    }
  },
}))

describe('ResponseOps', () => {
  beforeEach(() => { vi.resetAllMocks(); vi.mocked(api.listEngagements).mockResolvedValue([]); Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: vi.fn() }) })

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
})
