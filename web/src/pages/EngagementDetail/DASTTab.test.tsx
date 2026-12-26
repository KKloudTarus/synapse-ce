import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ToastProvider } from '../../components/synapse/Toast'
import { ApiError, api, type DastScanResult } from '../../lib/api'
import { resetCapabilityCache } from '../../lib/capabilities'
import { DASTTab } from './DASTTab'

vi.mock('../../lib/api', () => ({
  ApiError: class ApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  },
  api: {
    evidenceLedger: vi.fn(),
    me: vi.fn(),
    judgments: vi.fn(),
    proposeDastScan: vi.fn(),
    runDastScan: vi.fn(),
    decideDastApproval: vi.fn(),
    proposeRuntimeVerification: vi.fn(),
    runRuntimeVerification: vi.fn(),
    getDastRun: vi.fn(),
    listCapabilities: vi.fn(),
  },
}))

const PROPOSAL_PENDING = { actionId: 'act-1', tool: 'zap', action: 'scan', targetKind: 'url', targetValue: 'https://t', egressPreview: 'GET https://t', risk: 'medium', rationale: 'crawl and probe', proposedAt: '', decisionState: 'pending', decidedBy: '', decisionReason: '' }

const EMPTY_LEDGER = { items: [], intact: true, head: '', verified: 0, error: '' }

function sealed(id: string, kind: string, content: unknown, storageRef = '') {
  return { id, kind, contentBase64: btoa(JSON.stringify(content)), hash: `hash-${id}`, previousHash: '', storageRef, createdBy: 'reviewer-fixture', createdAt: '2026-12-01T10:00:00Z' }
}

const INCOMPLETE_ACTIVE = { requests: 40, insertion_points: 12, skipped: 3, incomplete: true, reason: 'request budget exhausted', proofs: [], findings: [], rejected: 0 }
const COMPLETED_PHASES: DastScanResult['phases'] = { passive: { state: 'complete', reason: '' }, active: { state: 'complete', reason: '' } }

function ledgerWith(...items: Array<ReturnType<typeof sealed> & { imported?: boolean }>) {
  return { items, intact: true, head: '', verified: items.length, error: '' }
}

function renderTab() {
  return render(<ToastProvider><DASTTab engagementId="eng-1" /></ToastProvider>)
}

describe('DASTTab', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    resetCapabilityCache()
    vi.mocked(api.judgments).mockResolvedValue([] as never)
    vi.mocked(api.listCapabilities).mockResolvedValue(null)
    vi.mocked(api.evidenceLedger).mockResolvedValue(EMPTY_LEDGER as never)
  })

  it('proposes, approves and runs a scan as an admin', async () => {
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.proposeDastScan).mockResolvedValue(PROPOSAL_PENDING as never)
    vi.mocked(api.decideDastApproval).mockResolvedValue({ actionId: 'act-1', state: 'approved', decidedBy: 'Ana', reason: 'scoped', decidedAt: '' } as never)
    vi.mocked(api.runDastScan).mockResolvedValue({ digest: 'abc123def456', incomplete: false, reason: '', phases: COMPLETED_PHASES, requestCount: 5, coverageCount: 3, proofs: [{ checkId: 'xss.reflected', version: '1', normalizedEndpoint: 'GET /q', hash: 'deadbeefdeadbeef00' }] })

    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    await waitFor(() => expect(screen.getByRole('button', { name: /Propose scan/ })).toBeEnabled())
    fireEvent.click(screen.getByRole('button', { name: /Propose scan/ }))

    expect(await screen.findByText('act-1', { exact: false })).toBeInTheDocument()
    expect(api.proposeDastScan).toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(api.decideDastApproval).toHaveBeenCalledWith('eng-1', 'act-1', true, ''))

    fireEvent.click(await screen.findByRole('button', { name: /Run scan/ }))
    expect(await screen.findByText('xss.reflected')).toBeInTheDocument()
    expect(screen.getByText('Scan result')).toBeInTheDocument()
  })

  it.each([
    ['complete', 'complete', 'Scan complete.'],
    ['incomplete', 'complete', 'Scan incomplete. Passive checks: wall_clock.'],
    ['complete', 'incomplete', 'Scan incomplete. Active checks: request_budget.'],
    ['complete', 'unknown', 'Scan completion unknown. No status was recorded for active checks.'],
    ['incomplete', 'unknown', 'Scan incomplete. Passive checks: wall_clock. No status was recorded for active checks.'],
  ] as const)('agrees on %s passive and %s active status in the result, notification, and reopened history', async (passive, active, notification) => {
    const phases = {
      passive: { state: passive, reason: passive === 'incomplete' ? 'wall_clock' : '' },
      active: { state: active, reason: active === 'incomplete' ? 'request_budget' : '' },
    }
    const passiveRecord = passive === 'incomplete'
      ? sealed('ev-passive', 'dast_passive_incomplete', { incomplete: true, reason: phases.passive.reason, requests: 2, skipped: 1 })
      : sealed('ev-passive', 'dast_scan_proofs', [])
    const records = active === 'unknown' ? [passiveRecord] : [passiveRecord,
      sealed('ev-active', 'dast_active_proofs', { requests: 1, insertion_points: 0, skipped: 0, incomplete: active === 'incomplete', reason: phases.active.reason, proofs: [], passive_evidence_id: passiveRecord.id }),
    ]
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.proposeDastScan).mockResolvedValue({ ...PROPOSAL_PENDING, decisionState: 'approved' })
    vi.mocked(api.runDastScan).mockResolvedValue({ digest: 'stored-fixture', incomplete: passive === 'incomplete' || active === 'incomplete', reason: phases.passive.reason || phases.active.reason, phases, requestCount: 2, coverageCount: 0, proofs: [] })
    const tab = renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://fixture.invalid' } })
    await waitFor(() => expect(screen.getByRole('button', { name: /Propose scan/ })).toBeEnabled())
    fireEvent.click(screen.getByRole('button', { name: /Propose scan/ }))
    fireEvent.click(await screen.findByRole('button', { name: /Run scan/ }))
    expect(await screen.findByText(notification)).toBeInTheDocument()
    const result = within(await screen.findByRole('list', { name: 'Scan result phases' }))
    expect(result.getByText('Passive checks').closest('li')).toHaveTextContent(passive)
    expect(result.getByText('Active checks').closest('li')).toHaveTextContent(active)
    tab.unmount()

    vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(...records))
    renderTab()
    const stored = await screen.findByTestId('stored-scan-outcome')
    const storedPhases = within(within(stored).getByRole('list', { name: 'Stored scan phases' }))
    expect(storedPhases.getByText('Passive checks').closest('li')).toHaveTextContent(passive)
    expect(storedPhases.getByText('Active checks').closest('li')).toHaveTextContent(active)
    if (phases.passive.reason) expect(stored).toHaveTextContent(phases.passive.reason)
    if (phases.active.reason) expect(stored).toHaveTextContent(phases.active.reason)
    expect(api.runDastScan).toHaveBeenCalledTimes(1)
  })

  it('reports a passive-only scan as complete while its reopened history leaves active checks unknown', async () => {
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.proposeDastScan).mockResolvedValue({ ...PROPOSAL_PENDING, decisionState: 'approved' })
    vi.mocked(api.runDastScan).mockResolvedValue({ digest: 'stored-fixture', incomplete: false, reason: '', phases: { passive: { state: 'complete', reason: '' }, active: { state: 'not_requested', reason: '' } }, requestCount: 2, coverageCount: 0, proofs: [] })
    vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-passive', 'dast_scan_proofs', [])))
    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://fixture.invalid' } })
    await waitFor(() => expect(screen.getByRole('button', { name: /Propose scan/ })).toBeEnabled())
    fireEvent.click(screen.getByRole('button', { name: /Propose scan/ }))
    fireEvent.click(await screen.findByRole('button', { name: /Run scan/ }))
    expect(await screen.findByText('Scan complete.')).toBeInTheDocument()
    const result = within(await screen.findByRole('list', { name: 'Scan result phases' }))
    expect(result.getByText('Active checks').closest('li')).toHaveTextContent('not requested')
    const stored = within(await screen.findByRole('list', { name: 'Stored scan phases' }))
    expect(stored.getByText('Active checks').closest('li')).toHaveTextContent('unknown')
  })

  it('hides propose from a read-only user', async () => {
    vi.mocked(api.me).mockResolvedValue({ id: 'u2', name: 'Ro', role: 'readonly' } as never)
    renderTab()
    expect(await screen.findByText(/Proposing a scan needs the operator role/)).toBeInTheDocument()
    const propose = screen.getByRole('button', { name: /Propose scan/ }) as HTMLButtonElement
    expect(propose.disabled).toBe(true)
  })

  it('offers runtime verification when a probeable judgment exists', async () => {
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.judgments).mockResolvedValue([
      { id: 'jud-sast-1', engagementId: 'eng-1', capability: 'sast', subjectKind: 'finding', subjectId: 'f-1', state: 'proposed', evidenceScore: 0, proposedBy: 'model', version: 2, claim: {} },
    ] as never)
    renderTab()
    expect(await screen.findByText('Runtime verification')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Propose probe/ })).toBeInTheDocument()
  })

  function serveDast(operations: { key: string; state: string; reason?: string }[]) {
    vi.mocked(api.listCapabilities).mockResolvedValue([
      { key: 'dast', name: 'Governed DAST', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED', requires: [], values: [], planned: false, operations: operations.map((o) => ({ reason: '', ...o })) },
    ] as never)
  }

  it('keeps runtime verification but offers no scan on a verification-only deployment', async () => {
    serveDast([
      { key: 'history', state: 'available' },
      { key: 'verification', state: 'available' },
      { key: 'execution', state: 'unavailable', reason: 'dispatch_only' },
    ])
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.judgments).mockResolvedValue([{ id: 'jud-fixture', capability: 'reachability', version: 1 }] as never)
    renderTab()
    expect(await screen.findByText(/Starting a DAST scan is not available here: this API only dispatches work/)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    expect(screen.queryByText(/Proposing a scan needs the operator role/)).not.toBeInTheDocument()
    fireEvent.click(await screen.findByRole('combobox', { name: 'Judgment to verify' }))
    fireEvent.click(screen.getByRole('option', { name: 'reachability · jud-fixt' }))
    fireEvent.change(screen.getByLabelText('Probe URL'), { target: { value: 'https://example.test/fixture' } })
    expect(screen.getByRole('button', { name: /Propose probe/ })).toBeEnabled()
  })

  it.each([
    ['unavailable', 'judgments_disabled', /the judgment lifecycle is off/],
    ['unknown', 'not_reported', /the server did not report whether it is available/],
  ])('offers neither a scan nor a probe when both are %s', async (state, reason, why) => {
    serveDast([
      { key: 'history', state: 'available' },
      { key: 'verification', state, reason },
      { key: 'execution', state, reason },
    ])
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.judgments).mockResolvedValue([{ id: 'jud-fixture', capability: 'reachability', version: 1 }] as never)
    renderTab()
    expect(await screen.findAllByText(why)).toHaveLength(2)
    fireEvent.change(screen.getByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    fireEvent.click(await screen.findByRole('combobox', { name: 'Judgment to verify' }))
    fireEvent.click(screen.getByRole('option', { name: 'reachability · jud-fixt' }))
    fireEvent.change(screen.getByLabelText('Probe URL'), { target: { value: 'https://example.test/fixture' } })
    expect(screen.getByRole('button', { name: /Propose probe/ })).toBeDisabled()
  })

  it('names the unavailable operation, not the role, to a read-only user', async () => {
    serveDast([
      { key: 'history', state: 'available' },
      { key: 'verification', state: 'available' },
      { key: 'execution', state: 'unavailable', reason: 'dispatch_only' },
    ])
    vi.mocked(api.me).mockResolvedValue({ id: 'u2', name: 'Ro', role: 'readonly' } as never)
    vi.mocked(api.judgments).mockResolvedValue([{ id: 'jud-fixture', capability: 'reachability', version: 1 }] as never)
    renderTab()
    expect(await screen.findByText(/Starting a DAST scan is not available here/)).toBeInTheDocument()
    await waitFor(() => expect(api.me).toHaveBeenCalled())
    expect(screen.queryByText(/Proposing a scan needs the operator role/)).not.toBeInTheDocument()
    expect(await screen.findByText(/Proposing a probe needs the operator role/)).toBeInTheDocument()
  })

  it('offers every action on a fully described deployment', async () => {
    serveDast([
      { key: 'history', state: 'available' },
      { key: 'verification', state: 'available' },
      { key: 'execution', state: 'available' },
    ])
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    await waitFor(() => expect(screen.getByRole('button', { name: /Propose scan/ })).toBeEnabled())
    expect(screen.queryByText(/is not available here/)).not.toBeInTheDocument()
  })

  /** A catalog read the test settles by hand, so the page can be inspected while it is pending. */
  function deferCatalog() {
    let settle: (value: unknown) => void = () => {}
    vi.mocked(api.listCapabilities).mockImplementation(() => new Promise((resolve) => { settle = resolve }) as never)
    return (value: unknown) => act(async () => { settle(value) })
  }

  it('keeps propose disabled while the catalog is pending and after it answers unavailable', async () => {
    const settle = deferCatalog()
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    await waitFor(() => expect(api.me).toHaveBeenCalled())
    const propose = screen.getByRole('button', { name: /Propose scan/ })
    expect(propose).toBeDisabled()
    expect(screen.getByText(/Checking whether starting a DAST scan is available here/)).toBeInTheDocument()

    await settle([
      { key: 'dast', name: 'Governed DAST', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED', requires: [], values: [], planned: false,
        operations: [
          { key: 'history', state: 'available', reason: '' },
          { key: 'verification', state: 'available', reason: '' },
          { key: 'execution', state: 'unavailable', reason: 'dispatch_only' },
        ] },
    ])
    expect(await screen.findByText(/Starting a DAST scan is not available here: this API only dispatches work/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    expect(api.proposeDastScan).not.toHaveBeenCalled()
  })

  it('keeps propose disabled while the catalog is pending, then offers it when no catalog is reported', async () => {
    const settle = deferCatalog()
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    await waitFor(() => expect(api.me).toHaveBeenCalled())
    expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()

    await settle(null)
    await waitFor(() => expect(screen.getByRole('button', { name: /Propose scan/ })).toBeEnabled())
    expect(screen.queryByText(/Checking whether/)).not.toBeInTheDocument()
  })

  it('keeps propose and probe disabled when a settled catalog omits their operations', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue([
      { key: 'dast', name: 'Governed DAST', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED', requires: [], values: [], planned: false,
        operations: [{ key: 'history', state: 'available', reason: '' }] },
    ] as never)
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.judgments).mockResolvedValue([{ id: 'jud-fixture', capability: 'reachability', version: 1 }] as never)
    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    expect(await screen.findByText(/Starting a DAST scan is not available here: the server did not report whether it is available/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    expect(await screen.findByText(/Runtime verification is not available here: the server did not report whether it is available/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Propose probe/ })).toBeDisabled()
    expect(api.proposeDastScan).not.toHaveBeenCalled()
  })

  it.each([
    ['is empty', []],
    ['lists only another capability', [{ key: 'sandbox', name: 'Sandboxed tool execution', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED', requires: [], values: [], planned: false }]],
  ])('keeps propose disabled when a settled catalog %s, unlike a server that reports no catalog', async (_name, catalog) => {
    vi.mocked(api.listCapabilities).mockResolvedValue(catalog as never)
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    expect(await screen.findByText(/Starting a DAST scan is not available here: the server did not report whether it is available/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    expect(api.proposeDastScan).not.toHaveBeenCalled()
  })

  it('keeps propose disabled after a failed catalog read, unlike a server that reports no catalog', async () => {
    vi.mocked(api.listCapabilities).mockRejectedValue(new Error('network down'))
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    renderTab()
    fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
    expect(await screen.findByText(/Starting a DAST scan is not available here: the capability catalog could not be read/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    expect(api.proposeDastScan).not.toHaveBeenCalled()
  })

  async function launchQueuedProbe() {
    vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
    vi.mocked(api.judgments).mockResolvedValue([{ id: 'jud-fixture', capability: 'reachability', version: 1 }] as never)
    vi.mocked(api.proposeRuntimeVerification).mockResolvedValue(PROPOSAL_PENDING as never)
    vi.mocked(api.decideDastApproval).mockResolvedValue({ state: 'approved', decidedBy: 'Ana' } as never)
    vi.mocked(api.runRuntimeVerification).mockResolvedValue({ durable: true, run: { id: 'run-fixture', status: 'queued' } } as never)
    const view = renderTab()
    fireEvent.click(await screen.findByRole('combobox', { name: 'Judgment to verify' }))
    fireEvent.click(screen.getByRole('option', { name: 'reachability · jud-fixt' }))
    fireEvent.change(screen.getByLabelText('Probe URL'), { target: { value: 'https://example.test/fixture' } })
    await waitFor(() => expect(screen.getByRole('button', { name: /Propose probe/ })).toBeEnabled())
    fireEvent.click(screen.getByRole('button', { name: /Propose probe/ }))
    fireEvent.click(await screen.findByRole('button', { name: 'Approve' }))
    fireEvent.click(await screen.findByRole('button', { name: /Run probe/ }))
    return view
  }

  it('shows the terminal durable verdict and evidence after enqueue', async () => {
    vi.mocked(api.getDastRun).mockResolvedValue({ id: 'run-fixture', status: 'succeeded', verdict: 'runtime_confirmed', httpStatus: 200, evidenceId: 'sealed-fixture' } as never)
    await launchQueuedProbe()
    expect(await screen.findByText('succeeded')).toBeInTheDocument()
    expect(screen.getByText('verdict runtime_confirmed')).toBeInTheDocument()
    expect(screen.getByText('HTTP 200')).toBeInTheDocument()
    expect(screen.getByText('evidence sealed-fixture')).toBeInTheDocument()
    expect(screen.queryByText(/^Outcome /)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Run probe/ })).toBeDisabled()
  })

  it.each([
    ['unresolved', 'consumed_without_result', 'Outcome unresolved (consumed_without_result)'],
    ['failed', '', 'Outcome failed'],
  ])('shows the saved %s outcome alongside the recorded status and error', async (state, reason, label) => {
    vi.mocked(api.getDastRun).mockResolvedValue({
      id: 'run-fixture', status: 'failed', errorCode: 'interrupted', outcome: { state, reason },
    } as never)
    await launchQueuedProbe()
    expect(await screen.findByText('failed')).toBeInTheDocument()
    expect(screen.getByText('interrupted')).toBeInTheDocument()
    expect(screen.getByText(label)).toBeInTheDocument()
  })

  it('discards an old probe response when navigating to another engagement', async () => {
    let complete!: (value: never) => void
    vi.mocked(api.getDastRun).mockImplementation(() => new Promise((resolve) => { complete = resolve }))
    const view = await launchQueuedProbe()
    await waitFor(() => expect(complete).toBeTypeOf('function'))
    vi.mocked(api.judgments).mockResolvedValue([])
    view.rerender(<ToastProvider><DASTTab engagementId="eng-other" /></ToastProvider>)
    await act(async () => { complete({ id: 'run-fixture', status: 'succeeded', verdict: 'runtime_confirmed', httpStatus: 200 } as never) })
    expect(screen.queryByText('verdict runtime_confirmed')).not.toBeInTheDocument()
    expect(screen.queryByText('run run-fixture')).not.toBeInTheDocument()
  })

  describe('latest stored scan', () => {
    it('shows a stored incomplete outcome on entry for a role that cannot start work', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u2', name: 'Ro', role: 'readonly' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-active', 'dast_active_proofs', INCOMPLETE_ACTIVE)) as never)
      renderTab()
      const outcome = await screen.findByTestId('stored-scan-outcome')
      expect(outcome).toHaveTextContent('Active checks')
      expect(outcome).toHaveTextContent('incomplete')
      expect(outcome).toHaveTextContent('request budget exhausted')
      expect(outcome).toHaveTextContent('40')
      expect(outcome).toHaveTextContent('evidence ev-active')
      expect(api.evidenceLedger).toHaveBeenCalledWith('eng-1')
      expect(api.proposeDastScan).not.toHaveBeenCalled()
      expect(api.runDastScan).not.toHaveBeenCalled()
      expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    })

    it('keeps the stored outcome readable when the server offers no new work', async () => {
      serveDast([
        { key: 'history', state: 'available' },
        { key: 'verification', state: 'unavailable', reason: 'judgments_disabled' },
        { key: 'execution', state: 'unavailable', reason: 'judgments_disabled' },
      ])
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-active', 'dast_active_proofs', INCOMPLETE_ACTIVE)) as never)
      renderTab()
      expect(await screen.findByTestId('stored-scan-outcome')).toHaveTextContent('request budget exhausted')
      expect(await screen.findByText(/Starting a DAST scan is not available here: the judgment lifecycle is off/)).toBeInTheDocument()
      expect(screen.getByRole('button', { name: /Propose scan/ })).toBeDisabled()
    })

    it('hides the stored outcome only when the server reports history unavailable', async () => {
      serveDast([
        { key: 'history', state: 'unavailable', reason: 'judgments_disabled' },
        { key: 'verification', state: 'unavailable', reason: 'judgments_disabled' },
        { key: 'execution', state: 'unavailable', reason: 'judgments_disabled' },
      ])
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-active', 'dast_active_proofs', INCOMPLETE_ACTIVE)) as never)
      renderTab()
      expect(await screen.findByText(/Starting a DAST scan is not available here: the judgment lifecycle is off/)).toBeInTheDocument()
      expect(screen.queryByText('Latest local scan outcome')).not.toBeInTheDocument()
    })

    it('shows the loading state while the stored record is read', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockImplementation(() => new Promise(() => {}))
      renderTab()
      expect(await screen.findByText('Loading the stored scan outcome…')).toBeInTheDocument()
    })

    it.each([
      ['an empty ledger', () => vi.mocked(api.evidenceLedger).mockResolvedValue(EMPTY_LEDGER as never)],
      ['no ledger yet (404)', () => vi.mocked(api.evidenceLedger).mockRejectedValue(new ApiError(404, 'not found'))],
    ])('shows the empty state for %s', async (_name, arrange) => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      arrange()
      renderTab()
      expect(await screen.findByText('No local scan outcome is stored for this engagement')).toBeInTheDocument()
    })

    it('names imported scan evidence when no local outcome is stored', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(
        { ...sealed('ev-imp-1', 'dast_active_proofs', INCOMPLETE_ACTIVE), imported: true },
        { ...sealed('ev-imp-2', 'dast_scan_proofs', []), imported: true },
      ) as never)
      renderTab()
      const card = await screen.findByTestId('stored-scan-imported')
      expect(card).toHaveTextContent('No local scan outcome is stored for this engagement')
      expect(card).toHaveTextContent('2 imported scan summaries from another instance')
      expect(screen.queryByTestId('stored-scan-outcome')).not.toBeInTheDocument()
      expect(screen.queryByText(/request budget exhausted/)).not.toBeInTheDocument()
      expect(screen.queryByText('evidence ev-imp-1')).not.toBeInTheDocument()
    })

    it('titles the card as local history and names a single imported summary', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(
        { ...sealed('ev-imp-1', 'dast_scan_proofs', []), imported: true },
      ) as never)
      renderTab()
      const card = await screen.findByTestId('stored-scan-imported')
      expect(screen.getByText('Latest local scan outcome')).toBeInTheDocument()
      expect(card).toHaveTextContent('1 imported scan summary from another instance')
    })

    it('makes no imported claim for a ledger holding only unrelated notes', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(
        sealed('ev-note', 'operator_note', { text: 'kickoff' }),
        { ...sealed('ev-imp-note', 'operator_note', { text: 'from bundle' }), imported: true },
      ) as never)
      renderTab()
      expect(await screen.findByText('No local scan outcome is stored for this engagement')).toBeInTheDocument()
      expect(screen.queryByTestId('stored-scan-imported')).not.toBeInTheDocument()
      expect(screen.queryByText(/imported scan/)).not.toBeInTheDocument()
    })

    it('keeps the latest local outcome visible after a later import', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(
        sealed('ev-local', 'dast_active_proofs', INCOMPLETE_ACTIVE),
        { ...sealed('ev-imp', 'dast_scan_proofs', []), imported: true },
      ) as never)
      renderTab()
      const outcome = await screen.findByTestId('stored-scan-outcome')
      expect(outcome).toHaveTextContent('evidence ev-local')
      expect(outcome).toHaveTextContent('request budget exhausted')
      expect(screen.queryByTestId('stored-scan-imported')).not.toBeInTheDocument()
    })

    it('withholds an imported-only history when the chain is not verified', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue({ ...ledgerWith({ ...sealed('ev-imp', 'dast_scan_proofs', []), imported: true }), intact: false, error: 'link 1 hash mismatch' } as never)
      renderTab()
      expect(await screen.findByText('The stored scan outcome is not shown because the evidence chain is not verified: link 1 hash mismatch')).toBeInTheDocument()
      expect(screen.queryByTestId('stored-scan-imported')).not.toBeInTheDocument()
    })

    it('reports a failed read as an error, not as an empty history', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockRejectedValue(new ApiError(500, 'internal error'))
      renderTab()
      expect(await screen.findByText('Could not read the stored scan outcome: internal error')).toBeInTheDocument()
      expect(screen.queryByText('No local scan outcome is stored for this engagement')).not.toBeInTheDocument()
    })

    it('withholds the record when the evidence chain failed verification', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue({ ...ledgerWith(sealed('ev-active', 'dast_active_proofs', INCOMPLETE_ACTIVE)), intact: false, error: 'link 2 hash mismatch' } as never)
      renderTab()
      expect(await screen.findByText('The stored scan outcome is not shown because the evidence chain is not verified: link 2 hash mismatch')).toBeInTheDocument()
      expect(screen.queryByTestId('stored-scan-outcome')).not.toBeInTheDocument()
    })

    it('withholds the record without claiming a failed check when the server reported no verdict', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue({ ...ledgerWith(sealed('ev-active', 'dast_active_proofs', INCOMPLETE_ACTIVE)), intact: false, intactReported: false, error: '' } as never)
      renderTab()
      expect(
        await screen.findByText('The stored scan outcome is not shown because the evidence chain is not verified: The server did not report whether the evidence chain verified.'),
      ).toBeInTheDocument()
      expect(screen.queryByText(/failed verification/)).not.toBeInTheDocument()
      expect(screen.queryByTestId('stored-scan-outcome')).not.toBeInTheDocument()
    })

    it('reports an undecodable record as unreadable', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith({ ...sealed('ev-bad', 'dast_active_proofs', {}), contentBase64: '%%%' }) as never)
      renderTab()
      expect(await screen.findByText('The latest stored scan record (ev-bad) could not be read, so its status is unknown.')).toBeInTheDocument()
    })

    it('shows a complete record without its proof list as unknown, not complete', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-gap', 'dast_active_proofs', { incomplete: false, requests: 4, insertion_points: 1, skipped: 0 })) as never)
      renderTab()
      expect(await screen.findByText('The latest stored scan record (ev-gap) could not be read, so its status is unknown.')).toBeInTheDocument()
      expect(screen.queryByTestId('stored-scan-outcome')).not.toBeInTheDocument()
    })

    it('never shows the previous engagement record after switching during a pending read', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      let finishOld!: (value: never) => void
      vi.mocked(api.evidenceLedger).mockImplementation((id: string) =>
        id === 'eng-1' ? new Promise((resolve) => { finishOld = resolve }) : Promise.resolve(EMPTY_LEDGER as never),
      )
      const view = renderTab()
      await waitFor(() => expect(finishOld).toBeTypeOf('function'))
      view.rerender(<ToastProvider><DASTTab engagementId="eng-other" /></ToastProvider>)
      expect(await screen.findByText('No local scan outcome is stored for this engagement')).toBeInTheDocument()
      await act(async () => { finishOld(ledgerWith(sealed('ev-old', 'dast_active_proofs', INCOMPLETE_ACTIVE)) as never) })
      expect(screen.queryByText(/request budget exhausted/)).not.toBeInTheDocument()
      expect(screen.queryByText('evidence ev-old')).not.toBeInTheDocument()
      expect(screen.getByText('No local scan outcome is stored for this engagement')).toBeInTheDocument()
    })

    it.each([
      { name: 'preparation only', requests: 1, check: 0, checked: 0, noCheck: true },
      { name: 'a checked point', requests: 3, check: 2, checked: 1, noCheck: false },
    ])('shows the stored request split for $name', async ({ requests, check, checked, noCheck }) => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u2', name: 'Ro', role: 'readonly' } as never)
      const accounting = { preparation_requests: 1, check_requests: check, points_checked: checked, points_not_applicable: 1 - checked, points_already_confirmed: 0, points_not_reached: 0 }
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-split', 'dast_active_proofs', { requests, insertion_points: 1, skipped: 0, incomplete: false, proofs: [], accounting })) as never)
      renderTab()
      const card = await screen.findByTestId('stored-scan-outcome')
      expect(card).toHaveTextContent('Preparation requests')
      expect(card).toHaveTextContent('Check requests')
      expect(card).toHaveTextContent(`${checked} checked`)
      for (const text of ['No check request was sent', 'No selected check applied to any insertion point found.']) {
        if (noCheck) expect(card).toHaveTextContent(text)
        else expect(card).not.toHaveTextContent(text)
      }
    })

    it('says check activity is unknown for a record without a split', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u2', name: 'Ro', role: 'readonly' } as never)
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-active', 'dast_active_proofs', INCOMPLETE_ACTIVE)) as never)
      renderTab()
      const card = await screen.findByTestId('stored-scan-outcome')
      expect(card).toHaveTextContent('its check activity is unknown')
      expect(card).toHaveTextContent('40')
      expect(card).not.toHaveTextContent('Check requests')
    })

    it('rereads the stored record after a scan runs', async () => {
      vi.mocked(api.me).mockResolvedValue({ id: 'u1', name: 'Ana', role: 'admin' } as never)
      vi.mocked(api.proposeDastScan).mockResolvedValue({ ...PROPOSAL_PENDING, decisionState: 'approved' } as never)
      vi.mocked(api.runDastScan).mockResolvedValue({ digest: 'abc', incomplete: false, reason: '', phases: COMPLETED_PHASES, requestCount: 1, coverageCount: 1, proofs: [] })
      renderTab()
      fireEvent.change(await screen.findByLabelText('DAST target URL'), { target: { value: 'https://staging.example' } })
      fireEvent.click(screen.getByRole('button', { name: /Propose scan/ }))
      vi.mocked(api.evidenceLedger).mockResolvedValue(ledgerWith(sealed('ev-fresh', 'dast_scan_proofs', [])) as never)
      fireEvent.click(await screen.findByRole('button', { name: /Run scan/ }))
      expect(await screen.findByText('evidence ev-fresh')).toBeInTheDocument()
      expect(api.evidenceLedger).toHaveBeenCalledTimes(2)
    })
  })
})
