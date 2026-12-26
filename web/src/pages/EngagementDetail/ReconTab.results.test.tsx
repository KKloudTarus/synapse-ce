import { act, render, screen, within } from '@testing-library/react'
import { useLayoutEffect } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { ReconResult, ReconRunResults } from '../../lib/types'
import { ReconResults } from './ReconTab'
import archive from './testdata/recon-archive-results.json'

vi.mock('../../lib/api', () => ({
  api: { reconRunResults: vi.fn() },
  streamReconLogs: vi.fn(),
}))

const recorded: ReconRunResults = {
  runId: 'run-1',
  evidenceId: 'ev-1',
  available: true,
  results: [
    { kind: 'url', value: 'https://www.example.com', detail: '200 · Home', httpStatus: 200, certificate: { trust: 'unchecked', reason: 'not_recorded' } },
    { kind: 'url', value: 'https://old.example.com', detail: '200', httpStatus: 200, certificate: { trust: 'failed', reason: 'expired,self_signed' } },
    { kind: 'url', value: 'https://ok.example.com', detail: '204', httpStatus: 204, certificate: { trust: 'verified', reason: 'verified' } },
    { kind: 'subdomain', value: 'api.example.com', detail: '' },
  ],
}

function row(value: string) {
  return screen.getByText(value).closest('tr') as HTMLElement
}

describe('ReconResults', () => {
  beforeEach(() => {
    vi.resetAllMocks()
  })

  it('shows the recorded HTTP status and the certificate verdict in separate columns', async () => {
    vi.mocked(api.reconRunResults).mockResolvedValue(recorded)
    render(<ReconResults engagementId="eng-1" runId="run-1" />)
    expect(await screen.findByText('https://www.example.com')).toBeInTheDocument()
    expect(api.reconRunResults).toHaveBeenCalledWith('eng-1', 'run-1')

    const unchecked = within(row('https://www.example.com'))
    expect(unchecked.getByText('200')).toBeInTheDocument()
    expect(unchecked.getByText('unchecked')).toBeVisible()
    expect(unchecked.getByText('The record holds no certificate data')).toBeVisible()

    const failed = within(row('https://old.example.com'))
    expect(failed.getByText('200')).toBeInTheDocument()
    expect(failed.getByText('failed')).toBeVisible()
    expect(failed.getByText('The record states a certificate failure: expired, self-signed')).toBeVisible()

    expect(within(row('https://ok.example.com')).getByText('verified')).toBeInTheDocument()

    const subdomain = within(row('api.example.com'))
    expect(subdomain.getByText('not recorded')).toBeInTheDocument()
    expect(subdomain.getByText('not applicable')).toBeInTheDocument()
  })

  // The same twelve sanitized stand-ins for the archived records that the Go read-back test
  // compares after sealing, serialization and a service restart. Every row keeps its recorded
  // status and stays unchecked.
  it('renders every sanitized stand-in record with its recorded status and unchecked trust', async () => {
    const records = archive as unknown as ReconResult[]
    expect(records).toHaveLength(12)
    vi.mocked(api.reconRunResults).mockResolvedValue({ runId: 'run-1', evidenceId: 'ev-1', available: true, results: records })
    render(<ReconResults engagementId="eng-1" runId="run-1" />)
    expect(await screen.findByText(records[0].value)).toBeInTheDocument()
    for (const r of records) {
      const cells = within(row(r.value))
      expect(cells.getByText(String(r.httpStatus))).toBeInTheDocument()
      expect(cells.getByText('unchecked')).toBeInTheDocument()
      expect(cells.queryByText('verified')).not.toBeInTheDocument()
    }
    for (const [value, reason] of [
      ['https://www.example.com', 'The record holds no certificate data'],
      ['https://shop.example.com', 'Certificate data was recorded without a verification outcome'],
    ]) {
      const explanation = within(row(value)).getByText(reason, { exact: false })
      expect(explanation).toBeVisible()
      expect(explanation.closest('.sr-only')).toBeNull()
    }
  })

  // An https row whose certificate assessment is missing has missing evidence, so it reads
  // unchecked. Only a row the column cannot apply to reads not applicable.
  it('shows missing certificate evidence on a URL row as unchecked', async () => {
    vi.mocked(api.reconRunResults).mockResolvedValue({
      runId: 'run-1',
      evidenceId: 'ev-1',
      available: true,
      results: [
        { kind: 'url', value: 'https://example.invalid', detail: '', httpStatus: 200 },
        { kind: 'url', value: 'http://plain.example.invalid', detail: '', httpStatus: 301 },
        { kind: 'host', value: 'host.example.invalid', detail: '' },
      ],
    })
    render(<ReconResults engagementId="eng-1" runId="run-1" />)
    expect(await screen.findByText('https://example.invalid')).toBeInTheDocument()

    const https = within(row('https://example.invalid'))
    expect(https.getByText('200')).toBeInTheDocument()
    expect(https.getByText('unchecked')).toBeVisible()
    expect(https.getByText('The record holds no certificate data')).toBeVisible()
    expect(https.queryByText('not applicable')).not.toBeInTheDocument()

    const plain = within(row('http://plain.example.invalid'))
    expect(plain.getByText('301')).toBeInTheDocument()
    expect(plain.getByText('unchecked')).toBeVisible()
    expect(plain.getByText('Plain HTTP: no TLS session to judge')).toBeVisible()
    expect(plain.queryByText('not applicable')).not.toBeInTheDocument()

    expect(within(row('host.example.invalid')).getByText('not applicable')).toBeInTheDocument()
  })

  it('tells an absent observation apart from a run with no results', async () => {
    vi.mocked(api.reconRunResults).mockResolvedValue({ runId: 'run-1', available: false, reason: 'no_sealed_output', results: [] })
    const { unmount } = render(<ReconResults engagementId="eng-1" runId="run-1" />)
    expect(await screen.findByText(/sealed no tool output/i)).toBeInTheDocument()
    unmount()

    vi.mocked(api.reconRunResults).mockResolvedValue({ runId: 'run-2', available: true, results: [] })
    render(<ReconResults engagementId="eng-1" runId="run-2" />)
    expect(await screen.findByText(/holds no in-scope results/i)).toBeInTheDocument()
  })

  it('does not read an unobserved source search as an empty result', async () => {
    vi.mocked(api.reconRunResults).mockResolvedValue({ runId: 'run-3', available: false, reason: 'not_observed', results: [] })
    render(<ReconResults engagementId="eng-1" runId="run-3" />)
    expect(await screen.findByText(/no source the tool asks answered/i)).toBeInTheDocument()
    expect(screen.queryByText(/holds no in-scope results/i)).not.toBeInTheDocument()
  })

  it('reports a failed read', async () => {
    vi.mocked(api.reconRunResults).mockRejectedValue(new Error('results HTTP 500'))
    render(<ReconResults engagementId="eng-1" runId="run-1" />)
    expect(await screen.findByText(/results HTTP 500/)).toBeInTheDocument()
  })

  it('withholds the previous record on the first commit after a switch, without unmounting', async () => {
    const other: ReconRunResults = {
      runId: 'run-2',
      available: true,
      results: [{ kind: 'subdomain', value: 'b.example.com', detail: '' }],
    }
    let resolveB: (value: ReconRunResults) => void = () => {}
    vi.mocked(api.reconRunResults).mockImplementation((_eng, runId) =>
      runId === 'run-1'
        ? Promise.resolve(recorded)
        : new Promise<ReconRunResults>((resolve) => {
            resolveB = resolve
          }),
    )
    // A sibling after ReconResults records the document on every commit, before passive effects run.
    const commits: string[] = []
    function Probe({ runId }: { runId: string }) {
      useLayoutEffect(() => {
        commits.push(`${runId}|${document.body.textContent ?? ''}`)
      })
      return null
    }
    function View({ runId }: { runId: string }) {
      return (
        <>
          <ReconResults engagementId="eng-1" runId={runId} />
          <Probe runId={runId} />
        </>
      )
    }
    const { rerender } = render(<View runId="run-1" />)
    expect(await screen.findByText('https://www.example.com')).toBeInTheDocument()

    commits.length = 0
    rerender(<View runId="run-2" />)
    const firstB = commits.find((c) => c.startsWith('run-2|'))
    expect(firstB).toBeDefined()
    expect(firstB).not.toContain('https://www.example.com')
    expect(screen.queryByText('https://www.example.com')).not.toBeInTheDocument()
    expect(screen.getByText(/Reading sealed output/)).toBeInTheDocument()

    await act(async () => resolveB(other))
    expect(await screen.findByText('b.example.com')).toBeInTheDocument()
    expect(screen.queryByText('https://www.example.com')).not.toBeInTheDocument()
  })

  it('withholds a previous error after a switch', async () => {
    let resolveB: (value: ReconRunResults) => void = () => {}
    vi.mocked(api.reconRunResults).mockImplementation((_eng, runId) =>
      runId === 'run-1'
        ? Promise.reject(new Error('results HTTP 500'))
        : new Promise<ReconRunResults>((resolve) => {
            resolveB = resolve
          }),
    )
    const { rerender } = render(<ReconResults engagementId="eng-1" runId="run-1" />)
    expect(await screen.findByText(/results HTTP 500/)).toBeInTheDocument()
    rerender(<ReconResults engagementId="eng-1" runId="run-2" />)
    expect(screen.queryByText(/results HTTP 500/)).not.toBeInTheDocument()
    await act(async () => resolveB({ runId: 'run-2', available: true, results: [] }))
    expect(await screen.findByText(/holds no in-scope results/i)).toBeInTheDocument()
  })

  it('does not show a response that names another run', async () => {
    vi.mocked(api.reconRunResults).mockResolvedValue(recorded)
    render(<ReconResults engagementId="eng-1" runId="run-2" />)
    expect(await screen.findByText(/answered for a different run/i)).toBeInTheDocument()
    expect(screen.queryByText('https://www.example.com')).not.toBeInTheDocument()
  })
})
