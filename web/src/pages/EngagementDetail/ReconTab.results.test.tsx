import { render, screen, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { ReconRunResults } from '../../lib/types'
import { ReconResults } from './ReconTab'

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
    expect(unchecked.getByText('unchecked')).toHaveAttribute('title', 'The record holds no certificate data')

    const failed = within(row('https://old.example.com'))
    expect(failed.getByText('200')).toBeInTheDocument()
    expect(failed.getByText('failed')).toHaveAttribute('title', 'The record states a certificate failure: expired, self-signed')

    expect(within(row('https://ok.example.com')).getByText('verified')).toBeInTheDocument()

    const subdomain = within(row('api.example.com'))
    expect(subdomain.getByText('not recorded')).toBeInTheDocument()
    expect(subdomain.getByText('not applicable')).toBeInTheDocument()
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

  it('reports a failed read', async () => {
    vi.mocked(api.reconRunResults).mockRejectedValue(new Error('results HTTP 500'))
    render(<ReconResults engagementId="eng-1" runId="run-1" />)
    expect(await screen.findByText(/results HTTP 500/)).toBeInTheDocument()
  })
})
