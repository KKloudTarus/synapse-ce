import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { SIEMSink, SIEMStatus } from '../../lib/api'
import { SIEM, SIEM_PROVIDER_FIELDS, SIEM_PROVIDER_OPTIONS } from './SIEM'

vi.mock('../../lib/api', () => ({
  api: {
    me: vi.fn(),
    listSIEMSinks: vi.fn(),
    siemSinkStatus: vi.fn(),
    createSIEMSink: vi.fn(),
    testSIEMSink: vi.fn(),
    pauseSIEMSink: vi.fn(),
    resumeSIEMSink: vi.fn(),
  },
  ApiError: class ApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  },
}))

import { ApiError, api } from '../../lib/api'

const blockedSink: SIEMSink = {
  id: 'sink-blocked',
  tenant_id: 'tenant-a',
  name: 'Blocked collector',
  provider: 'splunk_hec',
  origin: 'https://splunk.example:8088',
  target: '/services/collector/event',
  data_class: 'signal',
  ack_mode: 'hec_acceptance',
  indexer_ack_supported: false,
  paused: false,
  enabled: true,
  generation: 1,
  secret_version: 1,
  version: 4,
  channel: 'channel',
  blocked_reason: 'provider rejected a record',
  created_at: '2026-09-27T00:00:00Z',
  updated_at: '2026-09-27T00:00:00Z',
}

const activeSink: SIEMSink = { ...blockedSink, name: 'Audit stream', id: 'audit', blocked_reason: undefined }

function statusFor(sink: SIEMSink, lag = 0): SIEMStatus {
  return {
    sink,
    partitions: [{
      source: 'audit', caught_up: !lag, cursor: 'audit-17', lag_records: lag, backlog_age_seconds: lag ? 42 : 0,
      guarantee: sink.ack_mode, legacy_v1: true, coverage_note: 'Legacy v1 audit excluded.',
    }],
  }
}

describe('SIEM settings', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: vi.fn() })
    vi.mocked(api.me).mockResolvedValue({ role: 'admin' } as never)
  })

  it('shows a permission state for a reader', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'readonly' } as never)
    render(<SIEM />)
    expect(await screen.findByText('Administrator access required')).toBeInTheDocument()
    expect(api.listSIEMSinks).not.toHaveBeenCalled()
  })

  it('shows an empty stream list', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([])
    render(<SIEM />)
    expect(await screen.findByText('No SIEM destinations')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add sink' })).toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toBeInTheDocument()
    expect(SIEM_PROVIDER_OPTIONS).toContainEqual({ value: 'microsoft_sentinel', label: 'Microsoft Sentinel' })
    expect(SIEM_PROVIDER_FIELDS.microsoft_sentinel).toMatchObject({
      targetLabel: 'DCR / stream',
      targetPlaceholder: 'dcr-0123456789abcdef0123456789abcdef/Custom-SynapseSIEM',
      credentialLabel: 'Entra client credential JSON',
      targetHint: expect.stringContaining('Custom-'),
    })
    expect(screen.getByText(/not currently available/i)).toBeInTheDocument()
    expect(screen.queryByLabelText('Data class')).not.toBeInTheDocument()
  })

  it('shows the RFC 5424 TLS fields when syslog is selected', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([])
    render(<SIEM />)
    const provider = await screen.findByLabelText('Provider')
    fireEvent.click(provider)
    fireEvent.click(await screen.findByRole('option', { name: 'Syslog TLS (RFC 5424)' }))
    expect(screen.getByLabelText('Syslog TLS endpoint')).toHaveAttribute('placeholder', 'tls://syslog.example:6514')
    expect(screen.getByLabelText('Application name')).toHaveAttribute('placeholder', 'synapse')
    expect(screen.getByLabelText('TLS credential JSON')).toBeInTheDocument()
  })


  it('switches the form to Microsoft Sentinel and submits its contract', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([])
    vi.mocked(api.createSIEMSink).mockResolvedValue({ ...activeSink, name: 'Sentinel', provider: 'microsoft_sentinel', ack_mode: 'ingestion_acceptance' })
    render(<SIEM />)

    await screen.findByText('No SIEM destinations')
    fireEvent.click(screen.getByLabelText('Provider'))
    fireEvent.click(await screen.findByRole('option', { name: 'Microsoft Sentinel' }))

    expect(screen.getByLabelText('DCR / stream')).toBeRequired()
    expect(screen.getByPlaceholderText('dcr-0123456789abcdef0123456789abcdef/Custom-SynapseSIEM')).toBeInTheDocument()
    expect(screen.getByLabelText('Entra client credential JSON')).toHaveAttribute('type', 'password')
    expect(screen.getByText(/Custom- stream declaration/i)).toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Sentinel' } })
    fireEvent.change(screen.getByLabelText('HTTPS origin'), { target: { value: 'https://example.eastus-1.ingest.monitor.azure.com' } })
    fireEvent.change(screen.getByLabelText('DCR / stream'), { target: { value: 'dcr-0123456789abcdef0123456789abcdef/Custom-SynapseSIEM' } })
    fireEvent.change(screen.getByLabelText('Entra client credential JSON'), {
      target: { value: '{"tenant_id":"11111111-1111-4111-8111-111111111111","client_id":"22222222-2222-4222-8222-222222222222","client_secret":"secret-value"}' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Add sink' }))

    await waitFor(() => {
      expect(api.createSIEMSink).toHaveBeenCalledWith({
        name: 'Sentinel',
        provider: 'microsoft_sentinel',
        origin: 'https://example.eastus-1.ingest.monitor.azure.com',
        target: 'dcr-0123456789abcdef0123456789abcdef/Custom-SynapseSIEM',
        data_class: 'signal',
        secret: '{"tenant_id":"11111111-1111-4111-8111-111111111111","client_id":"22222222-2222-4222-8222-222222222222","client_secret":"secret-value"}',
      })
    })
    expect(await screen.findByRole('listitem', { name: 'Sentinel' })).toBeInTheDocument()
    expect(screen.queryByLabelText('Entra client credential JSON')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Add sink' }))
    expect(screen.getByLabelText('Name')).toHaveValue('')
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByLabelText('Name')).not.toBeInTheDocument()
  })

  it('shows an API permission-denied state', async () => {
    vi.mocked(api.listSIEMSinks).mockRejectedValue(new ApiError(403, 'forbidden'))
    render(<SIEM />)
    expect(await screen.findByText('Permission denied. This session cannot manage SIEM streams.')).toBeInTheDocument()
  })

  it('tests an existing SIEM sink through the connection-test API', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([blockedSink])
    vi.mocked(api.testSIEMSink).mockResolvedValue({ guarantee: 'hec_acceptance', result: 'accepted' })
    render(<SIEM />)
    expect(await screen.findByText('Blocked collector')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Test' }))
    await waitFor(() => {
      expect(api.testSIEMSink).toHaveBeenCalledWith('sink-blocked')
    })
    expect(await screen.findByRole('status')).toHaveTextContent('Test passed')
  })

  it('resumes a blocked sink that is not paused', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([blockedSink])
    vi.mocked(api.resumeSIEMSink).mockResolvedValue({ ...blockedSink, blocked_reason: undefined, version: 5 })
    render(<SIEM />)
    expect(await screen.findByText('provider rejected a record')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Pause' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Resume' }))
    await waitFor(() => {
      expect(api.resumeSIEMSink).toHaveBeenCalledWith('sink-blocked', 4)
    })
  })

  // #1358: an integration_admin runs existing sinks; adding one stays with administrators.
  it('lets an integration_admin pause and resume a sink but not add one', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'integration_admin' } as never)
    vi.mocked(api.listSIEMSinks).mockResolvedValue([blockedSink])
    vi.mocked(api.resumeSIEMSink).mockResolvedValue({ ...blockedSink, blocked_reason: undefined, version: 5 })
    vi.mocked(api.testSIEMSink).mockResolvedValue({ guarantee: 'hec_acceptance', result: 'accepted' })
    render(<SIEM />)
    expect(await screen.findByText('Blocked collector')).toBeInTheDocument()
    expect(screen.getByText(/Only tenant administrators can add a sink/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add sink' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Test' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Test passed')
    expect(api.testSIEMSink).toHaveBeenCalledWith('sink-blocked')
    fireEvent.click(screen.getByRole('button', { name: 'Resume' }))
    await waitFor(() => expect(api.resumeSIEMSink).toHaveBeenCalledWith('sink-blocked', 4))
  })

  it('separates a failed test from the acknowledgement condition and the other destination', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([activeSink, blockedSink])
    vi.mocked(api.testSIEMSink).mockResolvedValueOnce({ guarantee: 'hec_acceptance', result: 'accepted' })
      .mockRejectedValueOnce(new ApiError(503, 'Collector unavailable'))
      .mockResolvedValueOnce({ guarantee: 'hec_acceptance', result: 'accepted' })
    render(<SIEM />)
    const first = within(await screen.findByRole('listitem', { name: activeSink.name }))
    const second = within(screen.getByRole('listitem', { name: blockedSink.name }))
    expect(first.getByText('No test run on this page.')).toBeInTheDocument()
    expect(first.getByText(/Success requires Splunk HEC to accept the HTTP batch/)).toBeInTheDocument()
    expect(screen.queryByText(/Splunk accepted the HTTP batch/)).not.toBeInTheDocument()
    fireEvent.click(first.getByRole('button', { name: 'Test' }))
    expect(await first.findByRole('status')).toHaveTextContent('Test passed')
    expect(first.getByRole('time')).toHaveAttribute('datetime')
    fireEvent.click(second.getByRole('button', { name: 'Test' }))
    const failure = await second.findByRole('alert')
    expect(failure).toHaveTextContent('Test failed')
    expect(failure).toHaveTextContent('Collector unavailable')
    expect(failure).toHaveTextContent('503')
    expect(second.getByRole('time')).toHaveAttribute('datetime')
    expect(second.queryByText(/Test passed/)).not.toBeInTheDocument()
    expect(first.getByRole('status')).toHaveTextContent('Test passed')
    fireEvent.click(second.getByRole('button', { name: 'Test' }))
    expect(await second.findByRole('status')).toHaveTextContent('Test passed')
    expect(second.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('keeps an unsuccessful test response out of the success state', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([activeSink])
    vi.mocked(api.testSIEMSink).mockResolvedValue({ guarantee: 'hec_acceptance', result: 'rejected' })
    render(<SIEM />)
    fireEvent.click(await screen.findByRole('button', { name: 'Test' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Test failed')
    expect(screen.queryByText(/Test passed/)).not.toBeInTheDocument()
  })

  it('keeps the newest status and never assigns a previous test to a changed destination', async () => {
    const changed = { ...activeSink, generation: 2, version: 7, origin: 'https://new.example' }
    vi.mocked(api.listSIEMSinks).mockResolvedValue([activeSink])
    vi.mocked(api.testSIEMSink).mockResolvedValue({ guarantee: 'hec_acceptance', result: 'accepted' })
    vi.mocked(api.siemSinkStatus).mockResolvedValueOnce(statusFor(changed)).mockResolvedValueOnce(statusFor(activeSink))
    render(<SIEM />)
    fireEvent.click(await screen.findByRole('button', { name: 'Test' }))
    expect(await screen.findByRole('status')).toHaveTextContent('Test passed')
    fireEvent.click(screen.getByRole('button', { name: 'Status' }))
    expect(await screen.findByText(/new\.example/)).toBeInTheDocument()
    expect(screen.queryByText(/Test passed/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh status' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('out of date')
    expect(screen.getByText(/new\.example/)).toBeInTheDocument()
  })

  it('prevents duplicate tests while preserving access to other destinations', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([activeSink, blockedSink])
    let finish!: (value: { result: string; guarantee: string }) => void
    vi.mocked(api.testSIEMSink).mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
    render(<SIEM />)
    const first = within(await screen.findByRole('listitem', { name: activeSink.name }))
    const test = first.getByRole('button', { name: 'Test' })
    fireEvent.click(test)
    expect(test).toBeDisabled()
    expect(within(screen.getByRole('listitem', { name: blockedSink.name })).getByRole('button', { name: 'Test' })).toBeEnabled()
    fireEvent.click(test)
    expect(api.testSIEMSink).toHaveBeenCalledTimes(1)
    await act(async () => { finish({ result: 'accepted', guarantee: 'hec_acceptance' }) })
    expect(test).toBeEnabled()
  })

  it('keeps the latest version after pause and ignores an older status response', async () => {
    const paused = { ...activeSink, paused: true, version: 5 }
    vi.mocked(api.listSIEMSinks).mockResolvedValue([activeSink])
    let finish!: (value: SIEMStatus) => void
    vi.mocked(api.siemSinkStatus).mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
      .mockResolvedValueOnce(statusFor(paused, 8)).mockResolvedValue(statusFor({ ...activeSink, version: 6 }))
    vi.mocked(api.pauseSIEMSink).mockResolvedValue(paused)
    vi.mocked(api.resumeSIEMSink).mockResolvedValue({ ...activeSink, version: 6 })
    render(<SIEM />)
    fireEvent.click(await screen.findByRole('button', { name: 'Status' }))
    expect(api.siemSinkStatus).toHaveBeenCalledWith('audit')
    fireEvent.click(screen.getByRole('button', { name: 'Pause' }))
    expect(await screen.findByText('Paused')).toBeInTheDocument()
    expect(await screen.findByText('8 records behind')).toBeInTheDocument()
    expect(screen.getByText('audit-17')).toBeInTheDocument()
    expect(screen.getByText(/42 s/)).toBeInTheDocument()
    expect(screen.getByText('Legacy v1 audit excluded.')).toBeInTheDocument()
    await act(async () => { finish(statusFor(activeSink, 99)) })
    expect(screen.getByText('8 records behind')).toBeInTheDocument()
    expect(screen.queryByText('99 records behind')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Resume' }))
    expect(await screen.findByText('Caught up')).toBeInTheDocument()
    expect(api.pauseSIEMSink).toHaveBeenCalledWith('audit', 4)
    expect(api.resumeSIEMSink).toHaveBeenCalledWith('audit', 5)
  })

  it('shows status errors and the refreshed version only under the selected destination', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([blockedSink, activeSink])
    const newer = { ...activeSink, paused: true, version: 8 }
    vi.mocked(api.siemSinkStatus).mockRejectedValueOnce(new Error('Status unavailable'))
      .mockResolvedValue(statusFor(newer))
    vi.mocked(api.resumeSIEMSink).mockRejectedValueOnce(new Error('Unable to resume'))
    render(<SIEM />)
    const row = within(await screen.findByRole('listitem', { name: activeSink.name }))
    fireEvent.click(row.getByRole('button', { name: 'Status' }))
    expect(await row.findByRole('alert')).toHaveTextContent('Status unavailable')
    fireEvent.click(row.getByRole('button', { name: 'Refresh status' }))
    expect(await row.findByText('Caught up')).toBeInTheDocument()
    expect(row.getByText('Paused')).toBeInTheDocument()
    fireEvent.click(row.getByRole('button', { name: 'Resume' }))
    expect(await row.findByRole('alert')).toHaveTextContent('Unable to resume')
    expect(api.resumeSIEMSink).toHaveBeenCalledWith('audit', 8)
    expect(within(screen.getByRole('listitem', { name: blockedSink.name })).queryByRole('alert')).not.toBeInTheDocument()
  })

  it.each([
    ['splunk_hec', 'indexer_ack', /Success requires Splunk indexer acknowledgement/],
    ['elasticsearch', 'bulk_item', /Success requires Elasticsearch to accept each item/],
    ['syslog_tls', 'transport_write', /Success requires a complete TLS frame write/],
    ['microsoft_sentinel', 'ingestion_acceptance', /Success requires the Sentinel Logs Ingestion API to return HTTP 204/],
  ] as const)('describes %s conditions before testing', async (provider, ack_mode, condition) => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([{ ...activeSink, provider, ack_mode }])
    render(<SIEM />)
    expect(await screen.findByText(condition)).toBeInTheDocument()
    expect(screen.queryByText(/Test passed/)).not.toBeInTheDocument()
    expect(api.testSIEMSink).not.toHaveBeenCalled()
  })

  it('clears sensitive and destination-specific fields on provider changes and prevents duplicate submissions', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue([])
    let reject!: (error: Error) => void
    vi.mocked(api.createSIEMSink).mockReturnValueOnce(new Promise((_, fail) => { reject = fail }))
    render(<SIEM />)
    fireEvent.change(await screen.findByLabelText('Name'), { target: { value: 'Logs' } })
    fireEvent.change(screen.getByLabelText('HTTPS origin'), { target: { value: 'https://collector.example' } })
    fireEvent.change(screen.getByLabelText('Collector path'), { target: { value: '/services/collector/event' } })
    fireEvent.change(screen.getByLabelText('Credential'), { target: { value: 'fixture' } })
    fireEvent.click(screen.getByLabelText('Provider'))
    fireEvent.click(await screen.findByRole('option', { name: 'Elasticsearch' }))
    expect(screen.getByLabelText('HTTPS origin')).toHaveValue('')
    expect(screen.getByLabelText('Index')).toHaveValue('')
    expect(screen.getByLabelText('Credential')).toHaveValue('')
    fireEvent.change(screen.getByLabelText('HTTPS origin'), { target: { value: 'https://elastic.example' } })
    fireEvent.change(screen.getByLabelText('Index'), { target: { value: 'events' } })
    fireEvent.change(screen.getByLabelText('Credential'), { target: { value: 'fixture' } })
    const add = screen.getByRole('button', { name: 'Add sink' })
    fireEvent.click(add)
    expect(add).toBeDisabled()
    fireEvent.click(add)
    await act(async () => { reject(new Error('Service unavailable')) })
    expect(api.createSIEMSink).toHaveBeenCalledTimes(1)
    expect(await screen.findByRole('alert')).toHaveTextContent('Service unavailable')
    expect(screen.getByLabelText('Credential')).toHaveValue('')
    expect(screen.getByLabelText('Index')).toHaveValue('events')
  })

  it('recovers from a permission lookup failure', async () => {
    vi.mocked(api.me).mockRejectedValueOnce(new Error('Session unavailable'))
    vi.mocked(api.listSIEMSinks).mockResolvedValue([])
    render(<SIEM />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Session unavailable')
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No SIEM destinations')).toBeInTheDocument()
  })

  it('shows a load error', async () => {
    vi.mocked(api.listSIEMSinks).mockRejectedValueOnce(new Error('database unavailable')).mockResolvedValue([])
    render(<SIEM />)
    expect(await screen.findByText('database unavailable')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No SIEM destinations')).toBeInTheDocument()
  })
})
