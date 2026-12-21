import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { api } from '../../lib/api'
import type { HostRow } from '../../lib/types'
import { installVirtualViewport } from '../../test/virtualize'
import { Hosts } from './Hosts'

vi.mock('../../lib/api', () => {
  class ApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.name = 'ApiError'
      this.status = status
    }
  }
  return { ApiError, api: { listHosts: vi.fn() } }
})

const scanned: HostRow = {
  asset: { id: 'asset-1', kind: 'host', key: 'machine-id/abc', name: 'web01', attributes: { os: 'linux', os_version: '12', packages: '412' } },
  engagementId: 'ctx-1',
  packages: 412,
  recordedAt: '2026-09-05T09:00:00Z',
  lastScan: { jobId: 'job-1', status: 'succeeded', stage: 'done', error: '', startedAt: '2026-09-05T09:00:00Z', finishedAt: '2026-09-05T09:02:00Z' },
  summary: { total: 3, critical: 1, high: 2, medium: 0, low: 0, info: 0, fixable: 2, kev: 1 },
}

const quiet: HostRow = {
  asset: { id: 'asset-2', kind: 'host', key: 'hostname/db01', name: 'db01', attributes: { os: 'linux', degraded: 'true', packages: '0' } },
  engagementId: '',
  packages: 0,
  recordedAt: null,
  lastScan: null,
  summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, fixable: 0, kev: 0 },
}

function renderPage() {
  return render(<MemoryRouter><Hosts /></MemoryRouter>)
}

describe('Hosts', () => {
  let restoreViewport: () => void
  beforeEach(() => {
    vi.resetAllMocks()
    restoreViewport = installVirtualViewport()
  })
  afterEach(() => restoreViewport())

  it('keeps the table frame while the list is in flight', () => {
    vi.mocked(api.listHosts).mockReturnValue(new Promise(() => {}))
    renderPage()
    expect(screen.getByLabelText('Loading')).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Hosts' })).toBeInTheDocument()
  })

  it('lists hosts with their severity counts, scan state and fleet totals', async () => {
    vi.mocked(api.listHosts).mockResolvedValue([scanned, quiet])
    renderPage()
    expect(await screen.findByText('web01')).toBeInTheDocument()
    expect(screen.getByText('machine-id/abc')).toBeInTheDocument()
    expect(screen.getByText(/linux 12/)).toBeInTheDocument()
    expect(screen.getByText('Scanned')).toBeInTheDocument()
    expect(screen.getByText('db01')).toBeInTheDocument()
    // db01 reported no packages: the scan badge and the package cell both say so.
    expect(screen.getByText('No package inventory')).toBeInTheDocument()
    expect(screen.getByText(/^none/)).toBeInTheDocument()
    // The fleet strip: 2 hosts, 1 with findings, 1 critical, 2 high, 1 KEV, 1 without inventory.
    expect(screen.getByLabelText('Hosts: 2')).toBeInTheDocument()
    expect(screen.getByLabelText('With findings: 1')).toBeInTheDocument()
    expect(screen.getByLabelText('Critical: 1')).toBeInTheDocument()
    expect(screen.getByLabelText('High: 2')).toBeInTheDocument()
    expect(screen.getByLabelText('Known exploited: 1')).toBeInTheDocument()
    expect(screen.getByLabelText('Inventory issues: 1')).toBeInTheDocument()
    expect(screen.getByRole('row', { name: 'Open host web01' })).toBeInTheDocument()
    expect(screen.getByText(/Last package set recorded/)).toBeInTheDocument()
  })

  it('shows a single host with singular toolbar and footer labels', async () => {
    vi.mocked(api.listHosts).mockResolvedValue([scanned])
    renderPage()
    expect(await screen.findByText('web01')).toBeInTheDocument()
    expect(screen.getByText('1 host')).toBeInTheDocument()
    expect(screen.getByText('1 row')).toBeInTheDocument()
  })

  it('shows the worker wait in the list even when the host already has findings', async () => {
    vi.mocked(api.listHosts).mockResolvedValue([{
      ...scanned, lastScan: { ...scanned.lastScan!, status: 'running', stage: 'queued', finishedAt: null },
    }])
    renderPage()
    expect(await screen.findByText('Waiting for worker')).toBeInTheDocument()
    expect(screen.queryByText('Scanning')).not.toBeInTheDocument()
    expect(screen.queryByTitle('Recorded and scanned')).not.toBeInTheDocument()
    expect(screen.getByLabelText('With findings: 1')).toBeInTheDocument()
  })

  it('filters by state and by search', async () => {
    vi.mocked(api.listHosts).mockResolvedValue([scanned, quiet])
    renderPage()
    await screen.findByText('web01')
    fireEvent.click(screen.getByRole('button', { name: 'No inventory' }))
    expect(screen.queryByText('web01')).not.toBeInTheDocument()
    expect(screen.getByText('db01')).toBeInTheDocument()
    expect(screen.getByText('1 of 2 hosts')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'All' }))
    fireEvent.change(screen.getByLabelText('Search hosts'), { target: { value: 'machine-id/abc' } })
    expect(screen.getByText('web01')).toBeInTheDocument()
    expect(screen.queryByText('db01')).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Search hosts'), { target: { value: 'nothing-matches' } })
    expect(screen.getByText('No hosts match')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'No inventory' }))
    fireEvent.click(screen.getByRole('button', { name: 'Clear filters' }))
    expect(screen.getByText('web01')).toBeInTheDocument()
    expect(screen.getByText('db01')).toBeInTheDocument()
    expect(screen.getByLabelText('Search hosts')).toHaveValue('')
  })

  it('shows the empty state inside the table frame when no host is inventoried', async () => {
    vi.mocked(api.listHosts).mockResolvedValue([])
    renderPage()
    expect(await screen.findByText('No hosts received yet')).toBeInTheDocument()
    expect(screen.getByText(/appears after an enrolled synapse-agent posts its first inventory/)).toBeInTheDocument()
    // Package matching is a separate job, so the copy must not promise results on the first sync.
    expect(screen.getByText(/separate scan that runs when a worker picks it up/)).toBeInTheDocument()
    expect(screen.queryByText(/same sync/)).not.toBeInTheDocument()
    expect(screen.queryByText('No hosts match')).not.toBeInTheDocument()
    expect(screen.queryByText('Could not load hosts')).not.toBeInTheDocument()
    const search = screen.getByRole('textbox', { name: 'Search hosts' })
    expect(search).toHaveAttribute('placeholder', 'Search hosts')
    expect(search).toHaveAccessibleDescription('Matches host, machine ID, agent, OS, and cloud instance.')
    expect(screen.getByText('Matches host, machine ID, agent, OS, and cloud instance.')).toBeVisible()
  })

  it('opens fleet agents from the empty state', async () => {
    vi.mocked(api.listHosts).mockResolvedValue([])
    render(
      <MemoryRouter initialEntries={['/fleet/hosts']}>
        <Routes>
          <Route path="/fleet/hosts" element={<Hosts />} />
          <Route path="/fleet" element={<p>Fleet agents page</p>} />
        </Routes>
      </MemoryRouter>,
    )
    fireEvent.click(await screen.findByRole('button', { name: 'Open fleet agents' }))
    expect(await screen.findByText('Fleet agents page')).toBeInTheDocument()
  })

  it('supports keyboard focus across the search input and filters', async () => {
    const user = userEvent.setup()
    vi.mocked(api.listHosts).mockResolvedValue([])
    renderPage()
    await screen.findByText('No hosts received yet')

    const search = screen.getByRole('textbox', { name: 'Search hosts' })
    const allFilter = screen.getByRole('button', { name: 'All' })
    const withFindings = screen.getByRole('button', { name: 'With findings' })

    await user.tab()
    expect(search).toHaveFocus()
    await user.tab()
    expect(allFilter).toHaveFocus()
    await user.tab()
    expect(withFindings).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(withFindings).toHaveAttribute('aria-pressed', 'true')
  })

  it('searches by OS and cloud instance and restores all rows when cleared', async () => {
    const user = userEvent.setup()
    const ubuntuHost: HostRow = {
      ...scanned,
      asset: {
        ...scanned.asset,
        attributes: {
          ...scanned.asset.attributes,
          os: 'ubuntu',
          os_version: '24.04',
          cloud_instance: 'i-0a1b2c3d4e5f',
        },
      },
    }
    const alpineHost: HostRow = {
      ...quiet,
      asset: {
        ...quiet.asset,
        attributes: {
          ...quiet.asset.attributes,
          os: 'alpine',
          os_version: '3.20',
          cloud_instance: 'gce-998877',
        },
      },
    }
    vi.mocked(api.listHosts).mockResolvedValue([ubuntuHost, alpineHost])
    renderPage()
    await screen.findByText('web01')

    const search = screen.getByRole('textbox', { name: 'Search hosts' })
    await user.type(search, 'ubuntu 24.04')
    expect(screen.getByText('web01')).toBeInTheDocument()
    expect(screen.queryByText('db01')).not.toBeInTheDocument()
    expect(screen.getByText('1 of 2 hosts')).toBeInTheDocument()

    await user.clear(search)
    await user.type(search, 'gce-998877')
    expect(screen.queryByText('web01')).not.toBeInTheDocument()
    expect(screen.getByText('db01')).toBeInTheDocument()
    expect(screen.getByText('1 of 2 hosts')).toBeInTheDocument()

    await user.clear(search)
    expect(screen.getByText('web01')).toBeInTheDocument()
    expect(screen.getByText('db01')).toBeInTheDocument()
    expect(screen.getByText('2 hosts')).toBeInTheDocument()
  })

  it('explains the disabled feature on a 404', async () => {
    vi.mocked(api.listHosts).mockRejectedValue(new Error('HTTP 404: not found'))
    renderPage()
    await waitFor(() => expect(screen.getByText(/SYNAPSE_FLEET_HOST_INGEST_ENABLED/)).toBeInTheDocument())
  })

  it('shows a framed error with the cause and a retry on any other failure', async () => {
    vi.mocked(api.listHosts).mockRejectedValue(new Error('HTTP 500: boom'))
    renderPage()
    expect(await screen.findByText('Could not load hosts')).toBeInTheDocument()
    expect(screen.getByText(/HTTP 500: boom/)).toBeInTheDocument()
    expect(screen.getByRole('alert')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument()
  })
})
