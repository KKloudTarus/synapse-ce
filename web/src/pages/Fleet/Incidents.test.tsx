import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import { api } from '../../lib/api'
import type { Capability, Incident } from '../../lib/types'
import { installVirtualViewport } from '../../test/virtualize'
import { Incidents } from './Incidents'

vi.mock('../../lib/api', () => ({ api: { listIncidents: vi.fn(), listCapabilities: vi.fn(), fleetCoverageSummary: vi.fn() } }))

function ingest(detection: boolean, telemetry: boolean): Capability[] {
  return [
    { key: 'fleet_detection_ingest', enabled: detection },
    { key: 'fleet_telemetry_ingest', enabled: telemetry },
  ].map((c) => ({ ...c, name: c.key, switch: '', requires: [], values: [], planned: false }))
}

const empty = { incidents: [], truncated: false }
const coverage = { agentsByState: {}, rowsByVerdict: { covered: 2, stale: 1 }, oldestPerCapability: {}, assetsWithoutAgent: 0 }

function incident(overrides: Partial<Incident>): Incident {
  return {
    id: 'inc-1',
    assetId: 'asset-1',
    title: 'Beaconing from web01',
    severity: 'high',
    state: 'open',
    disposition: 'unknown',
    risk: null,
    createdAt: '2026-09-05T08:00:00Z',
    updatedAt: '2026-09-05T09:00:00Z',
    ...overrides,
  } as unknown as Incident
}

const fixtures: Incident[] = [
  incident({ id: 'inc-1' }),
  incident({ id: 'inc-2', title: 'Credential access on db01', severity: 'critical', state: 'investigating', updatedAt: '2026-09-05T10:00:00Z' }),
  incident({ id: 'inc-3', title: 'Closed test incident', severity: 'low', state: 'resolved' }),
]

function renderPage() {
  return render(<MemoryRouter><Incidents /></MemoryRouter>)
}

describe('Incidents', () => {
  let restoreViewport: () => void
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.listIncidents).mockResolvedValue(empty)
    vi.mocked(api.listCapabilities).mockResolvedValue(ingest(true, true))
    vi.mocked(api.fleetCoverageSummary).mockResolvedValue(coverage)
    restoreViewport = installVirtualViewport()
  })
  afterEach(() => restoreViewport())

  it('shows the strip, the state chips with counts, and the table', async () => {
    vi.mocked(api.listIncidents).mockResolvedValue({ incidents: fixtures, truncated: false })
    renderPage()
    expect(await screen.findByText('Beaconing from web01')).toBeInTheDocument()
    expect(screen.getByLabelText('Open: 1')).toBeInTheDocument()
    expect(screen.getByLabelText('Critical unresolved: 1')).toBeInTheDocument()
    expect(screen.getByLabelText('In progress: 1')).toBeInTheDocument()
    expect(screen.getByLabelText('Resolved: 1')).toBeInTheDocument()
    expect(screen.getByText(/Last incident update/)).toBeInTheDocument()
    expect(screen.getByText('3 incidents')).toBeInTheDocument()

    // Filtering keeps the strip on the whole set and narrows the table.
    fireEvent.click(screen.getByRole('button', { name: /^Investigating/ }))
    expect(screen.getByText('Credential access on db01')).toBeInTheDocument()
    expect(screen.queryByText('Beaconing from web01')).not.toBeInTheDocument()
    expect(screen.getByText('1 incident')).toBeInTheDocument()
    expect(screen.getByLabelText('Open: 1')).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: /^Closed/ }))
    expect(screen.getByText('No closed incidents')).toBeInTheDocument()
    expect(screen.getByText('3 incidents in other states')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show all' }))
    expect(screen.getByText('Beaconing from web01')).toBeInTheDocument()
  })

  it('limits a filtered empty result to the loaded page', async () => {
    vi.mocked(api.listIncidents).mockResolvedValue({ incidents: fixtures, truncated: true })
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: /^Closed/ }))
    expect(screen.getByText('No closed incidents among the most recent records')).toBeInTheDocument()
    expect(screen.queryByText('No incident is in this state.')).not.toBeInTheDocument()
  })

  it('reports no records with Fleet coverage, even when telemetry alone is disabled', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(ingest(true, false))
    renderPage()
    expect(await screen.findByText('No incidents recorded')).toBeInTheDocument()
    expect(screen.getByText(/Detection ingest is enabled/)).toHaveTextContent(/Telemetry ingest is disabled/)
    expect(screen.getByText(/2 of 3/)).toBeInTheDocument()
    expect(screen.queryByText(/none open yet/i)).not.toBeInTheDocument()
  })

  it.each([false, true])('explains disabled detection ingest when telemetry is %s and links to Fleet by keyboard', async (telemetry) => {
    const user = userEvent.setup()
    vi.mocked(api.listCapabilities).mockResolvedValue(ingest(false, telemetry))
    renderPage()
    expect(await screen.findByText('Detection ingest is disabled')).toBeInTheDocument()
    expect(screen.queryByLabelText('Incident summary')).not.toBeInTheDocument()
    expect(screen.queryByRole('group', { name: /Filter incidents/ })).not.toBeInTheDocument()
    expect(screen.queryByText(/none open yet|No active incidents|No incidents recorded|0 incidents/)).not.toBeInTheDocument()
    const link = screen.getByRole('link', { name: 'View Fleet coverage' })
    expect(link).toHaveAttribute('href', '/fleet')
    await user.tab()
    expect(link).toHaveFocus()
  })

  it('keeps historical records and the ingest limitation through filtering', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(ingest(false, false))
    vi.mocked(api.listIncidents).mockResolvedValue({ incidents: fixtures, truncated: false })
    renderPage()
    expect(await screen.findByRole('row', { name: 'Open incident Beaconing from web01' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /^Closed/ }))
    expect(screen.getByText('No closed incidents')).toBeInTheDocument()
    expect(screen.getByText('Detection ingest is disabled')).toBeInTheDocument()
    expect(screen.getByText(/previously recorded/i)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Show all' }))
    expect(screen.getByText('Beaconing from web01')).toBeInTheDocument()
  })

  it('does not display zeros while Fleet status is loading', async () => {
    vi.mocked(api.listCapabilities).mockReturnValue(new Promise(() => {}))
    renderPage()
    await waitFor(() => expect(screen.queryByLabelText('Loading')).not.toBeInTheDocument())
    expect(screen.getByText('Checking Fleet status')).toBeInTheDocument()
    expect(screen.queryByLabelText('Incident summary')).not.toBeInTheDocument()
    expect(screen.queryByText('No incidents recorded')).not.toBeInTheDocument()
  })

  it('does not claim an empty list while the incident request is pending', async () => {
    vi.mocked(api.listIncidents).mockReturnValue(new Promise(() => {}))
    renderPage()
    await screen.findByText(/Detection ingest is enabled/)
    expect(screen.getByLabelText('Loading')).toBeInTheDocument()
    expect(screen.queryByText('No incidents recorded')).not.toBeInTheDocument()
  })

  it.each([null, []])('treats an unavailable or incomplete catalog as unknown and retries it', async (catalog) => {
    vi.mocked(api.listCapabilities).mockResolvedValueOnce(catalog)
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not verify detection ingest')
    expect(screen.queryByText('No incidents recorded')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Open: 0')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry Fleet status' }))
    expect(await screen.findByText('No incidents recorded')).toBeInTheDocument()
  })

  it('keeps historical records accessible when the capability request fails', async () => {
    vi.mocked(api.listCapabilities).mockRejectedValue(new Error('network down'))
    vi.mocked(api.listIncidents).mockResolvedValue({ incidents: fixtures, truncated: false })
    renderPage()
    expect(await screen.findByText('Beaconing from web01')).toBeInTheDocument()
    expect(screen.getByRole('alert')).toHaveTextContent('Could not verify detection ingest')
  })

  it('distinguishes coverage failure from an empty coverage report', async () => {
    vi.mocked(api.fleetCoverageSummary).mockRejectedValueOnce(new Error('HTTP 503')).mockResolvedValueOnce({ ...coverage, rowsByVerdict: {} })
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load Fleet coverage')
    expect(screen.queryByText('No incidents recorded')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Open: 0')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry Fleet status' }))
    expect(await screen.findByText('No incidents recorded')).toBeInTheDocument()
    expect(screen.getByText(/no coverage assessments/i)).toBeInTheDocument()
  })

  it('does not promise access to records when both requests fail and allows independent recovery', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValueOnce(null)
    vi.mocked(api.listIncidents).mockRejectedValueOnce(new Error('HTTP 500'))
    renderPage()
    expect(await screen.findByText('Could not load incidents')).toBeInTheDocument()
    expect(screen.getByText('Could not verify detection ingest')).toBeInTheDocument()
    expect(screen.queryByText(/remain available/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry Fleet status' }))
    expect(await screen.findByText(/Detection ingest is enabled/)).toBeInTheDocument()
    expect(screen.getByText('Could not load incidents')).toBeInTheDocument()
    expect(screen.queryByText('No incidents recorded')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No incidents recorded')).toBeInTheDocument()
  })

  it('shows a framed error with retry', async () => {
    vi.mocked(api.listIncidents).mockRejectedValueOnce(new Error('HTTP 500: boom')).mockResolvedValueOnce({ incidents: fixtures, truncated: false })
    renderPage()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load incidents')
    expect(screen.getByText(/HTTP 500: boom/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await waitFor(() => expect(screen.getByText('Beaconing from web01')).toBeInTheDocument())
  })
})
