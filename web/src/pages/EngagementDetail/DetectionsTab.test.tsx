import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { DetectionsTab } from './DetectionsTab'

vi.mock('../../lib/api', () => ({
  api: {
    me: vi.fn(),
    listEngagementDetections: vi.fn(),
    correlateEngagement: vi.fn(),
  },
}))

const AUTOMATIC = /When incident correlation is enabled, it runs automatically once a batch completes at least one detection\. Pending detections can trigger a later run when missing telemetry arrives/
const BUTTON = /While it is enabled, the Correlate button also runs one step right away/

function renderTab(role: string) {
  vi.mocked(api.me).mockResolvedValue({ role } as never)
  vi.mocked(api.listEngagementDetections).mockResolvedValue({ detections: [], fieldScope: 'full' })
  render(<MemoryRouter><DetectionsTab engagementId="eng-1" /></MemoryRouter>)
}

describe('DetectionsTab correlation note', () => {
  beforeEach(() => vi.resetAllMocks())

  it('says that correlation runs by itself and what the button adds', async () => {
    renderTab('consultant')
    expect(await screen.findByRole('button', { name: /Correlate/ })).toBeInTheDocument()
    expect(screen.getByText(AUTOMATIC)).toHaveTextContent(BUTTON)
    expect(screen.queryByText(/never auto-runs|operator-triggered/)).not.toBeInTheDocument()
    expect(screen.getByText(/ships a signed detection batch\. When incident correlation is enabled, it folds them into incidents/)).toBeInTheDocument()
  })

  it('does not describe a button that the role cannot see', async () => {
    renderTab('viewer')
    expect(await screen.findByText('No detections')).toBeInTheDocument()
    await waitFor(() => expect(api.me).toHaveBeenCalled())
    expect(screen.queryByRole('button', { name: /Correlate/ })).not.toBeInTheDocument()
    expect(screen.getByText(AUTOMATIC)).not.toHaveTextContent(BUTTON)
  })

  it('shows why a step was refused when correlation is off', async () => {
    vi.mocked(api.correlateEngagement).mockRejectedValue(new Error('not found'))
    renderTab('admin')
    fireEvent.click(await screen.findByRole('button', { name: /Correlate/ }))
    expect(await screen.findByText(/not found/)).toBeInTheDocument()
    expect(screen.queryByText(/incidents? created/)).not.toBeInTheDocument()
  })

  it('reports what the button added', async () => {
    vi.mocked(api.correlateEngagement).mockResolvedValue({ created: [], reassessed: 0, reassessFailed: 0 })
    renderTab('admin')
    fireEvent.click(await screen.findByRole('button', { name: /Correlate/ }))
    expect(await screen.findByText('0 incidents created')).toBeInTheDocument()
    expect(api.correlateEngagement).toHaveBeenCalledWith('eng-1')
  })
})
