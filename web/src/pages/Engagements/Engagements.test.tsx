import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { Sidebar } from '../../components/layout/Sidebar'
import { api } from '../../lib/api'
import { Engagements, NewEngagement } from '.'
import type { Engagement } from '../../lib/types'

vi.mock('../../lib/api', () => ({
  api: {
    listEngagements: vi.fn(),
    // The sidebar probes the optional-subsystem catalog; null means "report nothing, show everything".
    listCapabilities: vi.fn().mockResolvedValue(null),
    listBusinessAssets: vi.fn(),
    createEngagement: vi.fn(),
    createEngagementFromSource: vi.fn(),
    startScan: vi.fn(),
    importBundle: vi.fn(),
    transitionEngagement: vi.fn(),
  },
}))

describe('Engagements', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.listBusinessAssets).mockResolvedValue({
      items: [
        {
          id: 'a1',
          key: 'mobile',
          name: 'Mobile Banking',
          description: '',
          type: 'application',
          criticality: 'critical',
          lifecycle: 'active',
          owner: 'Mobile Team',
          metadata: {},
          version: 1,
          createdAt: null,
          updatedAt: null,
        },
      ],
      total: 1,
      limit: 200,
      offset: 0,
    })
  })

  it('keeps the Engagements page focused on the assessment queue', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements']}>
        <Engagements />
      </MemoryRouter>,
    )

    expect(screen.getByRole('heading', { name: 'Engagements' })).toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Engagement details' })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'New Engagement' })).toHaveAttribute('href', '/engagements/new')
  })

  it('renders creation separately and preselects the Asset from query parameters', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements/new?assetId=a1']}>
        <NewEngagement />
      </MemoryRouter>,
    )

    expect(screen.getByRole('heading', { name: 'New Engagement' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Engagement details' })).toBeInTheDocument()
    expect((await screen.findAllByText('Mobile Banking (mobile)')).length).toBeGreaterThan(0)
    await waitFor(() => expect(api.listBusinessAssets).toHaveBeenCalledWith('limit=200'))
  })

  it('navigates to the dedicated creation route from the sidebar', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements']}>
        <Sidebar />
        <Routes>
          <Route path="/engagements" element={<Engagements />} />
          <Route path="/engagements/new" element={<NewEngagement />} />
        </Routes>
      </MemoryRouter>,
    )

    await screen.findByText('No engagements yet')
    const newEngagementLinks = screen.getAllByRole('link', { name: 'New Engagement' })
    fireEvent.click(newEngagementLinks[0])
    expect(await screen.findByRole('heading', { name: 'New Engagement' })).toBeInTheDocument()
  })

  it('uploads a source package, creates the engagement, and starts its scan', async () => {
    const created = {
      id: 'eng-upload', name: 'Uploaded assessment', client: '', status: 'draft',
      inScope: [{ kind: 'repo', value: `uploaded-source/sha256/${'b'.repeat(64)}` }], outOfScope: [],
      authorizedFrom: null, authorizedTo: null, roe: { allowedToolClasses: [], blackouts: [] },
      liveReconEnabled: false, requiresExplicitExecutionAuthorization: false, createdAt: '2026-08-28T00:00:00Z', businessAssetId: '',
    }
    vi.mocked(api.createEngagementFromSource).mockResolvedValue(created)
    vi.mocked(api.startScan).mockResolvedValue({
      id: 'scan-upload', engagementId: created.id, target: created.inScope[0].value, kind: 'upload',
      status: 'running', stage: 'queued', progress: 0, error: '', startedAt: null, finishedAt: null, debugEvents: [],
    })

    render(
      <MemoryRouter initialEntries={['/engagements/new']}>
        <Routes>
          <Route path="/engagements/new" element={<NewEngagement />} />
          <Route path="/engagements/:id" element={<div>Uploaded engagement detail</div>} />
        </Routes>
      </MemoryRouter>,
    )

    fireEvent.change(screen.getByLabelText(/Name/), { target: { value: 'Uploaded assessment' } })
    fireEvent.click(screen.getByRole('radio', { name: /Upload package/i }))
    fireEvent.change(screen.getByLabelText('Source package'), {
      target: { files: [new File(['archive'], 'source.tar.gz', { type: 'application/gzip' })] },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Create & Scan' }))

    await waitFor(() => expect(api.createEngagementFromSource).toHaveBeenCalled())
    expect(api.startScan).toHaveBeenCalledWith('eng-upload', '', 'upload')
    expect(await screen.findByText('Uploaded engagement detail')).toBeInTheDocument()
  })

  const engagementRow = (id: string, name: string, status: string) => ({
    id,
    name,
    client: 'Acme',
    status,
    inScope: [{ kind: 'repo', value: `github.com/acme/${id}` }],
    outOfScope: [],
    authorizedFrom: null,
    authorizedTo: null,
    roe: { allowedToolClasses: [], blackouts: [] },
    liveReconEnabled: false,
    requiresExplicitExecutionAuthorization: false,
    createdAt: '2026-08-20T10:00:00Z',
    businessAssetId: 'a1',
  })

  const renderList = () =>
    render(
      <MemoryRouter initialEntries={['/engagements']}>
        <Engagements />
      </MemoryRouter>,
    )

  it.each(['queued', 'retry'] as const)('polls a %s scan through claim and completion, retaining waiting state on read failure', async (queueState) => {
    const waiting: Engagement = {
      ...engagementRow('eng-1', 'Payment Gateway Audit', 'Active'),
      lastScanDate: '2026-12-25T10:00:00Z', lastScanStatus: 'running',
      lastScanStage: queueState === 'retry' ? 'deriving findings' : 'queued',
      lastScanQueueState: queueState,
    }
    let resolveClaim!: (value: Engagement[]) => void
    const claim = new Promise<Engagement[]>((resolve) => { resolveClaim = resolve })
    vi.mocked(api.listEngagements)
      .mockResolvedValueOnce([waiting])
      .mockRejectedValueOnce(new Error('Read unavailable'))
      .mockReturnValueOnce(claim)
      .mockResolvedValueOnce([{ ...waiting, lastScanQueueState: undefined, lastScanStatus: 'succeeded' }])
    vi.useFakeTimers()
    try {
      let view: ReturnType<typeof renderList>
      await act(async () => { view = renderList() })
      const label = queueState === 'retry' ? 'Retry queued' : 'Waiting for worker'
      expect(screen.getByText(label)).toBeInTheDocument()
      await act(() => vi.advanceTimersByTimeAsync(3000))
      expect(api.listEngagements).toHaveBeenCalledTimes(2)
      expect(screen.getByText(label)).toBeInTheDocument()
      expect(screen.getByText(/Could not refresh engagements: Read unavailable/)).toHaveTextContent('may be out of date')
      expect(screen.queryByText('Scanning')).not.toBeInTheDocument()
      await act(() => vi.advanceTimersByTimeAsync(3000))
      expect(screen.getByText(/Could not refresh engagements: Read unavailable/)).toBeInTheDocument()
      await act(() => vi.advanceTimersByTimeAsync(6000))
      expect(api.listEngagements).toHaveBeenCalledTimes(3)
      await act(async () => { resolveClaim([{ ...waiting, lastScanQueueState: 'claimed', lastScanStage: 'generating SBOM' }]) })
      expect(screen.queryByText(/Could not refresh engagements/)).not.toBeInTheDocument()
      expect(screen.getByText('Scanning')).toBeInTheDocument()
      expect(screen.queryByText(label)).not.toBeInTheDocument()
      await act(() => vi.advanceTimersByTimeAsync(3000))
      expect(screen.getByText('Scanned')).toBeInTheDocument()
      expect(api.listEngagements).toHaveBeenCalledTimes(4)
      await act(() => vi.advanceTimersByTimeAsync(9000))
      expect(api.listEngagements).toHaveBeenCalledTimes(4)
      expect(api.listBusinessAssets).toHaveBeenCalledTimes(1)
      view!.unmount()
    } finally {
      vi.useRealTimers()
    }
  })

  it('shows the error and a retry after a failed first load, without totals or the empty state', async () => {
    vi.mocked(api.listEngagements)
      .mockRejectedValueOnce(new Error('Cannot reach the API'))
      .mockResolvedValueOnce([engagementRow('eng-1', 'Payment Gateway Audit', 'Active')])

    renderList()

    expect(await screen.findByText('Could not load engagements: Cannot reach the API')).toBeInTheDocument()
    expect(screen.queryByText('No engagements yet')).not.toBeInTheDocument()
    expect(screen.queryByText(/engagements? found/)).not.toBeInTheDocument()
    expect(screen.queryByRole('region', { name: 'Engagement summary' })).not.toBeInTheDocument()
    expect(screen.queryByText('Total')).not.toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))

    expect(await screen.findByText('Payment Gateway Audit')).toBeInTheDocument()
    expect(screen.queryByText(/Could not load engagements/)).not.toBeInTheDocument()
    expect(api.listEngagements).toHaveBeenCalledTimes(2)
  })

  it('keeps the last list and says it may be out of date when a later refresh fails', async () => {
    vi.mocked(api.listEngagements)
      .mockResolvedValueOnce([
        engagementRow('eng-1', 'Payment Gateway Audit', 'Active'),
        engagementRow('eng-2', 'Legacy Portal Test', 'Draft'),
      ])
      .mockRejectedValueOnce(new Error('Cannot reach the API'))
    vi.mocked(api.transitionEngagement).mockResolvedValue(undefined as never)

    renderList()
    expect(await screen.findByText('Payment Gateway Audit')).toBeInTheDocument()

    // Archiving refreshes the list; the refresh is the request that fails.
    fireEvent.click(screen.getAllByRole('button', { name: 'Actions for engagement' })[0])
    fireEvent.click(await screen.findByRole('menuitem', { name: /Archive/ }))
    fireEvent.click(await screen.findByRole('button', { name: 'Archive' }))

    const notice = await screen.findByText(/Could not refresh engagements: Cannot reach the API/)
    expect(notice).toHaveTextContent('may be out of date')
    expect(screen.getByText('Payment Gateway Audit')).toBeInTheDocument()
    expect(screen.getByText('Legacy Portal Test')).toBeInTheDocument()
    expect(screen.getByText('2 engagements found')).toBeInTheDocument()
    expect(screen.queryByText('No engagements yet')).not.toBeInTheDocument()
    expect(api.listEngagements).toHaveBeenCalledTimes(2)
  })

  it('still shows the empty state for an account with no engagements', async () => {
    vi.mocked(api.listEngagements).mockResolvedValue([])

    renderList()

    expect(await screen.findByText('No engagements yet')).toBeInTheDocument()
    expect(screen.getByText('0 engagements found')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.queryByText(/Could not (load|refresh) engagements/)).not.toBeInTheDocument()
  })

  it('renders engagement rows and supports searching and filtering', async () => {
    vi.mocked(api.listEngagements).mockResolvedValue([
      {
        id: 'eng-1',
        name: 'Payment Gateway Audit',
        client: 'Acme Payments',
        status: 'Active',
        inScope: [{ kind: 'repo', value: 'github.com/acme/payment-service' }],
        outOfScope: [],
        authorizedFrom: null,
        authorizedTo: null,
        roe: { allowedToolClasses: [], blackouts: [] },
        liveReconEnabled: false,
        requiresExplicitExecutionAuthorization: false,
        createdAt: '2026-08-20T10:00:00Z',
        businessAssetId: 'a1',
      },
      {
        id: 'eng-2',
        name: 'Legacy Portal Test',
        client: 'Legacy Inc',
        status: 'Draft',
        inScope: [{ kind: 'url', value: 'https://legacy.portal.io' }],
        outOfScope: [],
        authorizedFrom: null,
        authorizedTo: null,
        roe: { allowedToolClasses: [], blackouts: [] },
        liveReconEnabled: false,
        requiresExplicitExecutionAuthorization: false,
        createdAt: '2026-08-10T10:00:00Z',
        businessAssetId: '',
      },
    ])

    render(
      <MemoryRouter initialEntries={['/engagements']}>
        <Engagements />
      </MemoryRouter>,
    )

    expect(await screen.findByText('Payment Gateway Audit')).toBeInTheDocument()
    expect(screen.getByText('Legacy Portal Test')).toBeInTheDocument()
    expect(screen.getByText('github.com/acme/payment-service')).toBeInTheDocument()

    // Test Search
    const searchInput = screen.getByPlaceholderText('Search engagements...')
    fireEvent.change(searchInput, { target: { value: 'Payment' } })

    await waitFor(() => {
      expect(screen.getByText('Payment Gateway Audit')).toBeInTheDocument()
      expect(screen.queryByText('Legacy Portal Test')).not.toBeInTheDocument()
    })

    // Test Clear
    const clearButton = screen.getByRole('button', { name: 'Clear filters' })
    fireEvent.click(clearButton)

    await waitFor(() => {
      expect(screen.getByText('Payment Gateway Audit')).toBeInTheDocument()
      expect(screen.getByText('Legacy Portal Test')).toBeInTheDocument()
    })
  })
})
