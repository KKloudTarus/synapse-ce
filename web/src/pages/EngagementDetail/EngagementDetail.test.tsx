import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError } from '../../lib/api'
import type { AssessmentLifecycle } from '../../lib/types'
import { buildFinding } from '../../test/projectAnalysisFixtures'
import { TicketReturnLink } from '../Settings/TicketProviderNavigation'
import { EngagementDetail } from './index'

vi.mock('./components/FindingDetail', () => ({ FindingDetail: () => <div>Expanded finding detail</div> }))

vi.mock('../../lib/api', () => ({
  api: {
    getEngagement: vi.fn(),
    findings: vi.fn(),
    latestScan: vi.fn(),
    scanStatus: vi.fn(),
    importedSBOM: vi.fn(),
    uploadedSource: vi.fn(),
    startScan: vi.fn(),
    evidence: vi.fn(),
    listBusinessAssets: vi.fn(),
    assignEngagementAsset: vi.fn(),
    assessmentLifecycle: vi.fn(),
    listAssessmentClosureManifests: vi.fn(),
    me: vi.fn(),
    createRetest: vi.fn(),
    previewAssessmentRelationshipChange: vi.fn(),
    commitAssessmentRelationshipChange: vi.fn(),
    scanRuns: vi.fn(),
  },
  ApiError: class ApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  },
}))

const mockEngagement = {
  id: 'eng-123456',
  name: 'Acme Core Security Audit',
  client: 'Acme Corp',
  status: 'active',
  inScope: [{ kind: 'repo', value: 'github.com/acme/core-service' }],
  outOfScope: [],
  authorizedFrom: null,
  authorizedTo: null,
  roe: { allowedToolClasses: [], blackouts: [] },
  liveReconEnabled: false,
  requiresExplicitExecutionAuthorization: false,
  createdAt: '2026-08-15T00:00:00Z',
  businessAssetId: '',
}

const mockLifecycle: AssessmentLifecycle = {
  assessmentId: 'eng-123456',
  cycle: {
    id: 'cycle-1',
    name: 'Acme Core Security Audit',
    boundaryKind: 'standalone',
    businessAssetId: '',
    projectId: '',
    status: 'open',
    rootAssessmentId: 'eng-123456',
    selectedHeadAssessmentId: 'eng-123456',
    nextRetestNumber: 1,
    version: 1,
    createdAt: '2026-08-15T00:00:00Z',
    updatedAt: '2026-08-15T00:00:00Z',
    createdBy: 'operator',
    updatedBy: 'operator',
  },
  members: [{
    assessmentId: 'eng-123456',
    assessmentType: 'initial',
    predecessorAssessmentId: '',
    retestNumber: 0,
    relationshipVersion: 1,
    createdAt: '2026-08-15T00:00:00Z',
    createdBy: 'operator',
    archivedAt: null,
  }],
  branchHeads: [{
    assessmentId: 'eng-123456',
    assessmentType: 'initial',
    predecessorAssessmentId: '',
    retestNumber: 0,
    relationshipVersion: 1,
    createdAt: '2026-08-15T00:00:00Z',
    createdBy: 'operator',
    archivedAt: null,
  }],
}

function CurrentRoute() {
  const { pathname, search, hash } = useLocation()
  return <output data-testid="current-route">{pathname}{search}{hash}</output>
}

describe('EngagementDetail Page Shell', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.getEngagement).mockResolvedValue(mockEngagement)
    vi.mocked(api.findings).mockResolvedValue([])
    vi.mocked(api.latestScan).mockResolvedValue(null)
    vi.mocked(api.scanStatus).mockResolvedValue(null)
    vi.mocked(api.importedSBOM).mockResolvedValue(null as any)
    vi.mocked(api.uploadedSource).mockResolvedValue(null as any)
    vi.mocked(api.evidence).mockResolvedValue(null)
    vi.mocked(api.listBusinessAssets).mockResolvedValue({ items: [], total: 0, limit: 200, offset: 0 })
    vi.mocked(api.assessmentLifecycle).mockResolvedValue(mockLifecycle)
    vi.mocked(api.listAssessmentClosureManifests).mockResolvedValue([])
    vi.mocked(api.me).mockResolvedValue({ id: 'operator', name: 'Operator', role: 'member' })
    vi.mocked(api.scanRuns).mockResolvedValue([])
  })

  it('renders breadcrumb, engagement name, and status pill', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByRole('heading', { name: 'Acme Core Security Audit' })).toBeInTheDocument()
    expect(screen.getByLabelText('Breadcrumb')).toBeInTheDocument()
    expect(screen.getByText('Engagements')).toBeInTheDocument()
    expect(screen.getByText('Active')).toBeInTheDocument()
    expect(screen.getAllByTitle('github.com/acme/core-service').length).toBeGreaterThan(0)
  })

  it('tags an engagement when it has Vulnerability Intelligence findings', async () => {
    vi.mocked(api.findings).mockResolvedValue([{
      id: 'finding-vi-1', engagementId: 'eng-123456', title: 'Projected advisory', description: '', severity: 'critical',
      cvssVector: '', cwe: '', status: 'open', dedupKey: 'vi-1', kev: true, riskScore: 9.8, class: 'third_party',
      scope: 'in_scope', reachability: 'unknown', impact: '', priority: 1, assignee: '', version: 1, kind: 'sca',
      evidenceScore: 0, proposedBy: '', complianceControls: [], advisoryId: 'CVE-2026-12346', sources: ['nvd'],
    }])
    vi.mocked(api.latestScan).mockResolvedValue({
      target: 'sbom.json', scanMode: 'licenses', languages: [], components: [], dependencies: [], vulnerabilities: [],
      licenses: [], findings: [], toolVersions: {}, vulnDBSnapshot: '', debugEvents: [],
      completeness: { lockfiles: [], componentsTotal: 0, componentsResolved: 0, confident: true, warning: '' },
      licenseCoverage: { total: 0, detected: 0, unknown: 0, pct: 100 },
      manifest: { toolVersions: {}, vulnDBSnapshot: '', grypeDBVersion: '', correlationVersion: 1, sbomSha256: '', reproScore: 100, pinnedInputs: [], unpinnedInputs: [] },
      findingQuality: { rawFindings: 0, actionable: 0, background: 0, production: 0, development: 0, exampleTest: 0, thirdParty: 0, firstPartyHistorical: 0, versionCoveragePct: 100, pathCoveragePct: 100, confidence: 'high', byPriority: {} },
    })

    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes><Route path="/engagements/:id" element={<EngagementDetail />} /></Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByLabelText('Vulnerability Intelligence · 1 finding')).toBeInTheDocument()
    await waitFor(() => expect(api.latestScan).toHaveBeenCalled())
    expect(screen.getByLabelText('Vulnerability Intelligence · 1 finding')).toBeInTheDocument()
  })

  it('groups lifecycle below scan controls in the Engagement summary, before the content tabs', async () => {
    vi.mocked(api.me).mockResolvedValue({ id: 'operator', name: 'Operator', role: 'member', features: { assessmentLifecycleRead: true, assessmentLifecycleUIDefault: true } })
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes><Route path="/engagements/:id" element={<EngagementDetail />} /></Routes>
      </MemoryRouter>,
    )

    const lifecycle = await screen.findByRole('region', { name: 'Assessment lifecycle' })
    const summary = screen.getByRole('region', { name: 'Engagement summary' })
    expect(summary).toContainElement(screen.getByRole('heading', { level: 1, name: mockEngagement.name }))
    expect(summary).toContainElement(lifecycle)
    const scanButton = within(summary).getByRole('button', { name: 'Run scan' })
    expect(scanButton.compareDocumentPosition(lifecycle) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(lifecycle.compareDocumentPosition(screen.getByRole('tablist', { name: 'Engagement Views' })) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(lifecycle).getByRole('link', { name: 'Compare' })).toHaveAttribute('href', '/engagements/eng-123456/comparison')
    const disclosure = within(lifecycle).getByRole('button', { name: /Details & history/ })
    expect(disclosure).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByRole('list', { name: 'Assessment Cycle history' })).not.toBeInTheDocument()
    fireEvent.click(disclosure)
    expect(within(lifecycle).getByRole('list', { name: 'Assessment Cycle history' })).toBeInTheDocument()
  })

  it('does not add an empty lifecycle section when tenant UI rollout is disabled', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes><Route path="/engagements/:id" element={<EngagementDetail />} /></Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByRole('region', { name: 'Engagement summary' })).toBeInTheDocument()
    await waitFor(() => expect(api.me).toHaveBeenCalled())
    expect(screen.queryByRole('region', { name: 'Assessment lifecycle' })).not.toBeInTheDocument()
    expect(api.assessmentLifecycle).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Run scan' })).toBeInTheDocument()
  })

  it('renders accessible tabs and preserves unrelated fragments when switching tabs', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456#notes']}>
        <CurrentRoute />
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByRole('tablist', { name: 'Engagement Views' })).toBeInTheDocument()

    const findingsTab = screen.getByRole('tab', { name: /Findings/i })
    expect(findingsTab).toBeInTheDocument()
    const comparisonTab = screen.getByRole('tab', { name: 'Comparison' })
    const supplyChainTab = screen.getByRole('tab', { name: /Supply Chain/i })
    expect(findingsTab.compareDocumentPosition(comparisonTab) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(comparisonTab.compareDocumentPosition(supplyChainTab) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()

    fireEvent.click(findingsTab)

    await waitFor(() => {
      // A single panel holds whichever tab is active, so its id is stable and the
      // active group tab is what labels it.
      const panel = screen.getByRole('tabpanel')
      expect(panel).toHaveAttribute('id', 'engagement-tabpanel')
      expect(panel).toHaveAttribute('aria-labelledby', 'tab-findings')
      expect(screen.getByTestId('current-route').textContent).toBe('/engagements/eng-123456/findings#notes')
    })
    expect(screen.queryByRole('button', { name: 'Comparison' })).not.toBeInTheDocument()
  })

  it('opens a linked finding and lets the operator switch tabs while its detail is expanded', async () => {
    Element.prototype.scrollIntoView = vi.fn()
    vi.mocked(api.findings).mockResolvedValue([{ ...buildFinding('package', 'Package', 'sca', 'high'), engagementId: mockEngagement.id }])
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456#finding-package']}>
        <CurrentRoute />
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )
    expect(await screen.findByText('Expanded finding detail')).toBeInTheDocument()
    expect(screen.getByTestId('current-route').textContent).toBe('/engagements/eng-123456/findings#finding-package')
    fireEvent.click(screen.getByRole('tab', { name: 'Overview' }))
    await waitFor(() => expect(screen.getByTestId('current-route').textContent).toBe('/engagements/eng-123456'))
    expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
    expect(screen.queryByText('Expanded finding detail')).not.toBeInTheDocument()
  })

  it('returns from ticket setup to the filtered findings page and lets the operator close the linked detail', async () => {
    Element.prototype.scrollIntoView = vi.fn()
    const search = '?q=Package&sev=high&kind=sca&sort=title&dir=asc&size=25&fpage=2'
    const path = '/engagements/eng-123456/findings'
    const origin = { engagementId: mockEngagement.id, findingId: 'package-26' }
    vi.mocked(api.findings).mockResolvedValue(Array.from({ length: 27 }, (_, index) => ({
      ...buildFinding(`package-${index + 1}`, `Package ${String(index + 1).padStart(2, '0')}`, 'sca', index === 26 ? 'low' : 'high'),
      engagementId: mockEngagement.id,
    })))
    render(
      <MemoryRouter initialEntries={[{
        pathname: '/settings/integrations/tickets',
        search: '?scope=engagement&scopeId=eng-123456',
        state: { ticketOrigin: origin, findingSearch: search },
      }]}>
        <CurrentRoute />
        <Routes>
          <Route path="/settings/integrations/tickets" element={<TicketReturnLink />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )
    fireEvent.click(screen.getByRole('link', { name: 'Back to finding' }))
    expect(await screen.findByText('Expanded finding detail')).toBeInTheDocument()
    expect(screen.getByTestId('current-route').textContent).toBe(path + search + '#finding-package-26')
    expect(screen.getByLabelText('Search findings')).toHaveValue('Package')
    expect(screen.queryByText('Package 01')).not.toBeInTheDocument()
    expect(screen.queryByText('Package 27')).not.toBeInTheDocument()
    const toggle = screen.getByRole('button', { name: 'Toggle details for Package 26' })
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    fireEvent.click(toggle)
    await waitFor(() => expect(screen.getByTestId('current-route').textContent).toBe(path + search))
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('Expanded finding detail')).not.toBeInTheDocument()
  })

  // Findings are the engagement's core record. Catching the request into an empty array rendered a
  // findings-service outage as "this engagement has no findings", with a zero on the tab bar.
  it('surfaces a findings outage instead of an engagement with no findings', async () => {
    vi.mocked(api.findings).mockRejectedValue(new Error('findings service unavailable'))
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456/findings']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByText('findings service unavailable')).toBeInTheDocument()
    expect(screen.queryByText(/No findings/i)).not.toBeInTheDocument()
  })

  // 404 is the ordinary "no scan yet" state. Any other failure is an outage and must not be
  // presented as an engagement that has simply never been scanned.
  it('separates a scan outage from an engagement that has never been scanned', async () => {
    vi.mocked(api.latestScan).mockRejectedValue(new Error('scan store unavailable'))
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByText('scan store unavailable')).toBeInTheDocument()
    expect(screen.queryByText('No scan yet')).not.toBeInTheDocument()
  })

  // Every tab except Overview and Findings is a lazy chunk behind one Suspense boundary. Switching
  // to a static tab would still pass if a lazy chunk never resolved, so this asserts a lazy tab
  // actually mounts and renders its own content.
  it('mounts a lazily loaded tab through the Suspense boundary', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    await screen.findByRole('tablist', { name: 'Engagement Views' })
    fireEvent.click(screen.getByRole('tab', { name: /Supply Chain/i }))

    // ComponentsTab lives in its own chunk; its own empty state proves the chunk resolved and
    // mounted, rather than the Suspense fallback staying on screen.
    expect(await screen.findByText('Run a scan to populate the component inventory')).toBeInTheDocument()
    expect(screen.queryByText('Loading tab…')).not.toBeInTheDocument()
    await waitFor(() => {
      expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', 'tab-supply-chain')
    })
  })

  it('opens and selects the scan identified by a console link', async () => {
    vi.mocked(api.scanRuns).mockResolvedValue([{
      id: 'scan-console-1', engagementId: 'eng-123456', createdAt: '2026-10-01T00:00:00Z',
      manifest: {
        toolVersions: {}, vulnDBSnapshot: '', grypeDBVersion: '', correlationVersion: 1, sbomSha256: '', reproScore: 100,
        pinnedInputs: [], unpinnedInputs: [],
      },
      findingKeys: [], provenance: 'native', terminalStatus: 'succeeded', sealedAt: '2026-10-01T00:00:00Z',
      manifestHash: '', laneCount: 0, completeCoverage: true,
    }] as never)

    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456/scanruns#scan-scan-console-1']}>
        <CurrentRoute />
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    const run = await screen.findByRole('button', { name: 'Scan run scan-con…, selected as comparison run A' })
    expect(run).toHaveAttribute('id', 'scan-scan-console-1')
    expect(run).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', 'tab-supply-chain')
    expect(screen.getByRole('tab', { name: 'Supply Chain' })).toHaveAttribute('aria-selected', 'true')
    fireEvent.click(screen.getByRole('tab', { name: 'Overview' }))
    await waitFor(() => expect(screen.getByTestId('current-route').textContent).toBe('/engagements/eng-123456'))
    expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true')
  })

  it('ignores a malformed encoded scan fragment', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456/scanruns#scan-%E0%A4%A']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByText('No scan runs yet')).toBeVisible()
    expect(screen.getByRole('tab', { name: 'Supply Chain' })).toHaveAttribute('aria-selected', 'true')
  })

  it('moves between tabs with the arrow keys and keeps one tab stop', async () => {
    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
          <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    const tablist = await screen.findByRole('tablist', { name: 'Engagement Views' })
    const tabs = screen.getAllByRole('tab')
    expect(tabs[0]).toHaveAttribute('aria-selected', 'true')
    // Roving tabindex: exactly one tab is in the tab order.
    expect(tabs.filter((tab) => tab.getAttribute('tabindex') === '0')).toHaveLength(1)

    fireEvent.keyDown(tablist, { key: 'ArrowRight' })
    await waitFor(() => expect(screen.getAllByRole('tab')[1]).toHaveAttribute('aria-selected', 'true'))
    expect(screen.getAllByRole('tab')[1]).toHaveFocus()

    fireEvent.keyDown(tablist, { key: 'End' })
    await waitFor(() => {
      const all = screen.getAllByRole('tab')
      expect(all[all.length - 1]).toHaveAttribute('aria-selected', 'true')
    })

    // End wraps forward to the first tab, Home returns to it directly.
    fireEvent.keyDown(tablist, { key: 'ArrowRight' })
    await waitFor(() => expect(screen.getAllByRole('tab')[0]).toHaveAttribute('aria-selected', 'true'))
  })

  it('renders not found state when engagement does not exist', async () => {
    vi.mocked(api.getEngagement).mockResolvedValue(null as any)

    render(
      <MemoryRouter initialEntries={['/engagements/non-existent']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByText('Engagement not found')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Back to engagements/i })).toBeInTheDocument()
  })

  it('locks scan settings to an uploaded source package', async () => {
    vi.mocked(api.getEngagement).mockResolvedValue({
      ...mockEngagement,
      inScope: [{ kind: 'repo', value: `uploaded-source/sha256/${'a'.repeat(64)}` }],
    })
    vi.mocked(api.uploadedSource).mockResolvedValue({
      filename: 'acme-source.tar.gz',
      size: 1024,
      sha256: 'a'.repeat(64),
      target: `uploaded-source/sha256/${'a'.repeat(64)}`,
      uploadedBy: 'operator',
      uploadedAt: '2026-08-28T00:00:00Z',
    })
    vi.mocked(api.startScan).mockResolvedValue({
      id: 'scan-1', engagementId: 'eng-123456', target: `uploaded-source/sha256/${'a'.repeat(64)}`,
      kind: 'upload', status: 'running', stage: 'queued', progress: 0, error: '', startedAt: null, finishedAt: null, debugEvents: [],
    })

    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByText('Source: acme-source.tar.gz')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Scan settings' }))
    expect(await screen.findByText('Uploaded Source Active')).toBeInTheDocument()
    expect(screen.queryByLabelText('Scan target')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Save & Run scan' }))
    await waitFor(() => expect(api.startScan).toHaveBeenCalledWith('eng-123456', '', 'upload', '', 'full', false))
  })

  it('shows source metadata failures with retry instead of treating them as a source-less engagement', async () => {
    vi.mocked(api.uploadedSource).mockRejectedValueOnce(new ApiError(503, 'Source service unavailable')).mockResolvedValueOnce({
      versionId: 'source-version', filename: 'restored.zip', size: 123, sha256: 'c'.repeat(64), target: '',
      uploadedBy: 'operator', uploadedAt: '2026-09-08T00:00:00Z',
    })
    render(<MemoryRouter initialEntries={['/engagements/eng-123456']}><Routes>
      <Route path="/engagements/:id" element={<EngagementDetail />} />
    </Routes></MemoryRouter>)
    expect(await screen.findByText('Could not load source metadata: Source service unavailable')).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Retry source lookup' }))
    expect(await screen.findByText('Source: restored.zip')).toBeVisible()
    expect(screen.queryByText('Could not load source metadata: Source service unavailable')).not.toBeInTheDocument()
    fireEvent.click(screen.getByText('Immutable source details'))
    expect(screen.getByLabelText(`Source SHA-256 ${'c'.repeat(64)}`)).toBeVisible()
  })

  it('does not show a source metadata error for a linked engagement without an uploaded package', async () => {
    vi.mocked(api.uploadedSource).mockRejectedValue(new ApiError(404, 'No source package'))
    render(<MemoryRouter initialEntries={['/engagements/eng-123456']}><Routes>
      <Route path="/engagements/:id" element={<EngagementDetail />} />
    </Routes></MemoryRouter>)
    expect(await screen.findByRole('heading', { name: 'Acme Core Security Audit' })).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Retry source lookup' })).not.toBeInTheDocument()
  })

  it('locks uploaded source scans before package metadata loads', async () => {
    vi.mocked(api.getEngagement).mockResolvedValue({
      ...mockEngagement,
      inScope: [{ kind: 'repo', value: `uploaded-source/sha256/${'b'.repeat(64)}` }],
    })
    vi.mocked(api.uploadedSource).mockImplementation(() => new Promise<never>(() => undefined))
    vi.mocked(api.startScan).mockResolvedValue({
      id: 'scan-2', engagementId: 'eng-123456', target: `uploaded-source/sha256/${'b'.repeat(64)}`,
      kind: 'upload', status: 'running', stage: 'queued', progress: 0, error: '', startedAt: null, finishedAt: null, debugEvents: [],
    })

    render(
      <MemoryRouter initialEntries={['/engagements/eng-123456']}>
        <Routes>
          <Route path="/engagements/:id" element={<EngagementDetail />} />
        </Routes>
      </MemoryRouter>,
    )

    expect(await screen.findByRole('heading', { name: 'Acme Core Security Audit' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Scan settings' }))
    expect(await screen.findByText('Uploaded Source Active')).toBeInTheDocument()
    expect(screen.queryByLabelText('Scan target')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Save & Run scan' }))
    await waitFor(() => expect(api.startScan).toHaveBeenCalledWith('eng-123456', '', 'upload', '', 'full', false))
  })

  it('guides an unauthorized Re-test to Settings without starting a scan', async () => {
    vi.mocked(api.getEngagement).mockResolvedValue({ ...mockEngagement, requiresExplicitExecutionAuthorization: true } as never)
    render(<MemoryRouter initialEntries={['/engagements/eng-123456']}><Routes>
      <Route path="/engagements/:id" element={<EngagementDetail />} />
      <Route path="/engagements/:id/:tabSlug" element={<EngagementDetail />} />
    </Routes></MemoryRouter>)

    expect(await screen.findByText('Scan authorization required.')).toBeVisible()
    expect(screen.getByText('Set both authorization window bounds and allow SCA tools before scanning this Re-test.')).toBeVisible()
    expect(screen.getByRole('button', { name: 'Run scan' })).toBeDisabled()
    expect(api.startScan).not.toHaveBeenCalled()

    const settings = screen.getByRole('link', { name: 'Configure in Settings' })
    expect(settings).toHaveAttribute('href', '/engagements/eng-123456/settings')
    fireEvent.click(settings)
    expect(await screen.findByText('Authorization window')).toBeVisible()
    expect(screen.getByText('Rules of engagement')).toBeVisible()
  })

  it('names only the missing SCA permission for a partially configured Re-test', async () => {
    vi.mocked(api.getEngagement).mockResolvedValue({
      ...mockEngagement,
      requiresExplicitExecutionAuthorization: true,
      authorizedFrom: '2026-09-01T00:00:00Z',
      authorizedTo: '2026-10-01T00:00:00Z',
    } as never)
    render(<MemoryRouter initialEntries={['/engagements/eng-123456']}><Routes>
      <Route path="/engagements/:id" element={<EngagementDetail />} />
    </Routes></MemoryRouter>)

    expect(await screen.findByText('Allow SCA tools before scanning this Re-test.')).toBeVisible()
    expect(screen.queryByText('Set both authorization window bounds before scanning this Re-test.')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Run scan' })).toBeDisabled()
  })
})

it('disables scan actions for a completed Assessment and explains the Re-test path', async () => {
  vi.mocked(api.getEngagement).mockResolvedValue({ ...mockEngagement, status: 'completed' } as never)
  render(<MemoryRouter initialEntries={['/engagements/eng-123456']}><Routes><Route path="/engagements/:id" element={<EngagementDetail />} /></Routes></MemoryRouter>)
  expect(await screen.findByRole('button', { name: 'Run scan' })).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Scan settings' })).toBeDisabled()
  expect(screen.getByText(/Completed Assessments keep their finalized Snapshots/)).toBeInTheDocument()
  expect(api.startScan).not.toHaveBeenCalled()
})
