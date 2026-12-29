import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { createMemoryRouter, Outlet, RouterProvider, useParams } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '../../lib/api/errors'
import { api } from '../../lib/api'
import type { Project, ProjectDependencyGraph } from '../../lib/types'
import { ProjectDependencyGraphPage } from './ProjectDependencyGraphPage'

vi.mock('../../lib/api', () => ({
  api: {
    projectBranches: vi.fn(() => Promise.resolve([])),
    projectDependencyGraph: vi.fn(),
    downloadProjectDependencySubtree: vi.fn(),
  },
}))

const graph: ProjectDependencyGraph = {
  analysisId: 'analysis-1',
  roots: ['app'],
  nodes: [
    dependency('app', { direct: true, depth: 0 }),
    dependency('logging', { depth: 1 }),
    dependency('log4j-core', {
      depth: 2,
      purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
      licenseRisk: true,
      licenseVerdict: 'warn',
      licenses: [{ id: 'Apache-2.0', name: '', category: 'permissive' }],
      vulnerabilityCount: 1,
      worstSeverity: 'critical',
      vulnerabilities: [{ id: 'CVE-2021-44228', source: 'nvd', severity: 'critical', fixedVersion: '2.17.1' }],
    }),
  ],
  edges: [{ from: 'app', to: 'logging' }, { from: 'logging', to: 'log4j-core' }],
  summary: { components: 3, direct: 1, transitive: 2, vulnerable: 1, licenseRisk: 1, edges: 2 },
}

const project: Project = {
  id: 'project-1',
  key: 'payments',
  name: 'Payments',
  sourceBinding: { kind: 'git', value: 'https://example.test/payments.git', ref: 'main' },
  defaultProfileByLang: {},
  gateId: '',
  decoratePullRequests: false,
  createdAt: null,
  latestAnalysis: null,
  latestJob: null,
}

describe('ProjectDependencyGraphPage', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.projectDependencyGraph).mockResolvedValue(graph)
    vi.mocked(api.downloadProjectDependencySubtree).mockResolvedValue()
  })

  it('identifies the project-wide analysis missing an SBOM even without a project summary', async () => {
    vi.mocked(api.projectDependencyGraph).mockRejectedValue(new ApiError(404, 'not found', { analysis_id: 'ci-42' }))
    renderPage('dev')
    expect(await screen.findByText('Analysis has no SBOM')).toBeInTheDocument()
    expect(screen.getByRole('note')).toHaveTextContent(/any branch, ci-42.*not limited to dev/)
    expect(screen.getByText(/software bill of materials/i)).toBeInTheDocument()
    expect(screen.queryByText('No completed analysis yet')).toBeNull()
    expect(screen.queryByText('No dependencies found')).toBeNull()
  })

  it('names the analysis when the project has no named branch', async () => {
    vi.mocked(api.projectDependencyGraph).mockRejectedValue(new ApiError(404, 'not found', { analysis_id: 'ci-43' }))
    renderPage()
    expect(await screen.findByText(/ci-43/)).toBeInTheDocument()
    expect(screen.queryByRole('note')).toBeNull()
  })

  it.each([[false, 'No completed analysis yet'], [true, 'Analysis in progress']] as const)(
    'keeps the first-run state when running is %s', async (running, title) => {
      vi.mocked(api.projectDependencyGraph).mockRejectedValue(new ApiError(404, 'not found'))
      renderPage('', running)
      expect(await screen.findByText(title)).toBeInTheDocument()
    },
  )

  it.each([
    new Error('offline'),
    new ApiError(403, 'denied'),
    new ApiError(404, 'invalid analysis', { analysis_id: ' ' }),
    new ApiError(500, 'failed', { analysis_id: 'other' }),
  ])(
    'allows retry after %s even without a project summary', async (error) => {
      vi.mocked(api.projectDependencyGraph).mockRejectedValueOnce(error)
      renderPage()
      expect(await screen.findByText(error.message)).toBeInTheDocument()
      fireEvent.click(screen.getByRole('button', { name: 'Retry dependency graph' }))
      expect(await screen.findByText('Dependency explorer')).toBeInTheDocument()
    },
  )

  it('ignores a previous project’s late missing-SBOM response', async () => {
    let reject!: (reason: Error) => void
    vi.mocked(api.projectDependencyGraph).mockImplementationOnce(() => new Promise((_, fail) => { reject = fail }))
    const router = renderPage()
    expect(await screen.findByText('Loading dependency graph')).toBeInTheDocument()
    await act(() => router.navigate('/projects/other/dependencies'))
    expect(await screen.findByText('Dependency explorer')).toBeInTheDocument()
    await act(async () => reject(new ApiError(404, 'not found', { analysis_id: 'old' })))
    expect(screen.getByText('Dependency explorer')).toBeInTheDocument()
  })

  it('explores reverse paths and package risk without fetching the full scan result', async () => {
    renderPage()
    expect(await screen.findByText('Dependency explorer')).toBeInTheDocument()
    expect(api.projectDependencyGraph).toHaveBeenCalledWith('payments', expect.any(AbortSignal))

    fireEvent.change(screen.getByPlaceholderText('Find a package, version, or PURL…'), { target: { value: 'log4j' } })
    const match = screen.getByText('1 package match')
    fireEvent.click(within(match.parentElement as HTMLElement).getByRole('button', { name: /log4j-core/ }))

    expect(await screen.findByText('CVE-2021-44228')).toBeInTheDocument()
    expect(screen.getByText('Paths to this package (1)')).toBeInTheDocument()
    expect(screen.getByText('Fixed in 2.17.1', { exact: false })).toBeInTheDocument()
    expect(screen.getByText('Apache-2.0', { exact: false })).toBeInTheDocument()
  })

  it('exports the selected package as a filtered CycloneDX subtree', async () => {
    renderPage()
    expect(await screen.findByText('Dependency explorer')).toBeInTheDocument()
    fireEvent.change(screen.getByPlaceholderText('Find a package, version, or PURL…'), { target: { value: 'log4j' } })
    fireEvent.click(screen.getAllByRole('button', { name: /log4j-core/ })[0])
    fireEvent.click(screen.getByRole('button', { name: 'Subtree' }))
    await waitFor(() => expect(api.downloadProjectDependencySubtree).toHaveBeenCalledWith('payments', 'log4j-core'))
  })

  it('keeps vulnerable ancestors in the filtered tree', async () => {
    renderPage()
    expect(await screen.findByText('Dependency explorer')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Vulnerable' }))
    expect(screen.getByText('3 shown')).toBeInTheDocument()
    expect(screen.getAllByText('app').length).toBeGreaterThan(0)
    expect(screen.getAllByText('logging').length).toBeGreaterThan(0)
  })
  it('renders a synthetic project root for a disconnected monorepo graph', async () => {
    const monorepo: ProjectDependencyGraph = {
      analysisId: 'a',
      roots: ['synthetic:project-root'],
      nodes: [
        dependency('synthetic:project-root', { name: 'Project', synthetic: true, direct: false, depth: -1, version: '', purl: '' }),
        dependency('a', { direct: true, depth: 0 }),
        dependency('x', { direct: true, depth: 0 }),
      ],
      edges: [
        { from: 'synthetic:project-root', to: 'a' },
        { from: 'synthetic:project-root', to: 'x' },
      ],
      summary: { components: 2, direct: 2, transitive: 0, vulnerable: 0, licenseRisk: 0, edges: 2 },
    }
    vi.mocked(api.projectDependencyGraph).mockResolvedValue(monorepo)
    renderPage()
    expect(await screen.findByText('Dependency explorer')).toBeInTheDocument()
    // The synthetic node renders as "Project root", not as a package named after its id.
    expect((await screen.findAllByText('Project root')).length).toBeGreaterThan(0)
    expect(screen.queryByText('synthetic:project-root')).toBeNull()
  })
})

function dependency(id: string, overrides: Partial<ProjectDependencyGraph['nodes'][number]> = {}): ProjectDependencyGraph['nodes'][number] {
  return {
    id,
    name: id,
    version: '1.0.0',
    purl: `pkg:npm/${id}@1.0.0`,
    scope: 'required',
    reachability: 'unknown',
    direct: false,
    depth: 1,
    licenses: [],
    licenseRisk: false,
    licenseVerdict: '',
    vulnerabilities: [],
    vulnerabilityCount: 0,
    worstSeverity: '',
    ...overrides,
  }
}

function ProjectShell({ branch, isRunning }: { branch: string; isRunning: boolean }) {
  const { key: projectKey } = useParams()
  return <Outlet context={{ projectKey, branch, project, job: null, isRunning, operationError: null, analysisRevision: 0 }} />
}

function renderPage(branch = '', isRunning = false) {
  const router = createMemoryRouter([{
    path: '/projects/:key',
    element: <ProjectShell branch={branch} isRunning={isRunning} />,
    children: [{ path: 'dependencies', element: <ProjectDependencyGraphPage /> }],
  }], { initialEntries: ['/projects/payments/dependencies'] })
  render(<RouterProvider router={router} />)
  return router
}
