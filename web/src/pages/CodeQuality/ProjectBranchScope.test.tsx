import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { IssuePage, ProjectIssue } from '../../lib/types'
import { CodeQualityProject } from './CodeQualityProject'
import { ProjectDependencyGraphPage } from './ProjectDependencyGraphPage'
import { ProjectIssuesPage } from './ProjectIssues'
import { ProjectMeasuresPage } from './ProjectMeasuresPage'
import { SecurityHotspotsPage } from './SecurityHotspots'

vi.mock('../../lib/api', () => ({
  ApiError: class ApiError extends Error {},
  api: {
    projectBranches: vi.fn(),
    getProject: vi.fn(),
    projectAnalysisStatus: vi.fn(),
    listQualityGates: vi.fn(),
    projectMeasures: vi.fn(),
    listProjectIssues: vi.fn(),
    getProjectIssueHistory: vi.fn(),
    listProjectHotspots: vi.fn(),
    projectDependencyGraph: vi.fn(),
  },
}))

const BASE = '/code-quality/projects/synapse'

function issue(id: string, title: string): ProjectIssue {
  return {
    id, ruleKey: 'rule', ruleName: 'Rule', type: 'bug', title, description: '', severity: 'high', findingKind: 'quality', cwe: '',
    language: 'go', file: `src/${id}.go`, location: `src/${id}.go:1`, sourceLocation: null, status: 'open', version: 1, isNew: false,
    firstSeenAnalysisId: 'a1', lastSeenAnalysisId: 'a1', firstSeenAt: '2026-07-18T00:00:00Z', lastSeenAt: '2026-07-18T00:00:00Z',
  } as unknown as ProjectIssue
}

function page(items: ProjectIssue[], next: IssuePage['next'] = null): IssuePage {
  return {
    items, next, facets: { types: {}, statuses: {}, severities: {}, ruleKeys: {}, languages: {} },
    summary: { total: items.length, open: items.length, resolved: 0 },
  }
}

function open(path: string) {
  const router = createMemoryRouter([{
    path: '/code-quality/projects/:key',
    element: <CodeQualityProject />,
    children: [
      { path: 'issues', element: <ProjectIssuesPage /> },
      { path: 'measures', element: <ProjectMeasuresPage /> },
      { path: 'hotspots', element: <SecurityHotspotsPage /> },
      { path: 'dependencies', element: <ProjectDependencyGraphPage /> },
    ],
  }], { initialEntries: [`${BASE}/${path}`] })
  render(<RouterProvider router={router} />)
  return router
}

describe('project pages follow the chosen branch', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.getProject).mockResolvedValue({
      id: 'p1', key: 'synapse', name: 'Synapse', sourceBinding: { kind: 'git', value: 'https://example.test/r.git', ref: 'main' },
      defaultProfileByLang: {}, gateId: '', decoratePullRequests: false, createdAt: null, latestAnalysis: {}, latestJob: null,
    } as any)
    vi.mocked(api.projectAnalysisStatus).mockResolvedValue(null)
    vi.mocked(api.getProjectIssueHistory).mockResolvedValue([])
    vi.mocked(api.listQualityGates).mockResolvedValue([])
    vi.mocked(api.projectBranches).mockResolvedValue([{ name: 'main', kind: 'long_lived' }, { name: 'dev', kind: 'short_lived' }])
    vi.mocked(api.listProjectIssues).mockImplementation(async (_key, filter) => page([issue(`on-${filter.branch}`, `Issue on ${filter.branch}`)]))
    vi.mocked(api.projectMeasures).mockResolvedValue({ state: 'not_analyzed', project: { key: 'synapse', name: 'Synapse' }, analysis: null, path: '', includedDomains: [], node: null, children: { items: [], nextCursor: null } })
    vi.mocked(api.listProjectHotspots).mockResolvedValue({ items: [], next: null, facets: { statuses: {}, severities: {}, ruleKeys: {} }, summary: { total: 0, reviewed: 0, reviewedPct: 100, rating: 'A' } } as any)
    vi.mocked(api.projectDependencyGraph).mockResolvedValue({
      analysisId: 'analysis-9', roots: ['app'], edges: [], summary: { components: 1, direct: 1, transitive: 0, vulnerable: 0, licenseRisk: 0, edges: 0 },
      nodes: [{ id: 'app', name: 'app', version: '1', purl: '', ecosystem: '', scope: '', direct: true, depth: 0, licenses: [], licenseRisk: false, licenseVerdict: '', vulnerabilityCount: 0, worstSeverity: '', vulnerabilities: [] }],
    } as any)
  })

  it('lists the default branch, then only the branch chosen in the header', async () => {
    const router = open('issues?id=on-main&status=open')
    await waitFor(() => expect(api.listProjectIssues).toHaveBeenCalledWith('synapse', expect.objectContaining({ branch: 'main' })))
    expect((await screen.findAllByText(/on-main\.go/)).length).toBeGreaterThan(0)

    fireEvent.change(await screen.findByLabelText('Branch'), { target: { value: 'dev' } })
    expect((await screen.findAllByText(/on-dev\.go/)).length).toBeGreaterThan(0)
    expect(screen.queryByText(/on-main\.go/)).not.toBeInTheDocument()
    const search = new URLSearchParams(router.state.location.search)
    expect(search.get('branch')).toBe('dev')
    expect(search.get('status')).toBe('open')
    expect(search.get('id')).toBeNull()
    expect(screen.getByRole('link', { name: 'Open' })).toHaveAttribute('href', `${BASE}/code?branch=dev`)
  })

  it('does not add a late page of the previous branch to the new one', async () => {
    let finish!: (value: IssuePage) => void
    vi.mocked(api.listProjectIssues).mockImplementation((_key, filter) => {
      if (filter.before_id) return new Promise((resolve) => { finish = resolve })
      return Promise.resolve(page([issue(`on-${filter.branch}`, 'Issue')], filter.branch === 'main' ? { beforeLastSeenAt: '2026-07-18T00:00:00Z', beforeId: 'x' } : null))
    })
    open('issues')
    fireEvent.click(await screen.findByRole('button', { name: 'Load more issues' }))
    fireEvent.change(screen.getByLabelText('Branch'), { target: { value: 'dev' } })
    await screen.findAllByText(/on-dev\.go/)
    finish(page([issue('late-main', 'Late')]))
    await Promise.resolve()
    expect(screen.queryByText(/late-main\.go/)).not.toBeInTheDocument()
  })

  it('says that a branch without issues may not have been analyzed', async () => {
    vi.mocked(api.listProjectIssues).mockResolvedValue(page([]))
    open('issues?branch=dev')
    expect(await screen.findByText(/latest analysis of dev has no issues, or this branch has not been analyzed yet/)).toBeInTheDocument()
  })

  it('keeps the branch when the measures path of another branch is left behind', async () => {
    const router = open('measures?path=src&domain=issues')
    await waitFor(() => expect(api.projectMeasures).toHaveBeenCalledWith('synapse', expect.objectContaining({ branch: 'main', path: 'src' }), expect.anything()))
    fireEvent.change(await screen.findByLabelText('Branch'), { target: { value: 'dev' } })
    await waitFor(() => expect(api.projectMeasures).toHaveBeenLastCalledWith('synapse', expect.objectContaining({ branch: 'dev', path: '', domain: ['issues'] }), expect.anything()))
    expect(await screen.findByText('No completed analysis yet')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('link', { name: 'Issues' }))
    await waitFor(() => expect(router.state.location.pathname).toBe(`${BASE}/issues`))
    expect(router.state.location.search).toBe('?branch=dev')
  })

  it.each([
    ['hotspots', /security hotspots of the whole project.*not limited to dev/],
    ['dependencies', /latest analysis of the project on any branch, analysis-9.*not limited to dev/],
  ])('states what the %s page covers', async (path, text) => {
    open(`${path}?branch=dev`)
    await waitFor(() => expect(screen.getByRole('note')).toHaveTextContent(text))
  })
})
