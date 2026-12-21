import { render, screen } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { buildAnalyzedOverview, buildFailedGate } from '../../test/projectOverviewFixtures'
import { CodeQualityProject } from './CodeQualityProject'
import { ProjectOverviewPage } from './ProjectOverviewPage'

vi.mock('../../lib/api', () => ({
  api: {
    projectBranches: vi.fn(() => Promise.resolve([])),
    getProject: vi.fn(),
    projectAnalysisStatus: vi.fn(),
    projectOverview: vi.fn(),
    latestProjectAnalysis: vi.fn(),
    projectAnalyses: vi.fn(),
    listQualityGates: vi.fn(),
    assignProjectGate: vi.fn(),
    startProjectAnalysis: vi.fn(),
  },
}))

const project = {
  id: 'project-synapse',
  name: 'Synapse',
  key: 'synapse',
  sourceBinding: { kind: 'git' as const, value: 'https://example.com/repo.git', ref: 'main' },
  defaultProfileByLang: {},
  gateId: '',
  decoratePullRequests: false,
  createdAt: null,
  latestAnalysis: null,
  latestJob: null,
}

describe('Project Overview failed new-code gate conditions', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.getProject).mockResolvedValue(project)
    vi.mocked(api.projectAnalysisStatus).mockResolvedValue(null)
    vi.mocked(api.projectOverview).mockResolvedValue(buildAnalyzedOverview())
    vi.mocked(api.latestProjectAnalysis).mockResolvedValue(null)
    vi.mocked(api.projectAnalyses).mockResolvedValue({ items: [], next: null })
    vi.mocked(api.listQualityGates).mockResolvedValue([])
  })

  it('shows no data for an unmeasured new-code duplication failure and keeps the gate failed', async () => {
    vi.mocked(api.projectOverview).mockResolvedValue(buildAnalyzedOverview({
      gate: buildFailedGate({
        name: 'Combined',
        failedConditions: [
          { metric: 'new_duplication', operator: '<=', threshold: 3, actual: 0, unmeasured: true },
          { metric: 'duplication_density', operator: '<=', threshold: 3, actual: 20 },
        ],
      }),
    }))
    renderProjectRoute('/code-quality/projects/synapse')

    expect(await screen.findByText('Quality Gate Failed')).toBeInTheDocument()
    expect(screen.getByText('New Code duplication')).toBeInTheDocument()
    expect(screen.getByText(/no data, expected <= 3%/)).toBeInTheDocument()
    // The overall failure and its metric card share the "Duplications" label.
    expect(screen.getAllByText('Duplications').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText(/20%, expected <= 3%/)).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Quality metrics' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'View Security details' })).toBeInTheDocument()
  })

  it('shows the measured percentage against the threshold for a new-code duplication failure', async () => {
    vi.mocked(api.projectOverview).mockResolvedValue(buildAnalyzedOverview({
      gate: buildFailedGate({
        name: 'Combined',
        failedConditions: [
          { metric: 'new_duplication', operator: '<=', threshold: 3, actual: 50 },
          { metric: 'duplication_density', operator: '<=', threshold: 3, actual: 20 },
        ],
      }),
    }))
    renderProjectRoute('/code-quality/projects/synapse')

    expect(await screen.findByText('Quality Gate Failed')).toBeInTheDocument()
    expect(screen.getByText('New Code duplication')).toBeInTheDocument()
    expect(screen.getByText(/50%, expected <= 3%/)).toBeInTheDocument()
    // The overall failure and its metric card share the "Duplications" label.
    expect(screen.getAllByText('Duplications').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText(/20%, expected <= 3%/)).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Quality metrics' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'View Security details' })).toBeInTheDocument()
  })
})

function renderProjectRoute(initialPath: string) {
  const router = createMemoryRouter([
    {
      path: '/code-quality/projects/:key',
      element: <CodeQualityProject />,
      children: [
        { index: true, element: <ProjectOverviewPage /> },
      ],
    },
  ], { initialEntries: [initialPath] })
  render(<RouterProvider router={router} />)
  return router
}
