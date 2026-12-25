import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ProjectCodePage } from './ProjectCodePage'

let context = { projectKey: 'project', branch: 'dev', analysisRevision: 0, isRunning: false }

vi.mock('../../lib/api', () => ({ api: {
  projectAnalyses: vi.fn(),
  projectOverview: vi.fn(),
  listProjectCodeFiles: vi.fn(),
  projectCodeFile: vi.fn(),
  projectCodeDiff: vi.fn(),
}, ApiError: class ApiError extends Error { constructor(public status: number, message: string) { super(message) } } }))
vi.mock('./CodeQualityProject', () => ({
  ProjectRouteEmpty: () => <div>Empty</div>,
  useProjectRouteContext: () => context,
}))
vi.mock('../../components/codequality/ProjectCodeWorkspace', () => ({
  ProjectCodeWorkspace: ({ index, source, sourceError, diffError, diffGone, view, onSelectFile, onSelectFinding, onNavigateLine }: { index: { analysisId: string }; source: { file: { path: string } } | null; sourceError: string | null; diffError: string | null; diffGone?: boolean; view: string; onSelectFile: (path: string) => void; onSelectFinding: (finding: null) => void; onNavigateLine: (line: number) => void }) => <div>Analysis {index.analysisId}<div>View {view}</div>{source?.file && <div>Source {source.file.path}</div>}{sourceError && <div>{sourceError}</div>}{diffError && <div>{diffGone ? "Permanent: " : "Temporary: "}{diffError}</div>}<button onClick={() => onSelectFile('.env')}>Select withheld</button><button onClick={() => onSelectFile('unchanged.go')}>Select unchanged</button><button onClick={() => onSelectFinding(null)}>Clear finding</button><button onClick={() => onNavigateLine(1001)}>Next source window</button></div>,
}))

import { api, ApiError } from '../../lib/api'
import type { ProjectCodeFileIndex } from '../../lib/types'

const index = (analysisId: string): ProjectCodeFileIndex => ({
  analysisId, base: null, head: { ref: 'main', commit: 'head', artifactDigest: 'sha256:head' },
  capabilities: { source: true, unifiedDiff: true, splitDiff: true, lineCoverage: false },
  files: [
    { path: 'main.go', oldPath: null, status: 'modified' as const, language: 'go', lines: 1, findingCount: 0, changedLineCount: 1, binary: false, generated: false, sourceAvailable: true, sourceReason: null },
    { path: 'unchanged.go', oldPath: null, status: 'unchanged' as const, language: 'go', lines: 1, findingCount: 0, changedLineCount: 0, binary: false, generated: false, sourceAvailable: true, sourceReason: null },
  ],
})

function Location() { return <div data-testid="location">{useLocation().search}</div> }

function renderPage(initialEntry = '/code') {
  return render(<MemoryRouter initialEntries={[initialEntry]}><ProjectCodePage /><Location /></MemoryRouter>)
}

describe('ProjectCodePage', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    context = { projectKey: 'project', branch: 'dev', analysisRevision: 0, isRunning: false }
    vi.mocked(api.listProjectCodeFiles).mockImplementation(async (_key, analysisId) => index(analysisId))
    vi.mocked(api.projectCodeFile).mockResolvedValue({} as never)
    vi.mocked(api.projectCodeDiff).mockResolvedValue({} as never)
  })

  it('clears stale content and avoids requests for a withheld file', async () => {
    vi.mocked(api.listProjectCodeFiles).mockResolvedValueOnce({ ...index('pinned'), files: [...index('pinned').files, { ...index('pinned').files[0], path: '.env', sourceAvailable: false, sourceReason: 'withheld' }] })
    vi.mocked(api.projectCodeFile).mockResolvedValueOnce({ file: { path: 'main.go' } } as never)
    renderPage('/code?analysis=pinned&path=main.go&view=unified')
    expect(await screen.findByText('Source main.go')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Select withheld' }))
    await waitFor(() => expect(screen.queryByText('Source main.go')).not.toBeInTheDocument())
    expect(api.projectCodeFile).not.toHaveBeenCalledWith('project', 'pinned', '.env', expect.anything(), expect.anything())
    expect(api.projectCodeDiff).not.toHaveBeenCalledWith('project', 'pinned', '.env', expect.anything(), expect.anything())
  })

  it.each([410, 503])('classifies diff HTTP %s', async (status) => {
    vi.mocked(api.projectCodeDiff).mockRejectedValueOnce(new ApiError(status, 'Diff is unavailable'))
    renderPage('/code?analysis=pinned&path=main.go&view=unified')
    expect(await screen.findByText(`${status === 410 ? 'Permanent' : 'Temporary'}: Diff is unavailable`)).toBeInTheDocument()
  })

  it('follows latest without adding an analysis query', async () => {
    vi.mocked(api.projectOverview).mockResolvedValueOnce({ latestAnalysis: { id: 'latest-1' } } as never)
    renderPage('/code')
    expect(await screen.findByText('Analysis latest-1')).toBeInTheDocument()
    expect(screen.getByTestId('location')).not.toHaveTextContent('analysis=')
  })

  it('follows the latest full analysis however many changed-lines results came after it', async () => {
    vi.mocked(api.projectOverview).mockResolvedValueOnce({ latestAnalysis: { id: 'full' } } as never)
    renderPage('/code')
    expect(await screen.findByText('Analysis full')).toBeInTheDocument()
    expect(api.projectOverview).toHaveBeenCalledWith('project', 'dev')
    expect(api.projectAnalyses).not.toHaveBeenCalled()
  })

  it('shows the empty state when no full analysis exists', async () => {
    vi.mocked(api.projectOverview).mockResolvedValueOnce({ latestAnalysis: null } as never)
    renderPage('/code')
    expect(await screen.findByText('Empty')).toBeInTheDocument()
    expect(api.listProjectCodeFiles).not.toHaveBeenCalled()
  })

  it('keeps an explicit analysis query pinned', async () => {
    renderPage('/code?analysis=pinned')
    expect(await screen.findByText('Analysis pinned')).toBeInTheDocument()
    expect(api.projectOverview).not.toHaveBeenCalled()
    expect(screen.getByTestId('location')).toHaveTextContent('?analysis=pinned')
  })

  it('opens a selected source file omitted from an empty index', async () => {
    vi.mocked(api.listProjectCodeFiles).mockResolvedValueOnce({ ...index('pinned'), files: [] })
    vi.mocked(api.projectCodeFile).mockResolvedValueOnce({ file: { path: 'generated.go' } } as never)
    renderPage('/code?analysis=pinned&path=generated.go&line=42')

    expect(await screen.findByText('Source generated.go')).toBeInTheDocument()
    expect(api.projectCodeFile).toHaveBeenCalledWith('project', 'pinned', 'generated.go', 1, expect.any(AbortSignal))
  })

  it('shows an empty state when no file is selected and the index is empty', async () => {
    vi.mocked(api.listProjectCodeFiles).mockResolvedValueOnce({ ...index('pinned'), files: [] })
    renderPage('/code?analysis=pinned')

    expect(await screen.findByText('No captured files')).toBeInTheDocument()
    expect(api.projectCodeFile).not.toHaveBeenCalled()
  })

  it('shows a source error when a selected file is unavailable and the index is empty', async () => {
    vi.mocked(api.listProjectCodeFiles).mockResolvedValueOnce({ ...index('pinned'), files: [] })
    vi.mocked(api.projectCodeFile).mockRejectedValueOnce(new Error('Source unavailable'))
    renderPage('/code?analysis=pinned&path=generated.go&line=42')

    expect(await screen.findByText('Source unavailable')).toBeInTheDocument()
  })

  it('uses source for a direct diff URL to an unchanged file', async () => {
    renderPage('/code?analysis=pinned&path=unchanged.go&view=unified&line=1')

    expect(await screen.findByText('View source')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('location')).not.toHaveTextContent('view='))
    expect(screen.getByTestId('location')).toHaveTextContent('analysis=pinned')
    expect(screen.getByTestId('location')).toHaveTextContent('path=unchanged.go')
    expect(api.projectCodeFile).toHaveBeenCalledWith('project', 'pinned', 'unchanged.go', 1, expect.any(AbortSignal))
    expect(api.projectCodeDiff).not.toHaveBeenCalled()
  })

  it('leaves diff mode when switching to an unchanged file', async () => {
    renderPage('/code?analysis=pinned&path=main.go&view=unified')

    expect(await screen.findByText('View unified')).toBeInTheDocument()
    await waitFor(() => expect(api.projectCodeDiff).toHaveBeenCalledWith('project', 'pinned', 'main.go', 'unified', expect.any(AbortSignal)))
    fireEvent.click(screen.getByRole('button', { name: 'Select unchanged' }))

    expect(await screen.findByText('View source')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('location')).not.toHaveTextContent('view='))
    expect(api.projectCodeDiff).not.toHaveBeenCalledWith('project', 'pinned', 'unchanged.go', expect.anything(), expect.anything())
  })

  it('moves to another bounded source window through URL state', async () => {
    renderPage('/code?analysis=pinned&path=main.go&line=1&finding=f1')
    await screen.findByText('Analysis pinned')
    fireEvent.click(screen.getByRole('button', { name: 'Next source window' }))

    await waitFor(() => expect(api.projectCodeFile).toHaveBeenCalledWith('project', 'pinned', 'main.go', 1001, expect.any(AbortSignal)))
    expect(screen.getByTestId('location')).toHaveTextContent('line=1001')
    expect(screen.getByTestId('location')).not.toHaveTextContent('finding=')
  })

  it('preserves the source line when clearing a finding', async () => {
    renderPage('/code?analysis=pinned&path=main.go&line=42&finding=f1')
    await screen.findByText('Analysis pinned')
    fireEvent.click(screen.getByRole('button', { name: 'Clear finding' }))

    await waitFor(() => expect(screen.getByTestId('location')).not.toHaveTextContent('finding='))
    expect(screen.getByTestId('location')).toHaveTextContent('line=42')
    expect(api.projectCodeFile).not.toHaveBeenCalledWith('project', 'pinned', 'main.go', 1001, expect.anything())
  })

  it('falls back to source when the selected diff capability is unavailable', async () => {
    vi.mocked(api.listProjectCodeFiles).mockResolvedValueOnce({ ...index('pinned'), capabilities: { source: true, unifiedDiff: false, splitDiff: false, lineCoverage: false } })
    renderPage('/code?analysis=pinned&path=main.go&view=unified')

    expect(await screen.findByText('View source')).toBeInTheDocument()
    await waitFor(() => expect(screen.getByTestId('location')).not.toHaveTextContent('view='))
    expect(api.projectCodeDiff).not.toHaveBeenCalled()
  })

  it('reloads latest after analysis revision changes', async () => {
    vi.mocked(api.projectOverview)
      .mockResolvedValueOnce({ latestAnalysis: { id: 'latest-1' } } as never)
      .mockResolvedValueOnce({ latestAnalysis: { id: 'latest-2' } } as never)
    const view = renderPage('/code')
    expect(await screen.findByText('Analysis latest-1')).toBeInTheDocument()
    context = { ...context, analysisRevision: 1 }
    view.rerender(<MemoryRouter initialEntries={['/code']}><ProjectCodePage /><Location /></MemoryRouter>)
    await waitFor(() => expect(screen.getByText('Analysis latest-2')).toBeInTheDocument())
    expect(screen.getByTestId('location')).not.toHaveTextContent('analysis=')
  })
})
