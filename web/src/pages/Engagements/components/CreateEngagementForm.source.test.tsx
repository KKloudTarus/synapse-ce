import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../../lib/api'
import type { AssessmentCycleSummary } from '../../../lib/types'
import { MAX_SOURCE_BYTES } from '../../../hooks/useRetestSource'
import { CreateEngagementForm } from './CreateEngagementForm'

vi.mock('../../../lib/api', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../lib/api')>(),
  api: {
    listBusinessAssets: vi.fn(),
    listProjects: vi.fn(),
    listAssessmentCycles: vi.fn(),
    listAssessmentCycleMembers: vi.fn(),
    createRetest: vi.fn(),
    uploadedSource: vi.fn(),
    getEngagement: vi.fn(),
    createEngagement: vi.fn(),
    createEngagementFromSource: vi.fn(),
    startScan: vi.fn(),
  },
}))

function fileOfSize(name: string, bytes: number): File {
  const file = new File(['x'], name)
  Object.defineProperty(file, 'size', { value: bytes })
  return file
}

function textContentOf(exact: string) {
  return (_: string, element: Element | null) => element?.textContent === exact
}

const predecessorCycle: AssessmentCycleSummary = {
  id: 'cycle-1', name: 'Payments Cycle', boundaryKind: 'asset_project', businessAssetId: 'asset-1', projectId: 'project-1', status: 'open',
  rootAssessmentId: 'assessment-0', selectedHeadAssessmentId: 'assessment-1', activeClosureManifestId: '', activeClosureCycleVersion: 0,
  nextRetestNumber: 2, version: 3, createdAt: '2026-08-20T00:00:00Z', updatedAt: '2026-09-01T00:00:00Z', createdBy: 'operator', updatedBy: 'operator',
  memberCount: 1, activeBranchCount: 1, latestAssessmentId: 'assessment-1', latestRetestNumber: 1,
  members: [
    { assessmentId: 'assessment-1', assessmentStatus: 'completed', assessmentType: 'initial', predecessorAssessmentId: '', retestNumber: 0, relationshipVersion: 1, createdAt: '2026-08-20T00:00:00Z', createdBy: 'operator', archivedAt: null },
  ],
  membersNextCursor: '', rootSnapshotId: 'snapshot-0', currentSnapshotId: 'snapshot-1', comparisonId: 'comparison-1', comparisonStatus: 'complete', comparisonSummary: null,
  selectedHeadLastScanAt: '2026-09-01T00:00:00Z', scanStaleness: 'fresh',
}

describe('CreateEngagementForm source package selection', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.listBusinessAssets).mockResolvedValue({ items: [], total: 0, limit: 200, offset: 0 })
    vi.mocked(api.listProjects).mockResolvedValue([])
    vi.mocked(api.uploadedSource).mockResolvedValue(null as never)
  })

  it('displays the shared nonzero size text for small synthetic selections', async () => {
    render(<CreateEngagementForm onCreated={vi.fn()} />)
    fireEvent.click(screen.getByRole('radio', { name: /Upload package/ }))
    for (const [bytes, expected] of [[1, '1 KiB'], [52428, '52 KiB'], [52429, '52 KiB'], [1024 * 1024, '1.0 MiB']] as const) {
      fireEvent.change(screen.getByLabelText('Source package'), { target: { files: [fileOfSize('source.zip', bytes)] } })
      expect(await screen.findByText(textContentOf(expected))).toBeInTheDocument()
      expect(screen.queryByText(textContentOf('0.0 MiB'))).not.toBeInTheDocument()
    }
  })

  it('rejects an empty archive and one byte over the limit, and accepts exactly the limit', async () => {
    render(<CreateEngagementForm onCreated={vi.fn()} />)
    fireEvent.click(screen.getByRole('radio', { name: /Upload package/ }))
    fireEvent.change(screen.getByLabelText('Source package'), { target: { files: [fileOfSize('empty.zip', 0)] } })
    expect(await screen.findByText('Source package must be non-empty and 512 MiB or smaller.')).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Source package'), { target: { files: [fileOfSize('huge.zip', MAX_SOURCE_BYTES + 1)] } })
    expect(screen.getByText('Source package must be non-empty and 512 MiB or smaller.')).toBeInTheDocument()
    expect(screen.queryByText('huge.zip')).not.toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Source package'), { target: { files: [fileOfSize('exact.zip', MAX_SOURCE_BYTES)] } })
    expect(await screen.findByText('exact.zip')).toBeInTheDocument()
    expect(screen.getByText(textContentOf('512.0 MiB'))).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('qualifies the linked-target hint with the operator policy', () => {
    render(<CreateEngagementForm onCreated={vi.fn()} />)
    expect(screen.getByText(textContentOf('Use a repository URL, domain, or other scoped target. A server path works only if the operator has enabled local paths and it is inside an allowed directory.'))).toBeInTheDocument()
  })
})

describe('CreateEngagementForm Re-test upload shares the size formatter', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.listBusinessAssets).mockResolvedValue({ items: [], total: 0, limit: 200, offset: 0 })
    vi.mocked(api.listProjects).mockResolvedValue([])
    vi.mocked(api.listAssessmentCycles).mockResolvedValue({ items: [predecessorCycle], nextCursor: '', migrationPending: [], migrationPendingTotal: 0 })
    vi.mocked(api.uploadedSource).mockResolvedValue({
      versionId: 'version-current', filename: 'current.zip', size: 1234, sha256: 'a'.repeat(64), target: '', uploadedBy: 'alice', uploadedAt: '2026-09-08T00:00:00Z',
    })
  })

  it('shows the same size text for a small retest archive once upload-new is selected', async () => {
    render(<CreateEngagementForm assessmentLifecycleEnabled onCreated={vi.fn()} />)
    fireEvent.click(screen.getByRole('radio', { name: /Re-test existing assessment/ }))
    fireEvent.click(await screen.findByRole('radio', { name: /Upload new source/ }))
    for (const [bytes, expected] of [[1, '1 KiB'], [52429, '52 KiB'], [1024 * 1024, '1.0 MiB']] as const) {
      fireEvent.change(screen.getByLabelText('Re-test source archive'), { target: { files: [fileOfSize('updated.tar.gz', bytes)] } })
      expect(await screen.findByText(textContentOf(`${expected} · Ready to upload when the Re-test is created`))).toBeInTheDocument()
    }
  })
})
