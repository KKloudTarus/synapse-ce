import { act, render, screen, waitFor } from '@testing-library/react'
import { useState } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { mapScanResult } from '../../lib/api/scan'
import type { Engagement, ScanJob } from '../../lib/types'
import { ScanPanel } from './ScanPanel'

// Every api call the panel or its children make resolves to null unless a test sets it, so the panel
// mounts without a backend and only the scan status and stored result vary.
vi.mock('../../lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../lib/api')>()
  const fns: Record<string, ReturnType<typeof vi.fn>> = {}
  const api = new Proxy({} as Record<string, unknown>, {
    get: (_target, key: string) => (fns[key] ??= vi.fn().mockResolvedValue(null)),
  })
  return { ...actual, api }
})

const eng = {
  id: 'eng-1', name: 'Platform review', client: 'Internal', status: 'active',
  inScope: [{ kind: 'repo', value: 'https://git.example/platform.git' }], outOfScope: [],
  authorizedFrom: null, authorizedTo: null, roe: { allowedToolClasses: ['sca'], blackouts: [] },
  liveReconEnabled: false, requiresExplicitExecutionAuthorization: false, createdAt: '2026-12-01T00:00:00Z', businessAssetId: '',
} as unknown as Engagement

function jobB(): ScanJob {
  return {
    id: 'job-b', engagementId: 'eng-1', target: 'https://git.example/platform.git', kind: 'git', status: 'succeeded',
    stage: 'done', progress: 100, error: '', startedAt: '2026-12-15T10:00:00Z', finishedAt: '2026-12-15T10:05:00Z',
    debugEvents: [], engineOutcomes: [], engineCoverage: { status: 'complete', required: 0, completed: 0 },
  }
}

// storedResult is the cached result as the API returns it: produced by scanId, naming one chart.
function storedResult(scanId: string) {
  return mapScanResult({
    scan_id: scanId,
    iac_unprocessed_inputs: [{ path: 'charts/payments', kind: 'helm_chart', reason: 'helm rendering is not configured' }],
  })
}

function Harness() {
  const [job, setJob] = useState<ScanJob | null>(null)
  return (
    <MemoryRouter>
      <ScanPanel
        eng={eng}
        importedSBOM={null}
        uploadedSource={null}
        onImportedSBOMChanged={() => undefined}
        job={job}
        setJob={setJob}
        onScanned={() => undefined}
      />
    </MemoryRouter>
  )
}

describe('ScanPanel unprocessed IaC inputs', () => {
  beforeEach(() => {
    vi.mocked(api.scanStatus).mockReset()
    vi.mocked(api.latestScan).mockReset()
  })

  it('does not show an older run left in the cache beside a newer succeeded job', async () => {
    // Run A named a chart; run B succeeded with none, but its best-effort cache write failed, so the
    // cache still holds A's result.
    vi.mocked(api.scanStatus).mockResolvedValue(jobB())
    vi.mocked(api.latestScan).mockResolvedValue(storedResult('job-a'))
    render(<Harness />)
    await waitFor(() => expect(api.latestScan).toHaveBeenCalledWith('eng-1'))
    // Let the stored result settle into the panel before asserting its names stay hidden.
    await act(async () => {
      await vi.mocked(api.latestScan).mock.results[0].value
    })
    expect(screen.queryByText(/rendered infrastructure-as-code input/)).not.toBeInTheDocument()
    expect(screen.queryByText('charts/payments')).not.toBeInTheDocument()
  })

  it('shows the names when the stored result is the succeeded job\'s own', async () => {
    vi.mocked(api.scanStatus).mockResolvedValue(jobB())
    vi.mocked(api.latestScan).mockResolvedValue(storedResult('job-b'))
    render(<Harness />)
    expect(await screen.findByText('charts/payments')).toBeInTheDocument()
    expect(screen.getByText('1 rendered infrastructure-as-code input not processed')).toBeInTheDocument()
  })

  it('reopens a stored result when no job record exists', async () => {
    vi.mocked(api.scanStatus).mockResolvedValue(null)
    vi.mocked(api.latestScan).mockResolvedValue(storedResult('job-a'))
    render(<Harness />)
    expect(await screen.findByText('charts/payments')).toBeInTheDocument()
    expect(api.latestScan).toHaveBeenCalledWith('eng-1')
  })
})
