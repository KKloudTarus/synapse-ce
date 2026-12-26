import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { useState } from 'react'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { Engagement, ScanJob } from '../../lib/types'
import { ScanPanel } from './ScanPanel'

// Every api call the panel or its children make resolves to null unless a test sets it, so only the
// job the status read returns varies between cases.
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

function job(overrides: Partial<ScanJob>): ScanJob {
  return {
    id: 'job-1', engagementId: 'eng-1', target: 'https://git.example/platform.git', kind: 'git', status: 'running',
    stage: 'queued', progress: 0, error: '', startedAt: '2026-12-15T10:00:00Z', finishedAt: null, debugEvents: [],
    ...overrides,
  }
}

function Harness() {
  const [current, setCurrent] = useState<ScanJob | null>(null)
  return (
    <MemoryRouter>
      <ScanPanel
        eng={eng}
        importedSBOM={null}
        uploadedSource={null}
        onImportedSBOMChanged={() => undefined}
        job={current}
        setJob={setCurrent}
        onScanned={() => undefined}
      />
    </MemoryRouter>
  )
}

async function renderWith(status: ScanJob) {
  vi.mocked(api.scanStatus).mockResolvedValue(status)
  render(<Harness />)
  await waitFor(() => expect(api.scanStatus).toHaveBeenCalledWith('eng-1'))
}

describe('ScanPanel queued versus executing scans', () => {
  beforeEach(() => {
    vi.mocked(api.scanStatus).mockReset()
    vi.mocked(api.latestScan).mockReset()
  })

  it('shows an unclaimed job as waiting, with no determinate progress at zero', async () => {
    await renderWith(job({ stage: 'queued', progress: 0 }))
    const action = await screen.findByRole('button', { name: /Queued…/ })
    expect(action).toBeDisabled()
    expect(screen.getByText('Waiting for a worker to start the scan')).toBeInTheDocument()
    expect(screen.queryByText('Scanning…')).not.toBeInTheDocument()
    expect(screen.queryByText('0%')).not.toBeInTheDocument()
    const bar = screen.getByRole('progressbar', { name: 'Scan progress' })
    expect(bar).not.toHaveAttribute('aria-valuenow')
    const fill = bar.firstElementChild as HTMLElement
    expect(fill.style.width).toBe('')
    expect(fill).toHaveClass('w-0')
  })

  it.each([
    { name: 'a claimed job reporting its first stage', stage: 'acquiring target', progress: 5 },
    { name: 'a reclaimed job resuming from a recorded stage', stage: 'generating SBOM', progress: 35 },
  ])('shows $name as executing with its recorded progress', async ({ stage, progress }) => {
    await renderWith(job({ stage, progress }))
    expect(await screen.findByRole('button', { name: /Scanning…/ })).toBeDisabled()
    expect(screen.getByText(`${stage}…`)).toBeInTheDocument()
    expect(screen.getByText(`${progress}%`)).toBeInTheDocument()
    expect(screen.getByRole('progressbar', { name: 'Scan progress' })).toHaveAttribute('aria-valuenow', String(progress))
    expect(screen.queryByText('Waiting for a worker to start the scan')).not.toBeInTheDocument()
  })

  it('shows a job waiting for a retry as waiting, without the earlier attempt progress', async () => {
    await renderWith(job({
      stage: 'deriving findings', progress: 92, queueState: 'retry',
      debugEvents: [{ step: 'derive', stage: 'deriving findings', status: 'running', durationMs: 0 }] as unknown as ScanJob['debugEvents'],
    }))
    expect(await screen.findByRole('button', { name: /Retry queued…/ })).toBeDisabled()
    expect(screen.getByText('Waiting for a worker to retry the scan')).toBeInTheDocument()
    expect(screen.queryByText('92%')).not.toBeInTheDocument()
    expect(screen.queryByText('deriving findings…')).not.toBeInTheDocument()
    expect(screen.queryByText('in progress')).not.toBeInTheDocument()
    expect(screen.getByRole('progressbar', { name: 'Scan progress' })).not.toHaveAttribute('aria-valuenow')
  })

  it('shows a reclaimed job as executing', async () => {
    await renderWith(job({ stage: 'deriving findings', progress: 92, queueState: 'reclaimed' }))
    expect(await screen.findByRole('button', { name: /Scanning…/ })).toBeDisabled()
    expect(screen.getByText('92%')).toBeInTheDocument()
  })

  it.each(['claimed', 'reclaimed'] as const)('does not call a %s job queued before its first stage', async (queueState) => {
    await renderWith(job({ stage: 'queued', queueState }))
    expect(await screen.findByRole('button', { name: /Scanning…/ })).toBeDisabled()
    expect(screen.getByText('starting…')).toBeInTheDocument()
    expect(screen.queryByText('queued…')).not.toBeInTheDocument()
  })

  it('does not read a running job without a recorded stage as execution', async () => {
    await renderWith(job({ stage: '' }))
    expect(await screen.findByRole('button', { name: /Submitted…/ })).toBeDisabled()
    expect(screen.getByText('Scan submitted; execution status not reported yet')).toBeInTheDocument()
    expect(screen.queryByText('Scanning…')).not.toBeInTheDocument()
    expect(screen.getByRole('progressbar', { name: 'Scan progress' })).not.toHaveAttribute('aria-valuenow')
  })

  it('blocks submission after a failed status lookup and retries without implying execution', async () => {
    vi.mocked(api.scanStatus)
      .mockRejectedValueOnce(new Error('Read unavailable'))
      .mockResolvedValue(job({ queueState: 'retry', stage: 'deriving findings', progress: 92 }))
    render(<Harness />)
    expect(await screen.findByText('Could not load scan status: Read unavailable')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Run scan' })).toBeDisabled()
    expect(screen.queryByText('Scanning…')).not.toBeInTheDocument()
    expect(screen.queryByRole('progressbar', { name: 'Scan progress' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry scan status' }))
    expect(await screen.findByRole('button', { name: 'Retry queued…' })).toBeDisabled()
    expect(screen.queryByText(/Could not load scan status/)).not.toBeInTheDocument()
    expect(screen.getByRole('progressbar', { name: 'Scan progress' })).not.toHaveAttribute('aria-valuenow')
  })

  it.each([
    { name: 'success', status: 'succeeded' as const, stage: 'done' },
    { name: 'failure', status: 'failed' as const, stage: 'failed' },
  ])('offers a new scan after terminal $name', async ({ status, stage }) => {
    await renderWith(job({ status, stage, progress: 100, finishedAt: '2026-12-15T10:05:00Z', error: status === 'failed' ? 'boom' : '' }))
    expect(await screen.findByRole('button', { name: /Run scan/ })).toBeInTheDocument()
    expect(screen.queryByRole('progressbar', { name: 'Scan progress' })).not.toBeInTheDocument()
    expect(screen.queryByText('Waiting for a worker to start the scan')).not.toBeInTheDocument()
  })
})
