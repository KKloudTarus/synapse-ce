import { render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { ReconRun } from '../../lib/types'
import { ReconRunsList } from './ReconTab'

vi.mock('../../lib/api', () => ({
  api: { reconTools: vi.fn(), reconRuns: vi.fn(), reconRun: vi.fn(), startReconRun: vi.fn() },
  streamReconLogs: vi.fn(),
}))

const run = (id: string, patch: Partial<ReconRun>): ReconRun => ({
  id,
  engagementId: 'e1',
  tool: 'subfinder',
  target: `${id}.example.com`,
  status: 'succeeded',
  stage: 'done',
  resultCount: 0,
  startedAt: '2026-12-15T09:00:00Z',
  finishedAt: '2026-12-15T09:01:00Z',
  ...patch,
})

// Replays stored records the way they come back after a restart: no live stream, only the saved run.
const stored: ReconRun[] = [
  run('nothing', { observedCount: 0 }),
  run('dropped', { observedCount: 3 }),
  run('legacy', {}),
  run('found', { resultCount: 2, observedCount: 5 }),
  run('broken', { status: 'failed', stage: 'run', error: 'tool binary unavailable' }),
]

function rowFor(id: string): HTMLElement {
  return screen.getByText(`${id}.example.com`).closest('button') as HTMLElement
}

describe('ReconRunsList stored outcomes', () => {
  it('renders each stored outcome as a distinct state without inventing a cause', () => {
    render(<ReconRunsList runs={stored} activeId={null} onSelect={() => {}} />)

    expect(within(rowFor('nothing')).getByText('The tool completed and reported no results')).toBeInTheDocument()
    expect(within(rowFor('dropped')).getByText('All 3 reported results were out of scope and dropped')).toBeInTheDocument()
    expect(within(rowFor('legacy')).getByText(/Outcome not recorded for this run/)).toBeInTheDocument()
    expect(within(rowFor('found')).getByText('2 in scope')).toBeInTheDocument()
    expect(within(rowFor('found')).getByText('3 out-of-scope results dropped')).toBeInTheDocument()
    expect(within(rowFor('broken')).getByText('Failed at run: tool binary unavailable')).toBeInTheDocument()

    const kinds = ['nothing', 'dropped', 'legacy', 'broken'].map(
      (id) => rowFor(id).querySelector('[data-outcome]')?.getAttribute('data-outcome'),
    )
    expect(kinds).toEqual(['no-results', 'out-of-scope', 'unrecorded', 'failed'])
    // The legacy record must not claim the tool found nothing.
    expect(within(rowFor('legacy')).queryByText(/reported no results/)).toBeNull()
  })

  it('reads saved records without starting any work', () => {
    render(<ReconRunsList runs={stored} activeId={null} onSelect={() => {}} />)
    expect(api.startReconRun).not.toHaveBeenCalled()
    expect(api.reconRuns).not.toHaveBeenCalled()
  })
})
