import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import type { Engagement } from '../../../lib/types'
import { EngagementTable } from './EngagementTable'

function engagement(overrides: Partial<Engagement> = {}): Engagement {
  return {
    id: 'eng-1234567890abcdef',
    name: 'Review NodeGoat',
    client: 'Review',
    status: 'draft',
    inScope: [{ kind: 'repo', value: 'https://github.com/OWASP/NodeGoat' }],
    outOfScope: [],
    authorizedFrom: null,
    authorizedTo: null,
    roe: { allowedToolClasses: [], blackouts: [] },
    liveReconEnabled: false,
    createdAt: new Date(Date.now() - 5 * 60_000).toISOString(),
    businessAssetId: '',
    ...overrides,
  }
}

function renderTable(engagements: Engagement[], onSort = vi.fn()) {
  render(
    <MemoryRouter>
      <EngagementTable
        engagements={engagements}
        assetNames={{}}
        sortField="lastScanDate"
        sortDirection="desc"
        onSort={onSort}
        page={1}
        pageSize={20}
        totalItems={engagements.length}
        onPageChange={vi.fn()}
        onPageSizeChange={vi.fn()}
      />
    </MemoryRouter>,
  )
  return within(screen.getAllByRole('row')[1])
}

describe('EngagementTable honest columns', () => {
  it('keeps sorting, identity, status and actions available in the compact list', () => {
    const onSort = vi.fn()
    const name = 'Đối soát thanh toán — an-unbroken-name-longer-than-the-visible-card'
    const row = renderTable([engagement({ name, status: 'active' })], onSort)
    const picker = screen.getByRole('combobox', { name: 'Sort engagements by' })
    expect(picker).toHaveDisplayValue('Last Scan')
    fireEvent.click(screen.getByRole('button', { name: 'Sort ascending' }))
    expect(onSort).toHaveBeenCalledWith('lastScanDate')
    fireEvent.change(picker, { target: { value: 'status' } })
    expect(onSort).toHaveBeenCalledWith('status')
    expect(row.getByRole('link', { name })).toHaveAttribute('href', '/engagements/eng-1234567890abcdef')
    expect(row.getByText('Active')).toBeInTheDocument()
    fireEvent.click(row.getByRole('button', { name: 'Actions for engagement' }))
    expect(row.getByRole('menuitem', { name: 'View Details' })).toBeInTheDocument()
  })

  it('does not claim zero findings when the list endpoint reports no count', () => {
    const row = renderTable([engagement()])

    expect(row.getByLabelText('Findings count not reported by the list endpoint')).toBeInTheDocument()
    expect(row.queryByText('0')).not.toBeInTheDocument()
  })

  it('shows the count when the endpoint does report one', () => {
    const row = renderTable([
      engagement({ findingsCount: { total: 446, critical: 3, high: 40, medium: 200, low: 203 } }),
    ])

    expect(row.getByText('446')).toBeInTheDocument()
    expect(row.queryByLabelText(/not reported by the list endpoint/)).not.toBeInTheDocument()
  })

  it('says not scanned instead of showing the creation time as a scan', () => {
    const row = renderTable([engagement()])

    expect(row.getByText('Not scanned')).toBeInTheDocument()
    expect(row.queryByText(/^Created/)).not.toBeInTheDocument()
  })

  it('reports the last scan with its state and time', () => {
    const row = renderTable([
      engagement({ lastScanDate: new Date(Date.now() - 2 * 3_600_000).toISOString(), lastScanStatus: 'succeeded', findingsCount: { total: 0, critical: 0, high: 0, medium: 0, low: 0 } }),
    ])

    expect(row.getByText('Scanned')).toBeInTheDocument()
    expect(row.getByText('2h ago')).toBeInTheDocument()
    expect(row.getByText('0')).toBeInTheDocument()
    expect(row.queryByText(/^Created/)).not.toBeInTheDocument()
  })

  it('marks a failed last scan', () => {
    const row = renderTable([
      engagement({ lastScanDate: new Date(Date.now() - 86_400_000).toISOString(), lastScanStatus: 'failed' }),
    ])

    expect(row.getByText('Scan failed')).toBeInTheDocument()
    expect(row.getByText('1d ago')).toBeInTheDocument()
  })

  it.each([
    { name: 'an admitted job a worker has not claimed', stage: 'queued', label: 'Waiting for worker', absent: 'Scanning' },
    { name: 'a claimed job that recorded a pipeline stage', stage: 'scanning vulnerabilities', label: 'Scanning', absent: 'Waiting for worker' },
    { name: 'a running job without a recorded stage (older API)', stage: undefined, label: 'Scan pending', absent: 'Scanning' },
  ])('reads $name from its recorded stage and calls the time the submission', ({ stage, label, absent }) => {
    const row = renderTable([
      engagement({ lastScanDate: new Date(Date.now() - 3 * 60_000).toISOString(), lastScanStatus: 'running', lastScanStage: stage }),
    ])

    expect(row.getByText(label)).toBeInTheDocument()
    expect(row.queryByText(absent)).not.toBeInTheDocument()
    expect(row.getByText('submitted 3m ago')).toBeInTheDocument()
    expect(row.queryByText(/^started/)).not.toBeInTheDocument()
  })

  it('reads a job waiting for a retry from its queue state, not the stage of the earlier attempt', () => {
    const row = renderTable([
      engagement({ lastScanDate: new Date().toISOString(), lastScanStatus: 'running', lastScanStage: 'deriving findings', lastScanQueueState: 'retry' }),
    ])

    expect(row.getByText('Retry queued')).toBeInTheDocument()
    expect(row.queryByText('Scanning')).not.toBeInTheDocument()
  })

  it('keeps counts from a previous result beside a newer queued job', () => {
    const row = renderTable([
      engagement({
        lastScanDate: new Date(Date.now() - 60_000).toISOString(),
        lastScanStatus: 'running',
        lastScanStage: 'queued',
        findingsCount: { total: 3, critical: 0, high: 1, medium: 2, low: 0 },
      }),
    ])

    expect(row.getByText('Waiting for worker')).toBeInTheDocument()
    expect(row.queryByText('Scanned')).not.toBeInTheDocument()
    expect(row.queryByTitle('No findings from previous runs; the current scan has not finished')).not.toBeInTheDocument()
  })
})
