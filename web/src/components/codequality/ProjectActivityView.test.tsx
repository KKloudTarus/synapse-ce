import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { ProjectActivityView } from './ProjectActivityView'

const analysis = {
  id: 'a1', createdAt: '2026-07-16T12:00:00Z', origin: 'server' as const, ci: null, sourceRef: 'main', sourceCommit: 'abcdef1234567890',
  gate: { passed: false, results: [{ condition: { metric: 'new_high', op: '<=', threshold: 0 }, actual: 1, passed: false }] }, gateInfo: { key: 'synapse-way', name: 'Synapse way', source: 'default' as const }, issues: { total: 2, byKind: {}, bySeverity: { critical: 1 }, byStatus: {} },
  newCode: { previousId: '', counts: { total: 2, byKind: {}, bySeverity: { critical: 1 }, byStatus: {} }, rating: { security: 'E' as const, reliability: 'A' as const, maintainability: null } },
  delta: null, measures: {}, coverage: null,
  duplication: { blocks: [], duplicatedLines: 0, totalLines: 0, files: 0 }, rating: { security: 'E' as const, reliability: 'A' as const, maintainability: 'A' as const, techDebtMinutes: 0, debtRatioPct: 0, linesOfCode: 10 },
}

describe('ProjectActivityView', () => {
  it('labels the first baseline, explains the gate, and does not fabricate coverage', () => {
    render(<ProjectActivityView analyses={[analysis]} />)
    expect(screen.getByText(/first analysis/i)).toBeInTheDocument()
    expect(screen.getByText(/Line coverage is unavailable/i)).toBeInTheDocument()
    expect(screen.getAllByText('Gate failed')).not.toHaveLength(0)
    expect(screen.getByText('New high issues')).toBeInTheDocument()
    expect(screen.getByText(/no previous successful result/i)).toBeInTheDocument()
  })

  it('shows the stored incomplete gate in both the Activity row and its expanded evidence', () => {
    const incomplete = { ...analysis, id: 'a2', gate: { ...analysis.gate, incomplete: true } }
    const passed = { ...analysis, id: 'a0', gate: { passed: true, results: [] } }
    render(<ProjectActivityView analyses={[incomplete, analysis, passed]} />)

    const row = screen.getByRole('button', { name: /gate incomplete/i })
    expect(row.closest('li')).toHaveClass('border-warning-primary')
    expect(screen.getAllByText('Gate incomplete')).toHaveLength(2)
    expect(screen.getByText(/the gate cannot pass on this analysis/i)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /gate failed/i })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /gate passed/i })).toBeInTheDocument()

    fireEvent.click(row)
    expect(row).toHaveAttribute('aria-expanded', 'false')
    expect(screen.getAllByText('Gate incomplete')).toHaveLength(1)
  })

  it('colours every chart label with a text colour of the theme', () => {
    render(<ProjectActivityView analyses={[analysis]} />)
    const chart = screen.getByRole('img', { name: /trend$/ })
    const labels = [...chart.querySelectorAll('text')]
    expect(labels.length).toBeGreaterThan(3)
    for (const label of labels) {
      expect(label).toHaveClass('fill-current')
      expect(label.getAttribute('class')).toMatch(/\btext-(primary|secondary|tertiary)\b/)
    }
    for (const badge of chart.querySelectorAll('rect')) {
      expect(badge).toHaveAttribute('fill', 'var(--color-bg-primary)')
    }
  })

  it('omits coverage direction when the immediate predecessor has no coverage', () => {
    const older = { ...analysis, id: 'a0', createdAt: '2026-07-14T12:00:00Z', coverage: { coveredLines: 80, totalLines: 100 } }
    const missing = { ...analysis, id: 'a1', createdAt: '2026-07-15T12:00:00Z', coverage: null }
    const current = { ...analysis, id: 'a2', createdAt: '2026-07-16T12:00:00Z', coverage: { coveredLines: 75, totalLines: 100 } }
    render(<ProjectActivityView analyses={[current, missing, older]} />)
    fireEvent.click(screen.getByRole('combobox', { name: 'Trend metric' }))
    fireEvent.click(screen.getByRole('option', { name: 'Line coverage' }))
    expect(screen.queryByText('Regressing')).not.toBeInTheDocument()
    expect(screen.queryByText('Improving')).not.toBeInTheDocument()
  })

  it.each(['Line coverage', 'Duplication density'])('excludes zero-denominator snapshots from the %s trend', (metric) => {
    const unmeasured = { ...analysis, id: 'empty', coverage: { coveredLines: 0, totalLines: 0 } }
    const measured = { ...analysis, id: 'measured', coverage: { coveredLines: 75, totalLines: 100 }, duplication: { ...analysis.duplication, duplicatedLines: 25, totalLines: 100 } }
    const measuredZero = { ...analysis, id: 'zero', coverage: { coveredLines: 0, totalLines: 100 }, duplication: { ...analysis.duplication, totalLines: 100 } }
    const { rerender } = render(<ProjectActivityView analyses={[unmeasured, measured]} />)
    fireEvent.click(screen.getByRole('combobox', { name: 'Trend metric' }))
    fireEvent.click(screen.getByRole('option', { name: metric }))

    const trend = screen.getByLabelText(`${metric} trend`)
    expect(within(trend).queryByText('0.0%')).not.toBeInTheDocument()
    expect(within(trend).getByText(metric === 'Line coverage' ? '75.0%' : '25.0%')).toBeInTheDocument()
    expect(screen.queryByText(/^(Improving|Regressing|Unchanged)$/)).not.toBeInTheDocument()

    rerender(<ProjectActivityView analyses={[measured, unmeasured]} />)
    expect(within(screen.getByLabelText(`${metric} trend`)).queryByText('0.0%')).not.toBeInTheDocument()
    expect(screen.queryByText(/^(Improving|Regressing|Unchanged)$/)).not.toBeInTheDocument()

    rerender(<ProjectActivityView analyses={[measuredZero, measured]} />)
    expect(within(screen.getByLabelText(`${metric} trend`)).getByText('0.0%')).toBeInTheDocument()
    expect(screen.getByText(metric === 'Line coverage' ? 'Regressing' : 'Improving')).toBeInTheDocument()
  })

  it.each([
    ['Line coverage', 'No executable lines were recorded'],
    ['Duplication density', 'no duplication report was supplied'],
  ])('explains when no analysis measured %s', (metric, reason) => {
    render(<ProjectActivityView analyses={[{ ...analysis, coverage: { coveredLines: 0, totalLines: 0 } }]} />)
    fireEvent.click(screen.getByRole('combobox', { name: 'Trend metric' }))
    fireEvent.click(screen.getByRole('option', { name: metric }))
    expect(screen.queryByLabelText(`${metric} trend`)).not.toBeInTheDocument()
    expect(screen.getByText(reason, { exact: false })).toBeInTheDocument()
  })

  it('shows a duplication report with no eligible lines as a measured zero', () => {
    render(<ProjectActivityView analyses={[{ ...analysis, duplicationAvailable: true, measures: { duplication_density: 0 } }]} />)
    fireEvent.click(screen.getByRole('combobox', { name: 'Trend metric' }))
    fireEvent.click(screen.getByRole('option', { name: 'Duplication density' }))
    expect(within(screen.getByLabelText('Duplication density trend')).getByText('0.0%')).toBeInTheDocument()
    expect(screen.queryByText(/Duplication density is unavailable/)).not.toBeInTheDocument()
  })

  it('switches to scoped New Code metrics with an accessible toggle', () => {
    render(<ProjectActivityView analyses={[analysis]} />)
    const toggle = screen.getByRole('button', { name: 'New Code' })
    fireEvent.click(toggle)
    expect(toggle).toHaveAttribute('aria-pressed', 'true')
    expect(screen.getByRole('combobox', { name: 'Trend metric' })).toHaveTextContent('New issues')
    expect(screen.queryByText(/Line coverage is unavailable/i)).not.toBeInTheDocument()
  })

  it('omits unavailable grades from the trend', () => {
    const unknown = { ...analysis, rating: { ...analysis.rating, security: '?' as const } }
    render(<ProjectActivityView analyses={[unknown]} />)
    fireEvent.click(screen.getByRole('combobox', { name: 'Trend metric' }))
    fireEvent.click(screen.getByRole('option', { name: 'Security rating' }))
    expect(screen.getByText(/Rating is unavailable because the analysis did not provide a grade/i)).toBeInTheDocument()
    expect(screen.queryByLabelText(/Security rating trend/)).not.toBeInTheDocument()
  })

  it('marks a pipeline-recorded analysis and links its run', () => {
    const fromCI = {
      ...analysis,
      id: 'ci-1',
      origin: 'ci' as const,
      ci: { provider: 'github-actions', runUrl: 'https://github.com/acme/app/actions/runs/7', runId: '7', branch: 'main', actor: 'octocat' },
    }
    render(<ProjectActivityView analyses={[fromCI, analysis]} />)
    expect(screen.getByText(/from CI · github-actions/i)).toBeInTheDocument()
    const link = screen.getByRole('link', { name: /pipeline run #7/i })
    expect(link).toHaveAttribute('href', 'https://github.com/acme/app/actions/runs/7')
    // The server analysis beside it carries no such marker.
    expect(screen.getAllByText(/from CI/i)).toHaveLength(1)
  })

  it('loads older history on demand', () => {
    const onLoadOlder = vi.fn()
    render(<ProjectActivityView analyses={[analysis]} hasOlder onLoadOlder={onLoadOlder} />)
    fireEvent.click(screen.getByRole('button', { name: 'Load older analyses' }))
    expect(onLoadOlder).toHaveBeenCalledOnce()
    expect(screen.queryByText(/first analysis/i)).not.toBeInTheDocument()
  })
})
