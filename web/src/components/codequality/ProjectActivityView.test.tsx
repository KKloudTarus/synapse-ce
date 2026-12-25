import { fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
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
      expect(label).toHaveClass('fill-current', 'text-[11px]')
      expect(label.getAttribute('class')).toMatch(/\btext-(primary|secondary|tertiary)\b/)
    }
    for (const badge of chart.querySelectorAll('rect')) {
      expect(badge).toHaveAttribute('fill', 'var(--color-bg-primary)')
    }
  })

  describe('at a measured width', () => {
    const history = (count: number) => Array.from({ length: count }, (_, i) => ({
      ...analysis, id: `h${i}`, createdAt: new Date(Date.UTC(2026, 6, 30 - i, 12)).toISOString(),
      sourceCommit: `c0ffee${String(i).padStart(6, '0')}ff`, issues: { ...analysis.issues, total: 100 + i },
    }))
    const at = (width: number) => vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(width)
    afterEach(() => vi.restoreAllMocks())

    it.each([290, 1326])('draws the chart at %d px without scaling its text', (width) => {
      at(width)
      render(<ProjectActivityView analyses={history(3)} />)
      expect(screen.getByRole('img', { name: /issues trend/ })).toHaveAttribute('viewBox', `0 0 ${width} 176`)
    })

    it.each([
      [290, 25],
      [290, 3],
      [290, 1],
      [1326, 25],
      [1326, 100],
    ])('keeps chart labels apart at %d px with %d analyses', (width, count) => {
      at(width)
      render(<ProjectActivityView analyses={history(count)} />)
      const chart = screen.getByRole('img', { name: /issues trend/ })
      const commits = within(chart).getAllByText(/^c0ffee/, { selector: 'text' }).map((label) => Number(label.getAttribute('x')))
      expect(within(chart).getByText('c0ffee000000', { selector: 'text' })).toBeInTheDocument()
      commits.slice(1).forEach((x, i) => expect(x - commits[i]).toBeGreaterThanOrEqual(92))
      const badges = [...chart.querySelectorAll('rect')]
      expect(badges).toHaveLength(commits.length)
      const tick = Math.max(...[...chart.querySelectorAll('text[text-anchor="end"]')].map((t) => Number(t.getAttribute('x'))))
      expect(commits[0] - Number(badges[0].getAttribute('width')) / 2).toBeGreaterThan(tick)
    })

    it('keeps time off the axis when a localized timestamp has no comma', () => {
      at(290)
      const timestamp = '2026. 7. 30. 오후 7:00'
      vi.spyOn(Date.prototype, 'toLocaleString').mockReturnValue(timestamp)
      render(<ProjectActivityView analyses={history(25)} />)
      const chart = screen.getByRole('img', { name: /issues trend/ })
      expect(within(chart).queryByText(timestamp, { selector: 'text' })).toBeNull()
      expect(within(chart).getByText(new Date(history(1)[0].createdAt).toLocaleDateString(undefined, { dateStyle: 'short' }), { selector: 'text' })).toBeInTheDocument()
    })

    it('widens the badge for a large value', () => {
      at(290)
      render(<ProjectActivityView analyses={[{ ...analysis, issues: { ...analysis.issues, total: 1234567 } }]} />)
      const chart = screen.getByRole('img', { name: /issues trend/ })
      expect(within(chart).getByText('1,234,567')).toBeInTheDocument()
      expect(Number(chart.querySelector('rect')!.getAttribute('width'))).toBeGreaterThanOrEqual(9 * 7)
    })

    it('lists every analysis in the history table, newest first, whatever the chart labels', () => {
      at(290)
      render(<ProjectActivityView analyses={history(25)} />)
      const table = screen.getByRole('region', { name: 'issues history' })
      expect(table).toHaveAttribute('tabindex', '0')
      expect(table).toHaveClass('max-h-64', 'overflow-y-auto')
      const rows = within(table).getAllByRole('row').slice(1)
      expect(rows).toHaveLength(25)
      expect(rows[0]).toHaveTextContent('c0ffee000000100')
      expect(rows[24]).toHaveTextContent('c0ffee000024124')
      expect(within(table).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['Analysis (25)', 'Commit', 'issues'])
    })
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

  describe('with a result limited to changed lines', () => {
    const issues = (total: number) => ({ ...analysis.issues, total })
    const older = { ...analysis, id: 'full-1', createdAt: '2026-07-14T12:00:00Z', issues: issues(60) }
    const partial = {
      ...analysis, id: 'partial', createdAt: '2026-07-15T12:00:00Z', issues: issues(4), changedLinesOnly: true,
      newCode: { ...analysis.newCode, previousId: 'full-1' },
      delta: { issues: issues(-56), measures: {}, ratings: {} },
    }
    const newer = {
      ...analysis, id: 'full-2', createdAt: '2026-07-16T12:00:00Z', issues: issues(64),
      newCode: { ...analysis.newCode, previousId: 'full-1' }, delta: { issues: issues(4), measures: {}, ratings: {} },
    }

    it('marks it in the timeline and leaves it out of the trend and the direction', () => {
      const { rerender } = render(<ProjectActivityView analyses={[newer, partial, older]} />)

      expect(screen.getByRole('button', { name: /changed lines only/i })).toBeInTheDocument()
      const trend = screen.getByRole('img', { name: /issues trend/i })
      expect(within(trend).getByText('64')).toBeInTheDocument()
      expect(within(trend).getByText('60')).toBeInTheDocument()
      expect(within(trend).queryByText('4')).not.toBeInTheDocument()
      expect(screen.getByText('Regressing')).toBeInTheDocument()

      // As the newest result it would otherwise read as 56 issues fixed.
      rerender(<ProjectActivityView analyses={[partial, older]} />)
      expect(screen.queryByText(/^(Improving|Regressing|Unchanged)$/)).not.toBeInTheDocument()
    })

    it('explains the result and shows no change against the previous analysis', () => {
      render(<ProjectActivityView analyses={[partial, older]} />)
      expect(screen.getByText('Issues in this result')).toBeInTheDocument()
      expect(screen.queryByText('Total issues', { selector: 'div' })).not.toBeInTheDocument()
      expect(screen.queryByText(/vs previous/)).not.toBeInTheDocument()
      expect(screen.getByText(/leaves out findings outside the changed lines/i)).toBeInTheDocument()
      expect(screen.getByText('New issues are compared with full analysis full-1.')).toBeInTheDocument()
    })

    it('keeps the first full analysis labelled when an older result is partial', () => {
      render(<ProjectActivityView analyses={[older, partial]} />)
      expect(screen.getByRole('button', { name: /first analysis/i })).not.toHaveTextContent('changed lines only')
    })

    it('says why there is no trend when no full analysis is loaded', () => {
      render(<ProjectActivityView analyses={[{ ...partial, newCode: analysis.newCode }]} />)
      expect(screen.getByText(/No full analysis is loaded/)).toBeInTheDocument()
      expect(screen.queryByRole('img', { name: /trend/i })).not.toBeInTheDocument()
      expect(screen.getByRole('button', { name: /changed lines only/i })).toBeInTheDocument()
      expect(screen.getByText('No full analysis exists to compare with.')).toBeInTheDocument()
    })
  })

  it('names the checks that differ from the baseline, and says nothing when none do', () => {
    const changed = { ...analysis, newCode: { ...analysis.newCode, addedChecks: ['bugs', 'structural'], droppedChecks: ['static_analysis'] } }
    const { rerender } = render(<ProjectActivityView analyses={[changed]} />)
    expect(screen.getByText(/did not complete the same checks/)).toHaveTextContent(
      'This analysis and its baseline did not complete the same checks. Not in the baseline: bug check, structural check (existing problems found this way count as new). Only in the baseline: static analysis (issues found this way are missing, not fixed).',
    )
    rerender(<ProjectActivityView analyses={[{ ...changed, newCode: { ...changed.newCode, addedChecks: [], droppedChecks: [] } }]} />)
    expect(screen.queryByText(/did not complete the same checks/)).not.toBeInTheDocument()
  })

  it('loads older history on demand', () => {
    const onLoadOlder = vi.fn()
    render(<ProjectActivityView analyses={[analysis]} hasOlder onLoadOlder={onLoadOlder} />)
    fireEvent.click(screen.getByRole('button', { name: 'Load older analyses' }))
    expect(onLoadOlder).toHaveBeenCalledOnce()
    expect(screen.queryByText(/first analysis/i)).not.toBeInTheDocument()
  })
})
