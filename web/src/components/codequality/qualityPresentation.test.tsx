import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { ProjectGateResult } from '../../lib/types'
import { conditionValues, GateEvidence, isPercentMetric, metricValue } from './qualityPresentation'

const percentMetrics = [
  'coverage',
  'duplication_density',
  'new_coverage',
  'new_duplication',
  'security_hotspots_reviewed',
  'new_security_hotspots_reviewed',
]

describe('metricValue', () => {
  it.each(percentMetrics)('formats %s as a percentage', (metric) => {
    expect(isPercentMetric(metric)).toBe(true)
    expect(metricValue(metric, 80)).toBe('80.0%')
    expect(metricValue(metric, 3)).toBe('3.0%')
    expect(metricValue(metric, 12.5)).toBe('12.5%')
    expect(metricValue(metric, 0)).toBe('0.0%')
  })

  it.each([
    [79.96, 80, '79.96%'],
    [3.04, 3, '3.04%'],
    [99.96, undefined, '99.96%'],
    [0.04, undefined, '0.04%'],
    [100, undefined, '100.0%'],
    [80, 80, '80.0%'],
  ])('formats %s against threshold %s as %s', (value, threshold, want) => {
    expect(metricValue('new_coverage', value, threshold)).toBe(want)
  })

  it.each([
    ['new_issues', 4, '4'],
    ['new_critical', 0, '0'],
    ['total_critical', 1200, (1200).toLocaleString()],
    ['max_instability', 0.375, '0.38'],
    ['max_efferent_coupling', 12, '12'],
  ])('keeps %s as a plain number', (metric, value, want) => {
    expect(isPercentMetric(metric)).toBe(false)
    expect(metricValue(metric, value)).toBe(want)
  })

  it('keeps ratings as grades', () => {
    expect(isPercentMetric('reliability_rating')).toBe(false)
    expect(metricValue('reliability_rating', 1)).toBe('A')
    expect(metricValue('security_rating', 5)).toBe('E')
  })
})

describe('GateEvidence', () => {
  it('shows the percent sign on new code coverage and duplication conditions', () => {
    const gate: ProjectGateResult = {
      passed: false,
      results: [
        { condition: { metric: 'new_duplication', op: '<=', threshold: 3 }, actual: 12.5, passed: false },
        { condition: { metric: 'new_coverage', op: '>=', threshold: 80 }, actual: 90, passed: true },
      ],
    }
    render(<GateEvidence gate={gate} info={{ key: 'default', name: 'Default gate', source: 'default' }} />)

    expect(screen.getByText('12.5%')).toBeInTheDocument()
    expect(screen.getByText('(<= 3.0%)')).toBeInTheDocument()
    expect(screen.getByText('90.0%')).toBeInTheDocument()
    expect(screen.getByText('(>= 80.0%)')).toBeInTheDocument()
  })

  it('never clips the value or the threshold of a condition', () => {
    const gate: ProjectGateResult = {
      passed: true,
      results: [{ condition: { metric: 'new_coverage', op: '>=', threshold: 80 }, actual: 100, passed: true }],
    }
    const { container } = render(<GateEvidence gate={gate} info={{ key: 'default', name: 'Default gate', source: 'default' }} />)
    const threshold = screen.getByText(/80\.0%/)
    for (let node: HTMLElement | null = threshold; node && node !== container; node = node.parentElement) {
      expect(node).not.toHaveClass('truncate')
      expect(node).not.toHaveClass('overflow-hidden')
    }
  })

  it('does not round a failed value onto its threshold', () => {
    const gate: ProjectGateResult = {
      passed: false,
      results: [{ condition: { metric: 'new_coverage', op: '>=', threshold: 80 }, actual: 79.96, passed: false }],
    }
    render(<GateEvidence gate={gate} info={{ key: 'default', name: 'Default gate', source: 'default' }} />)

    expect(screen.getByText('79.96%')).toBeInTheDocument()
    expect(screen.getByText('(>= 80.00%)')).toBeInTheDocument()
  })

  it.each([
    [79.96, 79.95, '79.96%', '79.95%'],
    [3.04, 3.05, '3.04%', '3.05%'],
    [80, 80.04, '80.00%', '80.04%'],
    [3.1, 3.05, '3.10%', '3.05%'],
    [3.0501, 3.05, '3.0501%', '3.0500%'],
    [12.5, 3, '12.5%', '3.0%'],
    [80, 80, '80.0%', '80.0%'],
  ])('shows actual %s and threshold %s as %s and %s', (actual, threshold, wantActual, wantThreshold) => {
    expect(conditionValues('new_coverage', actual, threshold)).toEqual({ actual: wantActual, threshold: wantThreshold })
  })

  it('keeps plain and unmeasured condition values unchanged', () => {
    expect(conditionValues('new_issues', 4, 0)).toEqual({ actual: '4', threshold: '0' })
    expect(conditionValues('new_duplication', undefined, 3)).toEqual({ actual: 'no data', threshold: '3.0%' })
  })

  it('keeps no data for an unmeasured percentage condition', () => {
    const gate: ProjectGateResult = {
      passed: false,
      results: [{ condition: { metric: 'new_duplication', op: '<=', threshold: 3 }, actual: 0, passed: false, unmeasured: true }],
    }
    render(<GateEvidence gate={gate} info={{ key: 'default', name: 'Default gate', source: 'default' }} />)

    expect(screen.getByText('no data')).toBeInTheDocument()
    expect(screen.getByText('(<= 3.0%)')).toBeInTheDocument()
  })
})
