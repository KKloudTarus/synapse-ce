import { describe, expect, it } from 'vitest'
import { metricValue } from './qualityPresentation'

describe('metricValue', () => {
  it.each([
    ['coverage', 72.3, '72.3%'],
    ['duplication_density', 12.5, '12.5%'],
    ['new_coverage', 80, '80.0%'],
    ['new_duplication', 3, '3.0%'],
    ['security_hotspots_reviewed', 100, '100.0%'],
    ['new_security_hotspots_reviewed', 0, '0.0%'],
  ] as const)('formats %s as a percentage', (metric, value, expected) => {
    expect(metricValue(metric, value)).toBe(expected)
  })
})
