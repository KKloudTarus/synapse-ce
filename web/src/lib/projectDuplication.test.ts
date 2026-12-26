import { describe, expect, it } from 'vitest'
import { overallDuplicationDensity } from './projectDuplication'
import type { ProjectAnalysis } from './types'

type Input = Pick<ProjectAnalysis, 'duplication' | 'duplicationAvailable' | 'measures'>

const zero = { blocks: [], duplicatedLines: 0, totalLines: 0, files: 0 }

describe('overallDuplicationDensity', () => {
  it.each<{ name: string; input: Input; want: number | null }>([
    { name: 'no report', input: { duplication: zero, duplicationAvailable: false, measures: {} }, want: null },
    { name: 'no eligible lines', input: { duplication: zero, duplicationAvailable: true, measures: { duplication_density: 0 } }, want: 0 },
    { name: 'measured density', input: { duplication: { ...zero, duplicatedLines: 20, totalLines: 1000 }, duplicationAvailable: true, measures: { duplication_density: 2 } }, want: 2 },
    { name: 'older server, key present', input: { duplication: zero, measures: { duplication_density: 0 } }, want: 0 },
    { name: 'older server, key absent', input: { duplication: zero, measures: {} }, want: null },
    { name: 'report lines win over a missing flag', input: { duplication: { ...zero, duplicatedLines: 17, totalLines: 400 }, measures: {} }, want: 4.25 },
  ])('$name', ({ input, want }) => {
    expect(overallDuplicationDensity(input)).toBe(want)
  })
})
