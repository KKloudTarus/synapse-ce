import type { ProjectAnalysis } from './types'

/**
 * Overall duplicated-lines density of an analysis, or null when it was not measured.
 *
 * A missing duplication report and a report with no eligible code lines both arrive as the zero report,
 * so the analysis's `duplicationAvailable` flag (or, from an older server, the presence of the gate's
 * `duplication_density` measure) decides between "unavailable" and a measured 0. This is the same answer
 * the gate, Measures and Overview give.
 */
export function overallDuplicationDensity(analysis: Pick<ProjectAnalysis, 'duplication' | 'duplicationAvailable' | 'measures'>): number | null {
  const report = analysis.duplication
  if (report && report.totalLines > 0) {
    return (100 * report.duplicatedLines) / report.totalLines
  }
  const measured = analysis.duplicationAvailable ?? Object.prototype.hasOwnProperty.call(analysis.measures ?? {}, 'duplication_density')
  if (!measured) return null
  return analysis.measures?.duplication_density ?? 0
}
