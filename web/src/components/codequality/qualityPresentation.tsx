import { AlertTriangle, CheckCircle as CheckCircle2, XCircle } from '@untitledui/icons'
import type { Grade, ProjectGateInfo, ProjectGateResult, RatingGap } from '../../lib/types'
import { Pill, cn } from '../ui'

export const metricLabels: Record<string, string> = {
  new_critical: 'New critical issues',
  new_high: 'New high issues',
  new_medium: 'New medium issues',
  new_secret: 'New secrets',
  new_vulnerability: 'New vulnerabilities',
  new_issues: 'New issues',
  total_critical: 'Total critical issues',
  coverage: 'Line coverage',
  duplication_density: 'Duplication density',
  max_efferent_coupling: 'Maximum outgoing coupling',
  max_instability: 'Maximum instability',
  security_rating: 'Security rating',
  reliability_rating: 'Reliability rating',
  maintainability_rating: 'Maintainability rating',
  security_hotspots_reviewed: 'Security Hotspots Reviewed',
  new_security_hotspots_reviewed: 'New Security Hotspots Reviewed',
  new_coverage: 'New Code coverage',
  new_duplication: 'New Code duplication',
}

export function metricLabel(metric: string) {
  return metricLabels[metric] ?? metric.replaceAll('_', ' ')
}

// Gate metrics measured as a share of lines or hotspots. Every one renders with a percent sign.
const percentMetrics = new Set(['coverage', 'duplication_density', 'new_coverage', 'new_duplication'])

export function isPercentMetric(metric: string) {
  return percentMetrics.has(metric) || metric.endsWith('_reviewed')
}

// Decimals (1 to 4) a percentage needs so it is not shown as its threshold, 0% or 100% when it is none of them.
function percentDigits(value: number, threshold?: number, start = 1) {
  const anchors = threshold === undefined ? [0, 100] : [0, 100, threshold]
  let digits = start
  while (digits < 4 && anchors.some((anchor) => anchor !== value && anchor.toFixed(digits) === value.toFixed(digits))) {
    digits++
  }
  return digits
}

export function metricValue(metric: string, value: number, threshold?: number) {
  if (isPercentMetric(metric)) {
    return `${value.toFixed(percentDigits(value, threshold))}%`
  }
  if (metric.endsWith('_rating')) {
    return gradeFromNumber(value)
  }
  return Number.isInteger(value) ? value.toLocaleString() : value.toFixed(2)
}

// conditionValues formats a gate condition's actual value and threshold. Percentages share one
// precision, at least the threshold's own, so the pair reads the way the gate decided.
export function conditionValues(metric: string, actual: number | undefined, threshold: number) {
  if (!isPercentMetric(metric)) {
    return { actual: actual === undefined ? 'no data' : metricValue(metric, actual), threshold: metricValue(metric, threshold) }
  }
  const thresholdDigits = Math.min(4, Math.max(1, (String(threshold).split('.')[1] ?? '').length))
  const digits = actual === undefined ? thresholdDigits : percentDigits(actual, threshold, thresholdDigits)
  return { actual: actual === undefined ? 'no data' : `${actual.toFixed(digits)}%`, threshold: `${threshold.toFixed(digits)}%` }
}

export function gradeFromNumber(value: number): Grade {
  return (['A', 'B', 'C', 'D', 'E'][Math.min(5, Math.max(1, Math.round(value))) - 1] ?? 'E') as Grade
}

export function gradeNumber(grade: Grade) {
  return grade === '?' ? undefined : { A: 1, B: 2, C: 3, D: 4, E: 5 }[grade]
}

export function gradeTone(grade: Grade) {
  return grade === 'A'
    ? 'border-utility-green-400 bg-success-primary text-success-primary'
    : grade === 'B'
      ? 'border-utility-green-500 bg-success-secondary text-utility-green-600 dark:text-utility-green-400'
      : grade === 'C'
        ? 'border-warning-primary bg-warning-primary text-warning-primary'
        : grade === 'D'
          ? 'border-utility-orange-500 bg-utility-orange-50 text-utility-orange-600 dark:text-utility-orange-400'
          : grade === '?'
            ? 'border-secondary bg-secondary text-tertiary'
            : 'border-error bg-error-primary text-error-primary'
}

export function GradeBadge({
  label,
  grade,
  compact = false,
}: {
  label: string
  grade: Grade
  compact?: boolean
}) {
  return (
    <div
      className={cn(
        'flex items-center gap-2.5 rounded-lg border border-secondary bg-primary shadow-2xs',
        compact ? 'px-2.5 py-1.5' : 'px-3 py-2',
      )}
    >
      <span
        className={cn(
          'inline-flex shrink-0 items-center justify-center rounded-md border font-mono font-bold shadow-2xs',
          compact ? 'size-7 text-sm' : 'size-8 text-base',
          gradeTone(grade),
        )}
        aria-label={`${label} rating ${grade}`}
      >
        {grade}
      </span>
      <div className="min-w-0">
        <div className="truncate text-xs font-semibold text-primary">{label}</div>
        <div className="text-[10px] text-tertiary">Grade {grade}</div>
      </div>
    </div>
  )
}

export function GateStatus({ passed, incomplete = false }: { passed: boolean; incomplete?: boolean }) {
  if (!passed && incomplete) {
    return (
      <Pill className="font-bold text-xs px-2.5 py-0.5 bg-warning-primary text-warning-primary border border-warning-primary">
        <AlertTriangle className="size-3.5 text-fg-warning-primary" aria-hidden="true" />
        <span>Gate incomplete</span>
      </Pill>
    )
  }
  return (
    <Pill
      className={cn(
        'font-bold text-xs px-2.5 py-0.5',
        passed
          ? 'bg-success-primary text-success-primary border border-utility-green-400'
          : 'bg-error-primary text-error-primary border border-error',
      )}
    >
      {passed ? (
        <CheckCircle2 className="size-3.5 text-fg-success-primary" aria-hidden="true" />
      ) : (
        <XCircle className="size-3.5 text-fg-error-primary" aria-hidden="true" />
      )}
      <span>{passed ? 'Gate passed' : 'Gate failed'}</span>
    </Pill>
  )
}

export function GateEvidence({
  gate,
  info,
}: {
  gate: ProjectGateResult
  info: ProjectGateInfo
  compact?: boolean
}) {
  const results = [...gate.results].sort((a, b) => Number(a.passed) - Number(b.passed))

  return (
    <div className="@container space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-secondary pb-2.5">
        <div>
          <span className="text-sm font-bold text-primary">{info.name || 'Quality gate'}</span>
        </div>
        <GateStatus passed={gate.passed} incomplete={gate.incomplete === true} />
      </div>
      {!gate.passed && gate.incomplete && (
        <p className="text-xs text-tertiary">
          The gate cannot pass on this analysis: it was truncated, or a check that a graded condition relies on did not run.
        </p>
      )}

      {/* Columns follow the space this panel gets, not the window: Activity gives it half the page. */}
      <div className="grid gap-2.5 @md:grid-cols-2 @2xl:grid-cols-3">
        {results.map((result, index) => {
          const isPassed = result.passed
          const { actual: actualFormatted, threshold: thresholdFormatted } = conditionValues(
            result.condition.metric,
            result.unmeasured ? undefined : result.actual,
            result.condition.threshold,
          )

          return (
            <div
              key={`${result.condition.metric}-${index}`}
              className={cn(
                'flex items-center justify-between gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs transition-all shadow-2xs',
                isPassed
                  ? 'border-utility-green-300 bg-success-primary hover:bg-success-secondary'
                  : 'border-error bg-error-primary hover:bg-error-secondary',
              )}
            >
              <div className="min-w-0 flex-1">
                <div className="text-xs font-bold text-primary wrap-anywhere">
                  {metricLabel(result.condition.metric)}
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-x-1.5 font-mono text-xs tabular-nums">
                  <span className={cn('font-black text-sm', isPassed ? 'text-success-primary' : 'text-error-primary')}>
                    {actualFormatted}
                  </span>
                  <span className="text-tertiary text-[11px]">
                    ({result.condition.op} {thresholdFormatted})
                  </span>
                </div>
              </div>

              {isPassed ? (
                <CheckCircle2 className="size-4.5 shrink-0 text-fg-success-primary" aria-label="Passed" />
              ) : (
                <XCircle className="size-4.5 shrink-0 text-fg-error-primary" aria-label="Failed" />
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}

const ratingCheckLabels: Record<string, string> = {
  structural: 'structural check',
  bugs: 'bug check',
  duplication: 'duplication check',
  code_quality: 'code quality analysis',
}

function checkLabel(check: string) {
  return ratingCheckLabels[check] ?? check.replaceAll('_', ' ')
}

const ratingCheckStatusLabels: Record<string, string> = {
  unavailable: 'unavailable',
  failed: 'failed',
  not_requested: 'not requested',
}

/** describeRatingGap says which required checks a grade lacks, for a tooltip next to the grade. */
export function describeRatingGap(gap: RatingGap): string {
  return `This grade counts only the checks that ran. Missing: ${describeMissingChecks([gap])}.`
}

function describeMissingChecks(gaps: RatingGap[]): string {
  const parts = gaps.flatMap((gap) => gap.missing).map((m) => {
    if (m.reason === 'truncated') return `${checkLabel(m.check)} incomplete`
    const status = ratingCheckStatusLabels[m.status] ?? m.status.replaceAll('_', ' ')
    return m.reason ? `${checkLabel(m.check)} ${status} (${m.reason.replaceAll('_', ' ')})` : `${checkLabel(m.check)} ${status}`
  })
  return [...new Set(parts)].join('; ')
}

/** LowerBoundNote names the checks that did not complete, whatever the gate decided. */
export function LowerBoundNote({ gaps = [] }: { gaps?: RatingGap[] }) {
  if (gaps.length === 0) return null
  return (
    <p className="flex w-full items-start gap-2 text-xs font-medium text-warning-primary">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <span className="min-w-0 break-words">
        Not every check completed: {describeMissingChecks(gaps)}. The counts and grades below are a lower bound.
      </span>
    </p>
  )
}

/** CheckChangeNote says why new or missing issues can come from a change in checks rather than in code. */
export function CheckChangeNote({ added = [], dropped = [], className }: { added?: string[]; dropped?: string[]; className?: string }) {
  if (added.length === 0 && dropped.length === 0) return null
  return (
    <p className={cn('w-full break-words text-xs text-secondary', className)}>
      This analysis and its baseline did not complete the same checks.
      {added.length > 0 && ` Not in the baseline: ${added.map(checkLabel).join(', ')} (existing problems found this way count as new).`}
      {dropped.length > 0 && ` Only in the baseline: ${dropped.map(checkLabel).join(', ')} (issues found this way are missing, not fixed).`}
    </p>
  )
}

/** ratingGapFailed reports whether a gap holds a check that was meant to run and could not. */
export function ratingGapFailed(gap: RatingGap): boolean {
  return gap.missing.some((m) => m.status === 'unavailable' || m.status === 'failed')
}
