import { AlertTriangle } from '@untitledui/icons'
import type { EngineOutcome, IaCUnprocessedInput, ScanJob, ScanResult } from '../../../lib/types'

// The server caps the stored list at this many entries (ports.MaxMisconfigUnprocessedInputs).
export const IAC_UNPROCESSED_INPUT_CAP = 200

const KIND_LABEL: Record<string, string> = {
  helm_chart: 'Helm chart',
  kustomization: 'Kustomize overlay',
}

/**
 * Returns the unprocessed inputs recorded by the stored result. A job owns the panel's coverage counts, so
 * its names are shown only when the stored result is that job's own result (an async scan seals under its
 * job ID). The result cache is written best-effort: after a failed write the cache still holds an older
 * run, and its names must never sit beside the newer job's counts. Without a job, the stored result is the
 * only record and is shown as is.
 */
export function iacUnprocessedInputsForDisplay(job: ScanJob | null, summary: ScanResult | null): IaCUnprocessedInput[] {
  if (!summary) return []
  if (job) {
    if (job.status !== 'succeeded') return []
    if (!summary.scanId || summary.scanId !== job.id) return []
  }
  return summary.iacUnprocessedInputs ?? []
}

// The iac engine counts that total the unprocessed inputs: Helm charts that did not render, and inputs (such as
// Kustomize overlays) the owning capability did not evaluate. Other iac counts, such as findings, say nothing
// about how many inputs went unprocessed.
const IAC_UNPROCESSED_INPUT_TOTALS = ['unrendered_charts', 'files_unscanned'] as const

/**
 * Reports whether the panel shows the iac engine's exact unprocessed-input totals: an iac outcome carrying a
 * positive unrendered-chart or unevaluated-input count. The capped list may point readers at those totals only
 * when they are on screen; an outcome with only a findings count keeps the lower bound.
 */
export function iacExactCountsShown(outcomes: EngineOutcome[]): boolean {
  return outcomes.some(
    (outcome) =>
      outcome.engine === 'iac' &&
      IAC_UNPROCESSED_INPUT_TOTALS.some((measure) => {
        const total = outcome.counts?.[measure]
        return typeof total === 'number' && Number.isFinite(total) && total > 0
      }),
  )
}

export function IaCUnprocessedInputs({ inputs, exactCountsShown = false }: { inputs: IaCUnprocessedInput[]; exactCountsShown?: boolean }) {
  if (inputs.length === 0) return null
  const capped = inputs.length >= IAC_UNPROCESSED_INPUT_CAP
  return (
    <details className="rounded-lg border border-utility-orange-300 bg-warning-primary px-3 py-2 text-xs text-warning-primary">
      <summary className="flex cursor-pointer items-center gap-1.5 font-semibold">
        <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
        {inputs.length}{capped ? '+' : ''} rendered infrastructure-as-code input{inputs.length === 1 ? '' : 's'} not processed
      </summary>
      <p className="mt-2 text-secondary">
        Recorded when this scan ran. Installing or removing a renderer later does not change this result; run a new scan to evaluate these inputs as rendered.
      </p>
      <ul className="mt-2 space-y-1.5 text-primary" aria-label="Unprocessed rendered inputs">
        {inputs.map((input) => (
          <li key={`${input.scope}:${input.kind}:${input.path}`} className="break-words">
            <span className="font-mono font-semibold">{input.path}</span>
            <span className="text-tertiary">
              {' · '}{KIND_LABEL[input.kind] ?? input.kind}
              {input.scope === 'image_filesystem' ? ' · image filesystem' : ''}
            </span>
            <span className="block text-secondary">{input.reason}</span>
          </li>
        ))}
      </ul>
      {capped ? (
        <p className="mt-2 text-tertiary">
          Only the first {IAC_UNPROCESSED_INPUT_CAP} inputs are named.
          {exactCountsShown ? ' The iac engine counts above are the exact totals.' : ' At least this many were not processed.'}
        </p>
      ) : null}
    </details>
  )
}
