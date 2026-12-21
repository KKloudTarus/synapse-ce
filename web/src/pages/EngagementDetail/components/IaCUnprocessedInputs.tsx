import { AlertTriangle } from '@untitledui/icons'
import type { EngineOutcome, IaCUnprocessedInput, ScanJob, ScanResult } from '../../../lib/types'

// The server caps the stored list at this many entries (ports.MaxMisconfigUnprocessedInputs).
export const IAC_UNPROCESSED_INPUT_CAP = 200

const KIND_LABEL = new Map<string, string>([
  ['helm_chart', 'Helm chart'],
  ['kustomization', 'Kustomize overlay'],
])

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

// Unscanned files include skipped Terraform records. Only claim exact totals when the named
// overlays account for every unscanned file. Helm charts have their own counter.
export function iacExactCountsShown(outcomes: EngineOutcome[], inputs: IaCUnprocessedInput[]): boolean {
  const iac = outcomes.filter((outcome) => outcome.engine === 'iac')
  if (iac.length !== 1 || inputs.length === 0) return false
  let namedCharts = 0
  let overlays = 0
  for (const input of inputs) {
    if (input.kind === 'helm_chart') namedCharts++
    else if (input.kind === 'kustomization') overlays++
    else return false
  }
  const { unrendered_charts: charts = 0, files_unscanned: files = 0 } = iac[0].counts ?? {}
  return Number.isSafeInteger(charts) && charts >= namedCharts && files === overlays
}

export function IaCUnprocessedInputs({ inputs, exactCountsShown = false }: { inputs: IaCUnprocessedInput[]; exactCountsShown?: boolean }) {
  if (inputs.length === 0) return null
  const displayed = inputs.slice(0, IAC_UNPROCESSED_INPUT_CAP)
  const capped = displayed.length === IAC_UNPROCESSED_INPUT_CAP
  return (
    <details className="rounded-lg border border-utility-orange-300 bg-warning-primary px-3 py-2 text-xs text-warning-primary">
      <summary className="flex cursor-pointer items-center gap-1.5 font-semibold">
        <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
        {displayed.length}{capped ? '+' : ''} rendered infrastructure-as-code input{displayed.length === 1 ? '' : 's'} not processed
      </summary>
      <p className="mt-2 text-secondary">
        Recorded when this scan ran. Installing or removing a renderer later does not change this result; run a new scan to evaluate these inputs as rendered.
      </p>
      <ul className="mt-2 space-y-1.5 text-primary" aria-label="Unprocessed rendered inputs">
        {displayed.map((input, index) => (
          <li key={index} className="break-words">
            <span className="font-mono font-semibold">{input.path}</span>
            <span className="text-tertiary">
              {' · '}{KIND_LABEL.get(input.kind) ?? input.kind}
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
