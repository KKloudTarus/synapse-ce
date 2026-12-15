import { AlertTriangle } from '@untitledui/icons'
import type { IaCUnprocessedInput, ScanJob, ScanResult } from '../../../lib/types'

// The server caps the stored list at this many entries (ports.MaxMisconfigUnprocessedInputs).
export const IAC_UNPROCESSED_INPUT_CAP = 200

const KIND_LABEL: Record<string, string> = {
  helm_chart: 'Helm chart',
  kustomization: 'Kustomize overlay',
}

/**
 * Returns the unprocessed inputs recorded by the stored result. A job that has not succeeded owns the
 * panel, so a previous result's inputs are never shown against a newer attempt.
 */
export function iacUnprocessedInputsForDisplay(job: ScanJob | null, summary: ScanResult | null): IaCUnprocessedInput[] {
  if (job && job.status !== 'succeeded') return []
  return summary?.iacUnprocessedInputs ?? []
}

export function IaCUnprocessedInputs({ inputs }: { inputs: IaCUnprocessedInput[] }) {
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
      {capped ? <p className="mt-2 text-tertiary">Only the first {IAC_UNPROCESSED_INPUT_CAP} inputs are named. The iac engine counts above are the exact totals.</p> : null}
    </details>
  )
}
