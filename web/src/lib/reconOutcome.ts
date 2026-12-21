import type { ReconRun } from './types'

// ReconOutcomeKind separates the states a stored recon run can be in. A succeeded run with zero
// in-scope results is split three ways so an empty count is never read as proof the tool found
// nothing: the tool reported nothing, everything it reported was out of scope, or the run predates
// outcome recording and the cause is unknown.
export type ReconOutcomeKind = 'pending' | 'failed' | 'results' | 'no-results' | 'out-of-scope' | 'unrecorded'

export interface ReconOutcome {
  kind: ReconOutcomeKind
  // Short label for the count column.
  label: string
  // One-line reason, or undefined when the label says everything.
  detail?: string
}

export const RECON_ERROR_DETAIL_MAX = 160

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`
}

function bounded(text: string, max: number): string {
  const flat = text.replace(/\s+/g, ' ').trim()
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat
}

function observedCount(run: ReconRun): number | undefined {
  const v = run.observedCount
  return typeof v === 'number' && Number.isInteger(v) && v >= run.resultCount ? v : undefined
}

export function reconOutcome(run: ReconRun): ReconOutcome {
  if (run.status === 'queued' || run.status === 'running') {
    return { kind: 'pending', label: run.stage || run.status }
  }
  if (run.status === 'failed') {
    const where = run.stage ? `Failed at ${run.stage}` : 'Failed'
    const why = run.error ? bounded(run.error, RECON_ERROR_DETAIL_MAX) : ''
    return { kind: 'failed', label: 'failed', detail: why ? `${where}: ${why}` : where }
  }
  const observed = observedCount(run)
  const inScope = `${run.resultCount} in scope`
  if (run.resultCount > 0) {
    const dropped = observed === undefined ? 0 : observed - run.resultCount
    return {
      kind: 'results',
      label: inScope,
      detail: dropped > 0 ? `${plural(dropped, 'out-of-scope result')} dropped` : undefined,
    }
  }
  if (observed === undefined) {
    return { kind: 'unrecorded', label: inScope, detail: 'Outcome not recorded for this run, so the cause of the empty count is unknown' }
  }
  if (observed === 0) {
    return { kind: 'no-results', label: inScope, detail: 'The tool completed and reported no results' }
  }
  const detail = observed === 1 ? 'The 1 reported result was out of scope and dropped' : `All ${observed} reported results were out of scope and dropped`
  return { kind: 'out-of-scope', label: inScope, detail }
}
