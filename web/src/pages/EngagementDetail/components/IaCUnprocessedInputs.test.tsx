import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { mapScanResult } from '../../../lib/api/scan'
import type { EngineOutcome, IaCUnprocessedInput, ScanJob, ScanResult } from '../../../lib/types'
import { engineCountsLabel } from '../ScanPanel'
import { IAC_UNPROCESSED_INPUT_CAP, IaCUnprocessedInputs, iacExactCountsShown, iacUnprocessedInputsForDisplay } from './IaCUnprocessedInputs'

const overlay: IaCUnprocessedInput = {
  path: 'deploy/overlays/prd',
  kind: 'kustomization',
  reason: 'kustomization rendering is not enabled for this scan, so overlay patches were not applied',
  scope: '',
}
const chart: IaCUnprocessedInput = { path: 'helm/web', kind: 'helm_chart', reason: 'helm: template: parse error', scope: 'image_filesystem' }

describe('mapScanResult iac_unprocessed_inputs', () => {
  it.each([
    { name: 'recorded inputs', raw: { iac_unprocessed_inputs: [overlay, chart] }, want: [overlay, chart] },
    { name: 'field absent on a complete scan', raw: {}, want: [] },
    { name: 'missing members', raw: { iac_unprocessed_inputs: [{}] }, want: [{ path: '', kind: '', reason: '', scope: '' }] },
  ])('$name', ({ raw, want }) => {
    expect(mapScanResult(raw).iacUnprocessedInputs).toEqual(want)
  })

  it('maps the scan id that ties a stored result to its job', () => {
    expect(mapScanResult({ scan_id: 'job-b' }).scanId).toBe('job-b')
    expect(mapScanResult({}).scanId).toBe('')
  })
})

describe('iacUnprocessedInputsForDisplay', () => {
  const summary = { iacUnprocessedInputs: [overlay], scanId: 'job-b' } as ScanResult
  it.each([
    { name: 'no job shows the stored result', job: null, want: [overlay] },
    { name: 'succeeded job shows its own stored result', job: { id: 'job-b', status: 'succeeded' } as ScanJob, want: [overlay] },
    { name: 'succeeded job hides an older run left in the cache', job: { id: 'job-c', status: 'succeeded' } as ScanJob, want: [] },
    { name: 'running job hides the previous result', job: { id: 'job-b', status: 'running' } as ScanJob, want: [] },
    { name: 'failed job hides the previous result', job: { id: 'job-b', status: 'failed' } as ScanJob, want: [] },
  ])('$name', ({ job, want }) => {
    expect(iacUnprocessedInputsForDisplay(job, summary)).toEqual(want)
  })

  it('hides a cached result that carries no scan id beside a job', () => {
    expect(iacUnprocessedInputsForDisplay({ id: 'job-b', status: 'succeeded' } as ScanJob, { iacUnprocessedInputs: [overlay] } as ScanResult)).toEqual([])
  })

  it('returns nothing before a result loads', () => {
    expect(iacUnprocessedInputsForDisplay(null, null)).toEqual([])
  })
})

describe('IaCUnprocessedInputs', () => {
  it('renders nothing when every rendered input was processed', () => {
    const { container } = render(<IaCUnprocessedInputs inputs={[]} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('names each input with its kind and recorded reason', () => {
    render(<IaCUnprocessedInputs inputs={[chart, overlay]} />)
    expect(screen.getByText('2 rendered infrastructure-as-code inputs not processed')).toBeInTheDocument()
    expect(screen.getByText(/Recorded when this scan ran/)).toBeInTheDocument()
    const items = within(screen.getByRole('list', { name: 'Unprocessed rendered inputs' })).getAllByRole('listitem')
    expect(items).toHaveLength(2)
    expect(items[0]).toHaveTextContent('helm/web')
    expect(items[0]).toHaveTextContent('Helm chart')
    expect(items[0]).toHaveTextContent(chart.reason)
    expect(items[0]).toHaveTextContent('image filesystem')
    expect(items[1]).toHaveTextContent('Kustomize overlay')
    expect(items[1]).not.toHaveTextContent('image filesystem')
    expect(screen.queryByText(/Only the first/)).not.toBeInTheDocument()
  })

  it('says the list is capped and points at the exact counts when they are shown', () => {
    const inputs = Array.from({ length: IAC_UNPROCESSED_INPUT_CAP }, (_, i) => ({ ...overlay, path: `apps/a${i}` }))
    render(<IaCUnprocessedInputs inputs={inputs} exactCountsShown />)
    expect(screen.getByText(`${IAC_UNPROCESSED_INPUT_CAP}+ rendered infrastructure-as-code inputs not processed`)).toBeInTheDocument()
    expect(screen.getByText(/Only the first 200 inputs are named/)).toHaveTextContent('The iac engine counts above are the exact totals.')
  })

  it('keeps the lower bound and names no counts when the exact counts are not shown', () => {
    const inputs = Array.from({ length: IAC_UNPROCESSED_INPUT_CAP }, (_, i) => ({ ...overlay, path: `apps/a${i}` }))
    render(<IaCUnprocessedInputs inputs={inputs} />)
    expect(screen.getByText(`${IAC_UNPROCESSED_INPUT_CAP}+ rendered infrastructure-as-code inputs not processed`)).toBeInTheDocument()
    const note = screen.getByText(/Only the first 200 inputs are named/)
    expect(note).toHaveTextContent('At least this many were not processed.')
    expect(note).not.toHaveTextContent(/counts/)
  })
})

describe('iacExactCountsShown', () => {
  const outcome = (engine: string, counts: Record<string, number>) => ({ engine, counts }) as EngineOutcome
  it.each([
    { name: 'no engine outcomes', outcomes: [], want: false },
    { name: 'iac outcome with an unrendered chart total', outcomes: [outcome('iac', { unrendered_charts: 250 })], want: true },
    { name: 'iac outcome with an unevaluated input total', outcomes: [outcome('iac', { findings: 0, files_unscanned: 230 })], want: true },
    { name: 'iac outcome with only a findings count', outcomes: [outcome('iac', { findings: 0 })], want: false },
    { name: 'iac outcome with zero input totals', outcomes: [outcome('iac', { findings: 4, unrendered_charts: 0, files_unscanned: 0 })], want: false },
    { name: 'iac outcome without counts', outcomes: [outcome('iac', {})], want: false },
    { name: 'only another engine has counts', outcomes: [outcome('sca', { components: 3 })], want: false },
  ])('$name', ({ outcomes, want }) => {
    expect(iacExactCountsShown(outcomes)).toBe(want)
  })
})

describe('engineCountsLabel', () => {
  it.each<{ name: string; counts: Record<string, number> | undefined; want: string }>([
    { name: 'incomplete with no findings', counts: { findings: 0, files_unscanned: 3 }, want: ' · 3 files unscanned, 0 findings' },
    { name: 'complete with no findings', counts: { findings: 0 }, want: ' · 0 findings' },
    { name: 'no counts', counts: undefined, want: '' },
  ])('$name', ({ counts, want }) => {
    expect(engineCountsLabel(counts)).toBe(want)
  })
})
