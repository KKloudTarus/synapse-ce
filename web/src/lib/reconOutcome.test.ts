import { describe, expect, it } from 'vitest'
import { reconOutcome, RECON_ERROR_DETAIL_MAX } from './reconOutcome'
import type { ReconRun } from './types'

const base: ReconRun = {
  id: 'r1',
  engagementId: 'e1',
  tool: 'subfinder',
  target: 'example.com',
  status: 'succeeded',
  stage: 'done',
  resultCount: 0,
  startedAt: '2026-12-15T09:00:00Z',
  finishedAt: '2026-12-15T09:01:00Z',
}

describe('reconOutcome', () => {
  it.each([
    ['no results reported', { observedCount: 0 }, 'no-results', '0 in scope', 'The tool completed and reported no results'],
    ['everything out of scope', { observedCount: 4 }, 'out-of-scope', '0 in scope', 'All 4 reported results were out of scope and dropped'],
    ['one result out of scope', { observedCount: 1 }, 'out-of-scope', '0 in scope', 'The 1 reported result was out of scope and dropped'],
    ['legacy record without outcome metadata', {}, 'unrecorded', '0 in scope', 'Outcome not recorded for this run, so the cause of the empty count is unknown'],
    ['malformed observed count is treated as unrecorded', { observedCount: -1 }, 'unrecorded', '0 in scope', expect.stringContaining('not recorded')],
    ['results with drops', { resultCount: 2, observedCount: 5 }, 'results', '2 in scope', '3 out-of-scope results dropped'],
    ['results with no drops', { resultCount: 2, observedCount: 2 }, 'results', '2 in scope', undefined],
    ['legacy results claim no drop count', { resultCount: 2 }, 'results', '2 in scope', undefined],
    ['failed with a reason', { status: 'failed', stage: 'run', error: 'binary not found' }, 'failed', 'failed', 'Failed at run: binary not found'],
    ['failed without a reason', { status: 'failed', stage: '', error: undefined }, 'failed', 'failed', 'Failed'],
    [
      'subfinder search no source answered',
      { status: 'failed', stage: 'no-source-answered', error: 'search not observed: none of the 2 passive source(s) subfinder queried answered; each ended in an error (crtsh, hackertarget)', resultCount: 0 },
      'failed',
      'failed',
      'Failed at no-source-answered: search not observed: none of the 2 passive source(s) subfinder queried answered; each ended in an error (crtsh, hackertarget)',
    ],
    ['running', { status: 'running', stage: 'running subfinder', finishedAt: null }, 'pending', 'running subfinder', undefined],
  ] as const)('%s', (_name, patch, kind, label, detail) => {
    const got = reconOutcome({ ...base, ...(patch as Partial<ReconRun>) })
    expect(got.kind).toBe(kind)
    expect(got.label).toBe(label)
    expect(got.detail).toEqual(detail)
  })

  it('distinguishes the three empty succeeded states', () => {
    const kinds = [{ observedCount: 0 }, { observedCount: 3 }, {}].map((p) => reconOutcome({ ...base, ...p }).kind)
    expect(new Set(kinds).size).toBe(3)
  })

  it('bounds a long stored error to one line', () => {
    const got = reconOutcome({ ...base, status: 'failed', stage: 'run', error: `line one\n${'x'.repeat(500)}` })
    expect(got.detail).not.toContain('\n')
    expect(got.detail!.length).toBeLessThanOrEqual('Failed at run: '.length + RECON_ERROR_DETAIL_MAX)
    expect(got.detail!.endsWith('…')).toBe(true)
  })
})
