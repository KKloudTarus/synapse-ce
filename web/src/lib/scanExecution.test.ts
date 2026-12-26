import { describe, expect, it } from 'vitest'
import { mapScanJob } from './api/scan'
import { scanExecutionOf } from './scanExecution'

describe('scanExecutionOf', () => {
  it.each([
    ['running', 'deriving findings', 'retry', 'retry'],
    ['running', 'queued', 'retry', 'retry'],
    ['running', 'deriving findings', undefined, 'executing'],
    ['running', 'deriving findings', 'claimed', 'executing'],
    ['running', 'deriving findings', 'reclaimed', 'executing'],
    ['running', 'deriving findings', 'unavailable', 'executing'],
    ['running', 'queued', undefined, 'queued'],
    ['running', 'queued', 'claimed', 'executing'],
    ['running', 'queued', 'reclaimed', 'executing'],
    ['running', '', undefined, 'unknown'],
    ['failed', 'failed', 'retry', null],
  ])('reads %s / %s / %s as %s', (status, stage, queueState, want) => {
    expect(scanExecutionOf(status, stage, queueState)).toBe(want)
  })

  it('maps the queue state of a scan job', () => {
    expect(mapScanJob({ queue_state: 'retry' }).queueState).toBe('retry')
    expect(mapScanJob({}).queueState).toBeUndefined()
  })
})
