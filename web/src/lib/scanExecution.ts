/**
 * Where a running engagement scan job is in its life, read only from what the job records.
 *
 * Admission stores status "running" with stage "queued"; the worker replaces the stage once it
 * claims the job and starts the pipeline. A running job is therefore:
 * - `queued` while the stage is still the admission stage (accepted, waiting for a worker),
 * - `executing` once any other stage is recorded or the queue says a worker has the job (claimed, including a reclaimed or retried job
 *   that already reported a pipeline stage),
 * - `retry` when the queue says the job waits for another attempt. A retry keeps the stage of the
 *   earlier attempt, so the queue state decides,
 * - `unknown` when no stage is recorded (an older server or a legacy record). Unknown never reads
 *   as execution and never diagnoses a worker outage.
 *
 * Returns null for a job that is not running (terminal or absent).
 */
export type ScanExecution = 'queued' | 'retry' | 'executing' | 'unknown'

export const ADMISSION_STAGE = 'queued'

export function scanExecutionOf(status: string | null | undefined, stage: string | null | undefined, queueState?: string | null): ScanExecution | null {
  if (status !== 'running') return null
  if (queueState === 'retry') return 'retry'
  const recorded = (stage ?? '').trim()
  if (recorded === '') return 'unknown'
  return recorded === ADMISSION_STAGE && queueState !== 'claimed' && queueState !== 'reclaimed' ? 'queued' : 'executing'
}
