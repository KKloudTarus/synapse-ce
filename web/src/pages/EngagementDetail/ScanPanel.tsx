import { AlertTriangle, Calendar, CheckCircle, Package, Play, Settings01, Target04 } from '@untitledui/icons'
import { useState, useEffect, useEffectEvent, useRef } from 'react'
import { Link } from 'react-router-dom'
import { Button, ErrorState } from '../../components/ui'
import { cn } from '../../components/ui'
import { useFetch } from '../../hooks'
import { api } from '../../lib/api'
import { StatusPill } from '../Engagements'
import { fmtWindow } from './VulnsTab'
import type { Engagement, ImportedSBOMMetadata, ScanJob, ScanMode, ScanResult, UploadedSourcePackage } from '../../lib/types'
import { ARCHIVED_REASON, isReadOnly } from './readOnly'
import { EvidenceBadge, ScopeBadge } from './components/ScanBadges'
import { ScanConfigModal, detectKind } from './components/ScanConfigModal'
import { ScanDebugTimeline } from './components/ScanDebugTimeline'
import { IaCUnprocessedInputs, iacExactCountsShown, iacUnprocessedInputsForDisplay } from './components/IaCUnprocessedInputs'
import { SourcePackageSummary } from '../../components/synapse/SourcePackageSummary'
import { ADMISSION_STAGE, scanExecutionOf } from '../../lib/scanExecution'

// Re-export shared helpers consumed by sibling modules (ReportBuilderModal).
export { trapTabFocus } from './components/ScanConfigModal'

const UPLOADED_SOURCE_TARGET = /^uploaded-source\/sha256\/[0-9a-f]{64}$/

function isUploadedSourceTarget(value: string) {
  return UPLOADED_SOURCE_TARGET.test(value.trim())
}

export function engineCoverageForDisplay(job: ScanJob | null, summary: ScanResult | null) {
  // A job is the current attempt. Never infer its coverage from a cached result
  // produced by an earlier attempt.
  if (job) return job.engineCoverage ?? { status: 'unknown' as const, required: 0, completed: 0 }
  return summary?.engineCoverage ?? { status: 'unknown' as const, required: 0, completed: 0 }
}

// engineCountsLabel lists an outcome's measures, so "0 findings, 3 files unscanned" reads differently
// from "0 findings" with nothing left unscanned.
export function engineCountsLabel(counts: Record<string, number> | undefined): string {
  const parts = Object.entries(counts ?? {})
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, value]) => `${value} ${name.replaceAll('_', ' ')}`)
  return parts.length ? ` · ${parts.join(', ')}` : ''
}

export function jobForEngagement(job: ScanJob | null, engagementId: string): ScanJob | null {
  return job?.engagementId === engagementId ? job : null
}

export function ScanPanel({
  compact = false,
  eng,
  importedSBOM,
  uploadedSource,
  uploadedSourceError,
  onRetryUploadedSource,
  initialError,
  onImportedSBOMChanged,
  job,
  setJob,
  onScanned,
}: {
  compact?: boolean
  eng: Engagement
  importedSBOM: ImportedSBOMMetadata | null
  uploadedSource: UploadedSourcePackage | null
  uploadedSourceError?: string | null
  onRetryUploadedSource?: () => void
  initialError?: string
  onImportedSBOMChanged: () => void
  job: ScanJob | null
  setJob: (j: ScanJob | null) => void
  onScanned: (r: ScanResult) => void
}) {
  const usingUploadedSource = Boolean(uploadedSource) || eng.inScope.some((scopeTarget) => isUploadedSourceTarget(scopeTarget.value))
  const visibleScope = eng.inScope.filter((scopeTarget) => !isUploadedSourceTarget(scopeTarget.value))
  const target0 = usingUploadedSource ? '' : (eng.inScope[0]?.value ?? '')
  const [target, setTarget] = useState(target0)
  const [kind, setKind] = useState(usingUploadedSource ? 'upload' : detectKind(target0))
  const [kindManual, setKindManual] = useState(false)
  const [mode, setMode] = useState<ScanMode>('full')
  const [codeQuality, setCodeQuality] = useState(false)
  const [branch, setBranch] = useState('')
  const [error, setError] = useState<string | null>(initialError ?? null)
  const [statusReadError, setStatusReadError] = useState<string | null>(null)
  const submitting = useRef(false)
  useEffect(() => () => { submitting.current = false }, [eng.id])
  const [starting, setStarting] = useState(false)
  const [statusChecking, setStatusChecking] = useState(true)
  const [statusLookupKey, setStatusLookupKey] = useState(0)
  const lastStatusLookup = useRef('')
  const sawRunning = useRef(false)
  const [summary, setSummary] = useState<ScanResult | null>(null)
  const [configOpen, setConfigOpen] = useState(false)
  const [sbomBusy, setSBOMBusy] = useState(false)
  const [sbomError, setSBOMError] = useState<string | null>(null)
  const [sbomMessage, setSBOMMessage] = useState<string | null>(null)
  const sbomRef = useRef<HTMLInputElement>(null)

  const { data: businessAsset } = useFetch(
    () => (eng.businessAssetId ? api.getBusinessAsset(eng.businessAssetId).catch(() => null) : Promise.resolve(null)),
    { deps: [eng.businessAssetId] },
  )

  const currentJob = jobForEngagement(job, eng.id)
  const running = currentJob?.status === 'running'
  const summaryJobId = currentJob?.id
  const summaryJobStatus = currentJob?.status
  const statusUnverified = lastStatusLookup.current !== `${eng.id}:${statusLookupKey}`
  const reportScanned = useEffectEvent(onScanned)
  // Polling and the duplicate-submission block follow `running`; the wording and the progress bar
  // follow what the job records, so a job a worker has not claimed never reads as executing.
  const execution = scanExecutionOf(currentJob?.status, currentJob?.stage, currentJob?.queueState)
  const runningLabel = execution === 'queued' ? 'Queued…' : execution === 'executing' ? 'Scanning…' : execution === 'retry' ? 'Retry queued…' : 'Submitted…'
  const archived = isReadOnly(eng)
  const completed = eng.status === 'completed'
  const authorizationWindowConfigured = Boolean(eng.authorizedFrom && eng.authorizedTo)
  const scaAllowed = eng.roe.allowedToolClasses.includes('sca')
  const explicitAuthorizationIncomplete = eng.requiresExplicitExecutionAuthorization && (!authorizationWindowConfigured || !scaAllowed)
  const lifecycleBlocked = archived || completed
  const scanBlocked = lifecycleBlocked || explicitAuthorizationIncomplete
  const scanBlockedReason = archived
    ? ARCHIVED_REASON
    : completed
      ? 'Completed Assessments keep their finalized Snapshots. Create a Re-test to run another assessment.'
      : 'Configure the Re-test authorization window and allow SCA tools before running a scan.'
  // The earlier attempt can leave a step marked running, so a job waiting for a retry shows none.
  const debugEvents = execution === 'retry' ? [] : currentJob?.debugEvents?.length ? currentJob.debugEvents : (summary?.debugEvents ?? [])
  // A current job is newer than the cached result, so its absent metadata stays
  // unknown instead of inheriting the prior run's coverage.
  const engineCoverage = engineCoverageForDisplay(currentJob, summary)
  const engineOutcomes = currentJob ? (currentJob.engineOutcomes ?? []) : (summary?.engineOutcomes ?? [])
  const iacUnprocessed = iacUnprocessedInputsForDisplay(currentJob, summary)
  const usingImportedSBOM = Boolean(importedSBOM) && !usingUploadedSource

  useEffect(() => {
    if (!usingUploadedSource) return
    setKind('upload')
    setKindManual(true)
    setTarget('')
    setBranch('')
  }, [usingUploadedSource])

  useEffect(() => {
    if (initialError) setError(initialError)
  }, [initialError])

  useEffect(() => {
    sawRunning.current = false
    setSummary(null)
  }, [eng.id])

  useEffect(() => {
    if (running) sawRunning.current = true
  }, [running, eng.id])

  const now = Date.now()
  const notYet = eng.authorizedFrom ? now < new Date(eng.authorizedFrom).getTime() : false
  const expired = eng.authorizedTo ? now > new Date(eng.authorizedTo).getTime() : false
  const outsideWindow = notYet || expired

  useEffect(() => {
    const lookup = `${eng.id}:${statusLookupKey}`
    if (!running && lastStatusLookup.current === lookup) return
    let live = true
    let timer: ReturnType<typeof setTimeout> | undefined
    if (!running) setStatusChecking(true)

    async function readStatus() {
      try {
        const j = await api.scanStatus(eng.id)
        if (!live) return
        const own = j && j.engagementId === eng.id ? j : null
        if (running && !own) {
          setStatusReadError('Scan status unavailable')
        } else {
          setStatusReadError(null)
          if (own) {
            setJob(own)
            if (own.status === 'failed') setError(own.error || 'Scan failed')
          }
        }
      } catch (e) {
        if (live) setStatusReadError(e instanceof Error && e.message.trim() ? e.message : 'Scan status unavailable')
      } finally {
        if (live) {
          lastStatusLookup.current = lookup
          setStatusChecking(false)
          if (running) timer = setTimeout(readStatus, 1500)
        }
      }
    }
    void readStatus()
    return () => {
      live = false
      if (timer) clearTimeout(timer)
    }
  }, [eng.id, running, setJob, statusLookupKey])

  useEffect(() => {
    if (lastStatusLookup.current !== `${eng.id}:${statusLookupKey}` || statusChecking || statusReadError || (summaryJobId && summaryJobStatus !== 'succeeded')) return
    let live = true
    void api.latestScan(eng.id).then((res) => {
      if (live && res) {
        setSummary(res)
        if (summaryJobId && sawRunning.current) {
          sawRunning.current = false
          reportScanned(res)
        }
      }
    }).catch(() => undefined)
    return () => { live = false }
  }, [eng.id, summaryJobId, summaryJobStatus, statusChecking, statusReadError, statusLookupKey])

  const runDisabled = Boolean(starting || running || statusUnverified || statusChecking || statusReadError !== null || outsideWindow || scanBlocked)

  async function run() {
    if (submitting.current) return
    if (scanBlocked) {
      setError(scanBlockedReason)
      return
    }
    if (runDisabled) return
    if (!usingUploadedSource && !usingImportedSBOM && !target.trim()) {
      setError('Enter a target in Scan Settings.')
      setConfigOpen(true)
      return
    }
    submitting.current = true
    setStarting(true)
    setError(null)
    setSummary(null)
    try {
      const ref = kind === 'git' ? branch.trim() : ''
      const scanKind = usingUploadedSource ? 'upload' : (usingImportedSBOM ? 'imported-sbom' : kind)
      const started = await api.startScan(eng.id, usingUploadedSource || usingImportedSBOM ? '' : target.trim(), scanKind, ref, mode, codeQuality)
      if (submitting.current) setJob(started)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to start scan')
    } finally {
      submitting.current = false
      setStarting(false)
    }
  }

  async function uploadSBOM(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    setSBOMBusy(true)
    setSBOMError(null)
    setSBOMMessage(null)
    try {
      const text = await file.text()
      const r = await api.importSBOM(eng.id, text)
      setSBOMMessage(`Imported ${r.components.toLocaleString()} component(s).`)
      onImportedSBOMChanged()
    } catch (e) {
      setSBOMError(e instanceof Error ? e.message : 'Upload failed')
    } finally {
      setSBOMBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      <input ref={sbomRef} type="file" accept="application/json,.json" className="hidden" onChange={uploadSBOM} />

      {/* Hero Header: Left (Title + Metadata) & Right (2 Big Action Buttons, vertically centered) */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0 space-y-2 wrap-anywhere">
          {/* Row 1: Title, Status Pill, Evidence Badge */}
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-primary">{eng.name}</h1>
            <StatusPill status={eng.status} />
            <EvidenceBadge engagementId={eng.id} />
          </div>

          {/* Row 2: Metadata row with Human-Readable Asset Name */}
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs text-tertiary">
            {eng.client && <span className="font-semibold text-primary">{eng.client}</span>}
            {eng.businessAssetId && (
              <Link
                to={`/assets/${encodeURIComponent(businessAsset?.key || eng.businessAssetId)}`}
                className="inline-flex items-center gap-1.5 font-semibold text-brand-secondary hover:underline"
              >
                <Package className="size-3.5 text-brand-secondary" />
                <span>Asset: {businessAsset?.name || 'Loading…'}</span>
              </Link>
            )}
            {uploadedSource && (
              <span className="flex min-w-0 items-center gap-1.5 font-semibold text-primary" title={uploadedSource.sha256}>
                <Package className="size-3.5 shrink-0 text-brand-secondary" />
                <span className="max-w-64 truncate">Source: {uploadedSource.filename}</span>
              </span>
            )}
            {visibleScope.length > 1 && (
              <span className="flex items-center gap-1.5 font-semibold text-primary">
                <Target04 className="size-3.5 text-fg-tertiary" /> {visibleScope.length} in scope
              </span>
            )}
            {visibleScope.map((t, i) => (
              <ScopeBadge key={i} target={t} />
            ))}
            {(eng.authorizedFrom || eng.authorizedTo) && (
              <span className="flex items-center gap-1.5 font-mono">
                <Calendar className="size-3.5" /> {fmtWindow(eng.authorizedFrom, eng.authorizedTo)}
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button
            type="button"
            variant="secondary"
            onClick={() => setConfigOpen(true)}
            disabled={lifecycleBlocked}
            aria-describedby={completed ? 'engagement-completed-note' : archived ? 'engagement-archived-note' : undefined}
            className="h-10 px-5 text-sm font-semibold rounded-xl shadow-xs transition-transform active:scale-[0.98]"
          >
            <Settings01 className="size-4 text-secondary" />
            <span>Scan settings</span>
          </Button>

          <span title={scanBlocked ? scanBlockedReason : undefined}>
            <Button
              onClick={run}
              loading={running || starting}
              disabled={runDisabled}
              aria-describedby={completed ? 'engagement-completed-note' : archived ? 'engagement-archived-note' : undefined}
              variant="primary"
              className="h-10 px-6 text-sm font-bold rounded-xl shadow-xs transition-transform active:scale-[0.98]"
            >
              <Play className="size-4" />
              <span>{running ? runningLabel : 'Run scan'}</span>
            </Button>
          </span>
        </div>
      </div>

      {uploadedSource ? <details className="rounded-lg border border-secondary px-3 py-2">
        <summary className="cursor-pointer text-xs font-semibold text-secondary">Immutable source details</summary>
        <div className="mt-3"><SourcePackageSummary source={uploadedSource} /></div>
      </details> : null}
      {uploadedSourceError ? <div role="alert" className="rounded-lg border border-error/30 p-3 text-sm text-error-primary">
        <p>Could not load source metadata: {uploadedSourceError}</p>
        {onRetryUploadedSource ? <button type="button" className="mt-2 font-semibold underline" onClick={onRetryUploadedSource}>Retry source lookup</button> : null}
      </div> : null}

      {(sbomError || sbomMessage) && (
        <div
          className={cn(
            'flex items-center gap-1.5 text-xs font-medium',
            sbomError ? 'text-error-primary' : 'text-success-primary',
          )}
          role={sbomError ? 'alert' : 'status'}
        >
          {sbomError ? <AlertTriangle className="size-3.5" /> : <CheckCircle className="size-3.5" />}
          {sbomError || sbomMessage}
        </div>
      )}

      {completed && (
        <div id="engagement-completed-note" className="rounded-lg border border-secondary bg-secondary p-3 text-xs text-tertiary">
          {scanBlockedReason}
        </div>
      )}

      {archived && (
        <div
          id="engagement-archived-note"
          className="flex items-start gap-2 rounded-lg border border-secondary bg-secondary p-3 text-xs text-tertiary"
        >
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-fg-quaternary" />
          <span>{ARCHIVED_REASON} Scans, new findings and triage changes are disabled.</span>
        </div>
      )}

      {!lifecycleBlocked && explicitAuthorizationIncomplete && (
        <div role="status" className="flex items-start justify-between gap-3 rounded-lg border border-medium/40 bg-medium/10 p-3 text-xs text-medium">
          <div className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
            <div>
              <p className="font-semibold">Scan authorization required.</p>
              <p className="mt-1 text-secondary">
                {!authorizationWindowConfigured && !scaAllowed
                  ? 'Set both authorization window bounds and allow SCA tools before scanning this Re-test.'
                  : !authorizationWindowConfigured
                    ? 'Set both authorization window bounds before scanning this Re-test.'
                    : 'Allow SCA tools before scanning this Re-test.'}
              </p>
            </div>
          </div>
          <Link to={`/engagements/${encodeURIComponent(eng.id)}/settings`} className="shrink-0 font-semibold text-brand-secondary hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand">
            Configure in Settings
          </Link>
        </div>
      )}

      {!archived && outsideWindow && (
        <div className="flex items-start gap-2 rounded-lg border border-error bg-error-primary p-3 text-xs text-error-primary">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-fg-error-primary" />
          <span>
            {expired ? 'Authorization window has expired' : 'Authorization window has not started'}: scanning is disabled. Update the engagement authorization window to proceed.
          </span>
        </div>
      )}

      {running && execution === 'executing' && (
        <div>
          <div className="mb-1.5 flex items-center justify-between text-xs">
            <span className="font-semibold capitalize text-primary">{currentJob?.stage === ADMISSION_STAGE ? 'starting' : currentJob?.stage}…</span>
            <span className="font-mono font-bold tabular-nums text-tertiary">{currentJob?.progress ?? 0}%</span>
          </div>
          <div
            role="progressbar"
            aria-label="Scan progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={currentJob?.progress ?? 0}
            className="h-1.5 overflow-hidden rounded-full bg-secondary"
          >
            <div
              className="h-full rounded-full bg-brand-solid transition-[width] duration-500 ease-out"
              style={{ width: `${Math.max(3, currentJob?.progress ?? 0)}%` }}
            />
          </div>
        </div>
      )}

      {running && execution !== 'executing' && (
        <div role="status">
          <div className="mb-1.5 flex items-center justify-between gap-3 text-xs">
            <span className="font-semibold text-primary">
              {execution === 'queued' ? 'Waiting for a worker to start the scan' : execution === 'retry' ? 'Waiting for a worker to retry the scan' : 'Scan submitted; execution status not reported yet'}
            </span>
            {currentJob?.startedAt ? (
              <span className="font-mono text-tertiary" title={currentJob.startedAt}>
                Submitted {new Date(currentJob.startedAt).toLocaleTimeString()}
              </span>
            ) : null}
          </div>
          {/* Indeterminate: no aria-valuenow and no fill, because nothing has executed yet. */}
          <div role="progressbar" aria-label="Scan progress" className="h-1.5 overflow-hidden rounded-full bg-secondary">
            <div className="h-full w-0 rounded-full bg-brand-solid" />
          </div>
        </div>
      )}

      {/* Horizontal Pipeline Journey Track — collapsed by default once a scan has finished. */}
      <ScanDebugTimeline key={compact ? 'compact' : 'full'} initiallyCollapsed={compact} events={debugEvents} running={running} scanStatus={currentJob?.status ?? (summary ? 'succeeded' : undefined)} />

      {error && (
        <div>
          <ErrorState message={error} />
        </div>
      )}

      {statusReadError && (
        <div role="alert" className="rounded-lg border border-error/30 p-3 text-sm text-error-primary">
          <p>Could not load scan status: {statusReadError}</p>
          <button type="button" className="mt-2 font-semibold underline" disabled={statusChecking} onClick={() => setStatusLookupKey((key) => key + 1)}>
            Retry scan status
          </button>
        </div>
      )}

      {summary && !running && summary.completeness.warning && (
        <div className="flex items-start gap-2 rounded-lg border border-utility-orange-300 bg-warning-primary p-3 text-xs text-warning-primary">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-fg-warning-primary" />
          <span>{summary.completeness.warning}</span>
        </div>
      )}

      {!running && engineCoverage.status !== 'complete' && (
        <div role="status" className="rounded-lg border border-utility-orange-300 bg-warning-primary p-3 text-xs text-warning-primary">
          <p className="font-semibold">Required-engine coverage: {engineCoverage.status} ({engineCoverage.completed}/{engineCoverage.required} completed).</p>
          <p className="mt-1">A successful job means the worker finished. It does not prove that every required scan engine completed.</p>
        </div>
      )}

      {!running && summary?.executionMode && (
        <div role="status" className="rounded-lg border border-secondary bg-secondary p-3 text-xs text-secondary">
          <p>Current execution mode: <span className="font-semibold text-primary">{summary.executionMode}</span></p>
          {summary.includesPreviousResults ? <p className="mt-1">This result includes retained findings from a previous result. Current coverage does not establish whole-assessment coverage.</p> : null}
        </div>
      )}

      {!running && engineOutcomes.length > 0 && (
        <details className="rounded-lg border border-secondary px-3 py-2 text-xs">
          <summary className="cursor-pointer font-semibold text-secondary">Engine coverage details</summary>
          <ul className="mt-2 space-y-1 text-primary" aria-label="Engine coverage details">
            {engineOutcomes.map((outcome) => (
              <li key={outcome.engine}>
                <span className="font-semibold">{outcome.engine}</span>: {outcome.coverage} coverage; {outcome.execution}
                {outcome.reason ? ` (${outcome.reason.replaceAll('_', ' ')})` : ''}
                {engineCountsLabel(outcome.counts)}
              </li>
            ))}
          </ul>
          {summary?.includesPreviousResults ? <p className="mt-2 text-tertiary">This result includes retained findings from a previous result.</p> : null}
        </details>
      )}

      {!running && <IaCUnprocessedInputs inputs={iacUnprocessed} exactCountsShown={iacExactCountsShown(engineOutcomes, iacUnprocessed)} />}

      {/* ModalForm for Scan Configuration */}
      <ScanConfigModal
        open={configOpen}
        onClose={() => setConfigOpen(false)}
        kind={kind}
        setKind={(v) => {
          setKind(v)
          setKindManual(true)
        }}
        mode={mode}
        setMode={setMode}
        codeQuality={codeQuality}
        setCodeQuality={setCodeQuality}
        target={target}
        setTarget={(v) => {
          setTarget(v)
          if (!kindManual) setKind(detectKind(v))
        }}
        branch={branch}
        setBranch={setBranch}
        usingImportedSBOM={usingImportedSBOM}
        importedSBOM={importedSBOM}
        usingUploadedSource={usingUploadedSource}
        uploadedSource={uploadedSource}
        onTriggerUpload={() => sbomRef.current?.click()}
        sbomBusy={sbomBusy}
        onRun={run}
        running={running}
        runDisabled={runDisabled}
      />
    </div>
  )
}
