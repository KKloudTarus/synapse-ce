import { useState, useEffect, useRef } from 'react'
import { AlertTriangle, Play, Target04, ShieldZap, ShieldTick, XClose } from '@untitledui/icons'
import { Button, Card, EmptyState, ErrorState, Field, Input, Select, Spinner, cn } from '../../components/ui'
import { useParallelFetch, usePolling } from '../../hooks'
import { api, streamReconLogs } from '../../lib/api'
import type { Engagement, ReconCertificateAssessment, ReconResult, ReconRun, ReconRunResults, ReconTool } from '../../lib/types'
import { reconOutcome } from '../../lib/reconOutcome'
import type { Tab } from './tabs'

export function ReconTab({ eng, onGoTab }: { eng: Engagement; onGoTab: (t: Tab) => void }) {
  const [active, setActive] = useState<string | null>(null)

  const { data, loading, error: err } = useParallelFetch<[ReconTool[], ReconRun[]]>(
    () => Promise.all([api.reconTools(), api.reconRuns(eng.id)]),
    { deps: [eng.id] },
  )

  const tools: ReconTool[] = data?.[0] ?? []
  const [runs, setRuns] = useState<ReconRun[]>([])

  // Sync fetched runs into local state for mutation
  useEffect(() => {
    if (data) setRuns(data[1])
  }, [data])

  // Poll while any run is queued/running so the list reflects progress.
  const hasRunning = runs.some((r) => r.status === 'running' || r.status === 'queued')
  const { data: polledRuns } = usePolling(
    () => api.reconRuns(eng.id),
    { interval: 2500, enabled: hasRunning, deps: [eng.id] },
  )

  useEffect(() => {
    if (polledRuns) setRuns(polledRuns)
  }, [polledRuns])

  const activeRun = runs.find((r) => r.id === active)

  if (loading) return <Spinner label="Loading recon…" />
  if (err) return <ErrorState message={err} />

  return (
    <div className="space-y-6">
      {eng.liveReconEnabled ? (
        <ReconLauncher
          eng={eng}
          tools={tools}
          onLaunched={(run) => {
            setRuns((prev) => [run, ...prev.filter((x) => x.id !== run.id)])
            setActive(run.id)
          }}
        />
      ) : (
        <Card title="Live reconnaissance disabled">
          <div className="flex flex-wrap items-center gap-3 text-sm text-tertiary">
            <AlertTriangle className="size-4 shrink-0 text-info" />
            <span>Live recon is lab-only and turned off for this engagement.</span>
            <Button variant="secondary" onClick={() => onGoTab('settings')} className="px-3 py-1.5">
              Enable in Settings
            </Button>
          </div>
        </Card>
      )}
      <ReconRunsList runs={runs} activeId={active} onSelect={setActive} />
      {active && (
        <ReconConsole
          engagementId={eng.id}
          runId={active}
          onClose={() => setActive(null)}
          onDone={() => api.reconRuns(eng.id).then(setRuns).catch(() => {})}
        />
      )}
      {activeRun?.status === 'succeeded' && <ReconResults engagementId={eng.id} runId={activeRun.id} />}
    </div>
  )
}

export function ReconLauncher({ eng, tools, onLaunched }: { eng: Engagement; tools: ReconTool[]; onLaunched: (r: ReconRun) => void }) {
  const [toolName, setToolName] = useState(tools[0]?.name ?? '')
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const tool = tools.find((t) => t.name === toolName)
  const targets = tool ? eng.inScope.filter((t) => tool.acceptedKinds.includes(t.kind)) : []

  // Keep the selected target valid as the tool (and thus accepted kinds) changes.
  useEffect(() => {
    setTarget((cur) => (targets.some((t) => t.value === cur) ? cur : targets[0]?.value ?? ''))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [toolName, eng.id])

  async function launch() {
    if (!toolName || !target) {
      setErr('Pick a tool and an in-scope target.')
      return
    }
    setBusy(true)
    setErr(null)
    try {
      onLaunched(await api.startReconRun(eng.id, toolName, target))
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Launch failed')
    } finally {
      setBusy(false)
    }
  }

  if (tools.length === 0) {
    return (
      <Card title="Recon">
        <p className="text-sm text-tertiary">No recon tools are registered.</p>
      </Card>
    )
  }

  return (
    <Card title="Launch recon">
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label="Tool">
          <Select
            value={toolName}
            onValueChange={setToolName}
            ariaLabel="Recon tool"
            options={tools.map((t) => ({
              value: t.name,
              label: (
                <span className="flex items-center gap-2">
                  {t.name}
                  {t.capabilitySensitive && (
                    <span className="rounded bg-medium/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-medium">lab-only</span>
                  )}
                </span>
              ),
            }))}
          />
        </Field>
        <Field label="In-scope target" hint={targets.length ? undefined : 'No in-scope target matches this tool – add one in Settings'}>
          {targets.length > 0 ? (
            <Select
              value={target}
              onValueChange={setTarget}
              ariaLabel="In-scope target"
              options={targets.map((t) => ({ value: t.value, label: <span className="font-mono">{t.value}</span> }))}
            />
          ) : (
            <Input value="" disabled placeholder="no matching in-scope target" />
          )}
        </Field>
      </div>
      {tool?.capabilitySensitive && (
        <p className="mt-3 flex items-center gap-1.5 text-xs text-medium">
          <AlertTriangle className="size-3.5" /> {tool.name} uses raw sockets – authorized lab environments only.
        </p>
      )}
      {err && (
        <div className="mt-3">
          <ErrorState message={err} />
        </div>
      )}
      <div className="mt-4 flex justify-end">
        <Button loading={busy} disabled={!target} onClick={launch} color="secondary" className="px-3 py-1.5">
          <Play className="size-4" /> Launch
        </Button>
      </div>
    </Card>
  )
}

export function ReconStatusPill({ status }: { status: ReconRun['status'] }) {
  const cls: Record<ReconRun['status'], string> = {
    queued: 'bg-secondary text-tertiary ring-secondary',
    running: 'bg-info/10 text-info ring-info/25',
    succeeded: 'bg-accent/10 text-accent ring-accent/25',
    failed: 'bg-critical/10 text-critical ring-critical/25',
  }
  return (
    <span className={cn('inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium uppercase tracking-wide ring-1 ring-inset', cls[status])}>
      {status}
    </span>
  )
}

export function ReconContainmentBadge({ posture }: { posture: string }) {
  const unsandboxed = posture.startsWith('unsandboxed')
  const Icon = unsandboxed ? ShieldZap : ShieldTick
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded px-1.5 py-0.5 font-mono text-xs tabular-nums ring-1',
        unsandboxed ? 'bg-high/10 text-high ring-high/25' : 'bg-accent/10 text-accent ring-accent/25',
      )}
      title="Containment posture this run executed under (sealed into evidence)"
    >
      <Icon className="size-3 shrink-0" aria-hidden />
      {/* Announce the safe/unsafe state to screen readers – the icon is decorative and the
          posture string alone (e.g. "unsandboxed-dev") carries no semantic severity. */}
      <span className="sr-only">{unsandboxed ? 'Warning, unsandboxed: ' : 'Sandboxed: '}</span>
      <span className="truncate">{posture}</span>
    </span>
  )
}

export function ReconRunsList({ runs, activeId, onSelect }: { runs: ReconRun[]; activeId: string | null; onSelect: (id: string) => void }) {
  if (runs.length === 0) {
    return <EmptyState icon={Target04} title="No recon runs yet" hint="Launch a tool above to start reconnaissance." />
  }
  return (
    <Card title="Runs" bodyClass="p-0">
      <div className="divide-y divide-secondary">
        {runs.map((r) => {
          const outcome = reconOutcome(r)
          return (
            <button
              key={r.id}
              onClick={() => onSelect(r.id)}
              aria-pressed={activeId === r.id}
              className={cn(
                'flex w-full flex-col gap-1 px-4 py-3 text-left text-sm transition-colors hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand/40',
                activeId === r.id && 'bg-secondary',
              )}
            >
              <div className="flex w-full items-center gap-3">
                <ReconStatusPill status={r.status} />
                <span className="font-mono font-medium text-primary">{r.tool}</span>
                <span className="truncate font-mono text-tertiary">{r.target}</span>
                <span className="ml-auto shrink-0 tabular-nums text-xs text-quaternary">{outcome.label}</span>
              </div>
              {outcome.detail && (
                <span
                  data-outcome={outcome.kind}
                  className={cn('truncate text-xs', outcome.kind === 'failed' ? 'text-critical' : outcome.kind === 'unrecorded' ? 'text-medium' : 'text-tertiary')}
                >
                  {outcome.detail}
                </span>
              )}
              {r.containment && <ReconContainmentBadge posture={r.containment} />}
            </button>
          )
        })}
      </div>
    </Card>
  )
}

export function ReconConsole({ engagementId, runId, onClose, onDone }: { engagementId: string; runId: string; onClose: () => void; onDone: () => void }) {
  const [lines, setLines] = useState<string[]>([])
  const [done, setDone] = useState(false)
  const [reconnecting, setReconnecting] = useState(false)
  const boxRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    setLines([])
    setDone(false)
    setReconnecting(false)
    const ctrl = new AbortController()
    let lastId = 0
    let stopped = false

    async function pump() {
      while (!stopped) {
        try {
          await streamReconLogs(engagementId, runId, {
            lastEventId: lastId,
            signal: ctrl.signal,
            onEvent: (e) => {
              setReconnecting(false)
              if (e.done) {
                stopped = true
                setDone(true)
                onDone()
                return
              }
              if (e.id) lastId = e.id
              if (e.line !== undefined) setLines((prev) => [...prev, e.line as string])
            },
          })
        } catch {
          if (ctrl.signal.aborted) return
        }
        if (stopped || ctrl.signal.aborted) return
        setReconnecting(true)
        await new Promise((r) => setTimeout(r, 1000)) // brief pause, then reconnect-replay
      }
    }
    pump()
    return () => {
      stopped = true
      ctrl.abort()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [engagementId, runId])

  useEffect(() => {
    boxRef.current?.scrollTo({ top: boxRef.current.scrollHeight })
  }, [lines])

  return (
    <Card
      title="Live log"
      actions={
        <div className="flex items-center gap-3">
          <span className={cn('flex items-center gap-1.5 text-xs', done ? 'text-tertiary' : reconnecting ? 'text-medium' : 'text-info')}>
            <span className={cn('size-1.5 rounded-full', done ? 'bg-tertiary' : reconnecting ? 'bg-medium' : 'bg-info')} />
            {done ? 'ended' : reconnecting ? 'reconnecting…' : 'streaming'}
          </span>
          <button type="button" aria-label="Close log" onClick={onClose} className="rounded-md p-1 text-tertiary hover:bg-secondary hover:text-primary">
            <XClose className="size-4" />
          </button>
        </div>
      }
    >
      <div
        ref={boxRef}
        role="log"
        aria-live="polite"
        aria-relevant="additions"
        className="max-h-96 overflow-auto rounded-lg border border-secondary bg-primary p-3 font-mono text-xs leading-relaxed"
      >
        {lines.length === 0 ? (
          <span className="text-quaternary">Waiting for output…</span>
        ) : (
          lines.map((l, i) => (
            <div
              key={i}
              className={cn(
                'whitespace-pre-wrap break-all',
                l.startsWith('ERROR') ? 'text-critical' : l.startsWith('WARN') ? 'text-medium' : l.includes('[dropped') ? 'text-tertiary' : 'text-primary',
              )}
            >
              {l}
            </div>
          ))
        )}
      </div>
    </Card>
  )
}

const CERTIFICATE_REASON_TEXT: Record<string, string> = {
  plaintext: 'Plain HTTP: no TLS session to judge',
  not_recorded: 'The record holds no certificate data',
  no_verdict: 'Certificate data was recorded without a verification outcome',
  verified: 'The record states certificate verification succeeded',
  expired: 'expired',
  revoked: 'revoked',
  self_signed: 'self-signed',
  mismatched: 'host name mismatch',
  untrusted: 'untrusted issuer',
}

function certificateExplanation(cert: ReconCertificateAssessment): string {
  if (cert.trust === 'failed') {
    const causes = cert.reason.split(',').map((code) => CERTIFICATE_REASON_TEXT[code] ?? code)
    return `The record states a certificate failure: ${causes.join(', ')}`
  }
  return CERTIFICATE_REASON_TEXT[cert.reason] ?? cert.reason
}

// resultCertificate returns the certificate verdict to show for a result, or null when the column
// does not apply. A URL row always has a verdict: a missing assessment on an https URL is missing
// evidence, so it reads unchecked/not_recorded, and a plain http URL reads unchecked/plaintext.
// Only non-URL rows, which never carry a TLS observation, are not applicable.
export function resultCertificate(r: ReconResult): ReconCertificateAssessment | null {
  if (r.certificate) return r.certificate
  if (r.kind !== 'url') return null
  if (/^http:\/\//i.test(r.value)) return { trust: 'unchecked', reason: 'plaintext' }
  return { trust: 'unchecked', reason: 'not_recorded' }
}

export function ReconCertificatePill({ cert }: { cert: ReconCertificateAssessment }) {
  const cls: Record<ReconCertificateAssessment['trust'], string> = {
    verified: 'bg-accent/10 text-accent ring-accent/25',
    failed: 'bg-critical/10 text-critical ring-critical/25',
    unchecked: 'bg-secondary text-tertiary ring-secondary',
  }
  return (
    <>
      <span className={cn('inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset', cls[cert.trust])}>
        {cert.trust}
      </span>
      <span className="mt-1 block wrap-anywhere text-xs text-secondary">{certificateExplanation(cert)}</span>
    </>
  )
}

const RESULTS_UNAVAILABLE_TEXT: Record<NonNullable<ReconRunResults['reason']>, string> = {
  no_sealed_output: 'This run sealed no tool output, so there are no recorded results to read.',
  evidence_missing: 'The evidence link this run names is not in the chain.',
  unexpected_kind: 'The evidence this run links is not recon tool output.',
  tool_unavailable: 'This build no longer includes the tool that produced the run.',
  not_observed: 'No source the tool asks answered, so this run observed nothing. An empty output here does not mean there are no assets.',
}

export function ReconResults({ engagementId, runId }: { engagementId: string; runId: string }) {
  const { data, loading, error } = useParallelFetch<[ReconRunResults]>(
    () => Promise.all([api.reconRunResults(engagementId, runId)]),
    { deps: [engagementId, runId] },
  )
  // The fetch hook clears the previous answer in an effect after commit, so the first render after
  // a switch still holds the previous record's result or error. Remember what was in hand when the
  // record changed and withhold it until the new request has started.
  const requestKey = `${engagementId}\u0000${runId}`
  const [shownKey, setShownKey] = useState(requestKey)
  const [held, setHeld] = useState<{ data: typeof data; error: typeof error } | null>(null)
  if (shownKey !== requestKey) {
    setShownKey(requestKey)
    setHeld({ data, error })
  } else if (held && loading) {
    setHeld(null)
  }
  const switching = held !== null
  const current = switching ? undefined : data?.[0]
  const currentError = switching ? null : error
  // An answer that names another run is not this record's result, whatever arrived last.
  const res = current && current.runId === runId ? current : undefined
  const mismatched = current !== undefined && res === undefined
  return (
    <Card title="Recorded results" bodyClass="p-0">
      {loading || switching ? (
        <div className="p-4">
          <Spinner label="Reading sealed output…" />
        </div>
      ) : currentError ? (
        <div className="p-4">
          <ErrorState message={currentError} />
        </div>
      ) : mismatched ? (
        <p className="px-4 py-3 text-sm text-tertiary">The server answered for a different run, so no results are shown for this one.</p>
      ) : !res ? null : !res.available ? (
        <p className="px-4 py-3 text-sm text-tertiary">
          {res.reason ? RESULTS_UNAVAILABLE_TEXT[res.reason] : 'No recorded results could be read for this run.'}
        </p>
      ) : res.results.length === 0 ? (
        <p className="px-4 py-3 text-sm text-tertiary">The tool output was read. It holds no in-scope results.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase tracking-wide text-quaternary">
              <tr className="border-b border-secondary">
                <th scope="col" className="px-4 py-2 font-medium">Result</th>
                <th scope="col" className="px-4 py-2 font-medium">HTTP status</th>
                <th scope="col" className="px-4 py-2 font-medium">Certificate</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-secondary">
              {res.results.map((r) => (
                <tr key={`${r.kind}:${r.value}`}>
                  <td className="max-w-md truncate px-4 py-2 font-mono text-primary" title={r.value}>
                    {r.value}
                  </td>
                  <td className="px-4 py-2 font-mono tabular-nums text-secondary">
                    {r.httpStatus ? r.httpStatus : <span className="text-quaternary">not recorded</span>}
                  </td>
                  <td className="px-4 py-2">
                    {(() => {
                      const cert = resultCertificate(r)
                      return cert ? <ReconCertificatePill cert={cert} /> : <span className="text-quaternary">not applicable</span>
                    })()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

export const TARGET_KINDS = ['domain', 'ip', 'cidr', 'url', 'repo', 'image']
