import { Play, RefreshCw01, ShieldTick, Zap } from '@untitledui/icons'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api, ApiError, type ResponseKind, type ResponsePlan, type ResponseRecord, type ResponseFingerprint, type ResponseDispatchHalt, type ResponsePendingVerification } from '../../lib/api'
import type { Engagement } from '../../lib/types'
import { Button, Card, EmptyState, ErrorState, Field, Input, Pill, Select, Spinner, cn } from '../../components/ui'

const KINDS: { value: ResponseKind; label: string }[] = [
  { value: 'isolate_host', label: 'Isolate host' },
  { value: 'quarantine_file', label: 'Quarantine file' },
  { value: 'stop_process', label: 'Stop process' },
]

const STATE_TONE: Record<string, string> = {
  applied: 'text-success-primary',
  pending: 'text-warning-primary',
  reverted: 'text-tertiary',
  violation: 'text-error-primary',
  cancelled: 'text-tertiary',
}

function useBoundedRead() {
  const reads = useRef(new Set<AbortController>())
  useEffect(() => {
    const active = reads.current
    return () => { for (const controller of active) controller.abort() }
  }, [])
  return useCallback(async <T,>(label: string, read: (signal: AbortSignal) => Promise<T>): Promise<T> => {
    const controller = new AbortController()
    const { signal } = controller
    reads.current.add(controller)
    const timer = setTimeout(() => controller.abort(new Error(`${label} timed out`)), 30000)
    try {
      // Resume polling even if a transport never settles after cancellation.
      const cancelled = new Promise<never>((_, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true })
      })
      return await Promise.race([read(signal), cancelled])
    } finally {
      clearTimeout(timer)
      reads.current.delete(controller)
      // A failed list may leave other ledger requests in flight.
      controller.abort()
    }
  }, [])
}

export function ResponseOps() {
  const [records, setRecords] = useState<ResponseRecord[] | null | undefined>(undefined)
  const [unsupported, setUnsupported] = useState(false)
  const [loadError, setLoadError] = useState<string | null>(null)
  const loadGeneration = useRef(0)
  // The generation of the newest read that completed and was applied. A row whose action this page
  // just changed stays nonactionable until this reaches a read that started after the change.
  const [confirmedGeneration, setConfirmedGeneration] = useState(0)
  const mounted = useRef(false)
  const [completedLoad, setCompletedLoad] = useState(0)
  const read = useBoundedRead()
  const haltState = useResponseHalt(read)
  const { readStatus, verificationOutstanding } = haltState

  const load = useCallback(async (statusOnly = false) => {
    if (!mounted.current) return
    const status = readStatus()
    const generation = ++loadGeneration.current
    try {
      if (statusOnly) return
      const lists = await read('Response ledger', (signal) => Promise.all(
        (['pending', 'applied', 'reverted', 'cancelled', 'violation'] as const).map((state) => api.listResponses(state, signal)),
      ))
      if (generation !== loadGeneration.current) return
      setLoadError(null)
      setConfirmedGeneration(generation)
      if (lists.every((rs) => rs === null)) {
        setUnsupported(true)
        setRecords([])
      } else {
        setUnsupported(false)
        setRecords(Array.from(new Map(lists.flatMap((rs) => rs ?? []).map((record) => [record.id, record])).values()))
      }
    } catch (e) {
      if (generation === loadGeneration.current) setLoadError(e instanceof Error ? e.message : 'Failed to load responses')
    } finally {
      await status
      if (generation === loadGeneration.current) setCompletedLoad(generation)
    }
  }, [read, readStatus])

  useEffect(() => {
    const generation = loadGeneration
    mounted.current = true
    void load()
    return () => { mounted.current = false; generation.current++ }
  }, [load])

  // Starts a read and returns its generation. `load` takes the generation before its first await, so
  // the value returned here names the read this call started.
  const refresh = useCallback((): number => {
    void load()
    return loadGeneration.current
  }, [load])

  const ledgerOutstanding = records?.some((record) =>
    record.state === 'pending' || record.approvalState === 'pending' || record.verification === 'pending' ||
    (record.state === 'applied' && (!record.verification || (record.reversalRequestedBy &&
      (record.approvalState === 'approved' || record.approvalState === 'consumed')))),
  )
  useEffect(() => {
    if (!completedLoad || (!ledgerOutstanding && !verificationOutstanding)) return
    // A manual refresh supersedes the timer, even if one of its two reads is still in flight.
    const timer = setTimeout(() => {
      if (completedLoad === loadGeneration.current) void load(!ledgerOutstanding)
    }, 10000)
    return () => clearTimeout(timer)
  }, [ledgerOutstanding, verificationOutstanding, completedLoad, load])

  return (
    <div className="mx-auto max-w-[1600px] animate-fade-in space-y-6 pb-12">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-primary sm:text-display-xs">Response operations</h1>
          <p className="mt-1 max-w-3xl text-sm text-secondary">
            Plan, approve, apply, and revert a governed containment action. Every action passes the same admission
            gate and human approval as an offensive step and is sealed to the evidence ledger.
          </p>
        </div>
        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={() => void load()}><RefreshCw01 className="size-4" /> Refresh responses</Button>
          <KillSwitch {...haltState} refresh={refresh} />
        </div>
      </header>

      <div className="rounded-lg border border-utility-orange-300 bg-warning-primary px-4 py-3 text-sm text-warning-primary">
        Host effects depend on the configured executor. Check verification before treating an action as effective.
        Reverting a stopped process attempts a best-effort restart; it cannot restore the original process state.
      </div>

      {unsupported && loadError && <ErrorState message={loadError} />}
      {unsupported ? (
        <EmptyState
          icon={ShieldTick}
          title="Governed response is not enabled on this deployment"
          hint="Enable the fleet subsystem (SYNAPSE_FLEET_ENABLED) to plan and apply responses."
        />
      ) : (
        <>
          <PlanApply onApplied={load} />
          <ResponseList records={records} loadError={loadError} confirmedGeneration={confirmedGeneration} onChanged={refresh} />
        </>
      )}
    </div>
  )
}

type ResponseHaltView = {
  dispatchHalt: ResponseDispatchHalt
  generation: number
  pendingVerification: ResponsePendingVerification[]
  verificationKnown: boolean
}

/** A halt view with the start order of the request that produced it. */
type StartedHaltView = { view: ResponseHaltView | null; started: number }

/** Whether the fence itself was read. An `unknown` fence carries a placeholder generation, not a confirmed one. */
function fenceRead(view: ResponseHaltView): boolean {
  return view.dispatchHalt !== 'unknown'
}

/** Whether a read left part of the halt state unknown: the fence, or the commands awaiting verification. */
function incompleteRead(view: ResponseHaltView | null): boolean {
  return !view || !fenceRead(view) || !view.verificationKnown
}

/**
 * Whether an incoming halt view should replace the one on screen. The stored fence generation only
 * grows, so a higher confirmed generation always wins and a lower one never does, whichever request
 * returned it and whenever it arrived. An unknown fence can supersede an older absence. Only a
 * positive generation can survive an uncertain read as the last confirmed halt. At equal generations
 * the request that started later carries the fresher verification state. A missing status endpoint
 * cannot undo a confirmed generation.
 */
function newerHaltView(current: StartedHaltView | undefined, incoming: StartedHaltView): boolean {
  if (current === undefined) return true
  if (incoming.view === null && current.view?.dispatchHalt === 'confirmed') return false
  if (current.view === null && incoming.view?.dispatchHalt === 'confirmed') return true
  if (current.view !== null && incoming.view !== null) {
    const currentRead = fenceRead(current.view)
    const incomingRead = fenceRead(incoming.view)
    if (currentRead !== incomingRead) {
      if (current.view.dispatchHalt === 'confirmed' || incoming.view.dispatchHalt === 'confirmed') return incomingRead
      return incoming.started > current.started
    }
    if (currentRead && current.view.generation !== incoming.view.generation) {
      return incoming.view.generation > current.view.generation
    }
  }
  return incoming.started > current.started
}

function useResponseHalt(read: ReturnType<typeof useBoundedRead>) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<string | null>(null)
  // undefined while the stored state loads; null when the response subsystem is not enabled.
  const [responseHalt, setResponseHalt] = useState<ResponseHaltView | null | undefined>(undefined)
  const [statusError, setStatusError] = useState<string | null>(null)
  const [verificationOutstanding, setVerificationOutstanding] = useState(false)
  const [lastObservation, setLastObservation] = useState<StartedHaltView & { cleared: boolean }>()
  // True when the newest read (by start order) left the halt state incomplete and did not replace
  // the view on screen. The header then keeps the last confirmed generation and says the newest
  // verification read was incomplete, so an older pending count is not presented as current.
  const [superseded, setSuperseded] = useState(false)
  // Every status read and every halt request takes a start ticket before it is sent. A result
  // replaces the view on screen only when `newerHaltView` says so, so a halt response that arrives
  // after a newer refresh cannot roll the header back. An error shows only when no request that
  // started later has returned a result, including an incomplete one that did not replace the view,
  // and a view clears only errors from requests that started earlier. Unmounting drops every late
  // result.
  const started = useRef(0)
  const shown = useRef<StartedHaltView | undefined>(undefined)
  const errorStarted = useRef(0)
  const newest = useRef<{ started: number; incomplete: boolean }>({ started: 0, incomplete: false })
  const live = useRef(true)
  const deniedAt = useRef(0)
  useEffect(() => { live.current = true; return () => { live.current = false } }, [])
  const apply = useCallback((view: ResponseHaltView | null, ticket: number) => {
    if (!live.current || ticket <= deniedAt.current) return
    if (errorStarted.current !== 0 && errorStarted.current < ticket) {
      errorStarted.current = 0
      setStatusError(null)
    }
    const incoming = { view, started: ticket }
    const accepted = newerHaltView(shown.current, incoming)
    if (accepted) {
      shown.current = incoming
      setResponseHalt(view)
    }
    // A partial list proves which rows were seen. Only a complete empty read can clear them.
    if (view && (view.pendingVerification.length || !incompleteRead(view))) {
      setLastObservation((prior) => {
        if (!newerHaltView(prior, incoming)) return prior
        const cleared = !!prior?.view?.pendingVerification.length && !view.pendingVerification.length
        return { ...incoming, cleared }
      })
    }
    if (ticket > newest.current.started) newest.current = { started: ticket, incomplete: incompleteRead(view) }
    const stale = newest.current.incomplete && shown.current !== undefined && shown.current.started < newest.current.started
    setSuperseded(stale)
    // Even a partial read that cannot replace a confirmed generation may reveal outstanding work.
    if (view?.pendingVerification.length && (accepted || (stale && ticket === newest.current.started))) {
      setVerificationOutstanding(true)
    } else if (accepted && !stale && !incompleteRead(view)) {
      setVerificationOutstanding(false)
    }
  }, [])
  const fail = useCallback((error: unknown, ticket: number) => {
    if (!live.current) return
    // `newest` holds the latest fulfilled read by start order, whether or not it replaced the view.
    // A rejection older than it is stale: it would hide both the last confirmed state and the
    // newer incomplete-read warning.
    if (newest.current.started > ticket) return
    if (errorStarted.current > ticket) return
    errorStarted.current = ticket
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      // Earlier reads must not restore history after access was revoked.
      deniedAt.current = ticket
      shown.current = undefined
      setResponseHalt(undefined)
      setLastObservation(undefined)
      setVerificationOutstanding(false)
      setSuperseded(false)
    }
    setStatusError(error instanceof Error ? error.message : 'Response halt state could not be read')
  }, [])
  const readStatus = useCallback(async () => {
    const ticket = ++started.current
    try {
      apply(await read('Response halt status', api.responseHaltStatus), ticket)
    } catch (e) {
      if (e instanceof Error && e.name === 'AbortError') return
      fail(e, ticket)
    }
  }, [apply, fail, read])
  const halt = async (refresh: () => void) => {
    if (!window.confirm('Halt ALL offensive work fleet-wide? Running work orders and exploitation chains stop immediately.')) return
    const ticket = ++started.current
    setBusy(true)
    setResult(null)
    // A read started before the outcome may predate the write. Give uncertainty a fresh ticket.
    const reconcile = (view?: ResponseHaltView) => {
      apply(view ?? { dispatchHalt: 'unknown', generation: 0, pendingVerification: [], verificationKnown: false }, ++started.current)
      refresh()
    }
    try {
      const r = await api.haltOffensive('operator halt from console')
      if (!live.current) return
      setResult(r.halted ? `Halted (${r.durationMs} ms)` : 'Halt reported incomplete')
      if (!r.responseHalt || r.responseHalt.dispatchHalt === 'unknown') reconcile(r.responseHalt)
      else apply(r.responseHalt, ticket)
    } catch (e) {
      if (!live.current) return
      setResult(e instanceof ApiError ? `Halt request failed (${e.message})` : 'Could not confirm the halt result')
      const denied = e instanceof ApiError && (e.status === 401 || e.status === 403)
      if (!denied) reconcile()
    } finally {
      if (live.current) setBusy(false)
    }
  }
  const history = lastObservation?.view
  const unavailable = !responseHalt || (statusError && responseHalt.dispatchHalt !== 'confirmed')
  const missingList = responseHalt && !responseHalt.verificationKnown && !responseHalt.pendingVerification.length
  const stalePartial = (superseded || statusError) && !history?.verificationKnown
  const lastKnown = history?.pendingVerification.length && history.generation === (responseHalt?.generation ?? 0) &&
    (unavailable || missingList || stalePartial) ? history : undefined
  const cleared = lastObservation?.cleared && !statusError && !superseded && responseHalt === history
  return {
    readStatus, responseHalt, statusError, superseded, lastKnown, cleared, halt, busy, result,
    verificationOutstanding: verificationOutstanding || !!lastKnown,
  }
}

function KillSwitch({ responseHalt, statusError, superseded, lastKnown, cleared, halt, busy, result, refresh }: ReturnType<typeof useResponseHalt> & { refresh: () => void }) {
  return (
    <div className="flex min-w-0 max-w-full flex-col items-end gap-1 wrap-anywhere">
      <Button variant="secondary" onClick={() => void halt(refresh)} loading={busy} className="border-error text-error-primary hover:bg-error-primary">
        <Zap className="size-4" /> Halt offensive work
      </Button>
      {result && <span role="status" className="text-xs text-secondary">{result}</span>}
      <span role="status" className="sr-only">{cleared ? 'No commands await verification.' : ''}</span>
      <ResponseHaltLine view={responseHalt} error={statusError} superseded={superseded} lastKnown={lastKnown} />
    </div>
  )
}

/** The stored response dispatch fence and the commands it cannot retract, kept apart from the aggregate
 *  halt result: dispatch can be durably halted while earlier commands still await verification. */
function ResponseHaltLine({ view, error, superseded, lastKnown }: {
  view: ResponseHaltView | null | undefined
  error: string | null
  superseded: boolean
  lastKnown?: ResponseHaltView
}) {
  if (!view || (error && view.dispatchHalt !== 'confirmed')) {
    if (lastKnown) view = { dispatchHalt: 'unknown', generation: 0, pendingVerification: [], verificationKnown: false }
    else if (error) return <span className="text-xs text-error-primary" role="status">Response halt state unavailable: {error}</span>
  }
  if (view === undefined) return <span className="text-xs text-tertiary" role="status">Reading response halt state…</span>
  if (view === null) return null
  // The verification read can fail on its own, after the fence itself was read (for example a
  // generation-zero fence followed by a journal failure), so it is reported whatever the generation.
  // A newer incomplete read that did not replace this view is reported the same way: the view stays
  // as the last confirmed state, and its details are no longer presented as current.
  const pending = lastKnown ? [] : view.pendingVerification
  const details = lastKnown?.pendingVerification ?? pending
  const incomplete = error
    ? <span className="text-mediumtext">Response halt state unavailable: {error} · showing the last confirmed state</span>
    : superseded
    ? <span className="text-mediumtext">· newest read incomplete: verification state could not be read; showing the last confirmed state</span>
    : !view.verificationKnown && <span className="text-mediumtext">· {pending.length ? 'verification list may be incomplete' : 'verification state could not be read'}</span>
  const absent = view.dispatchHalt === 'absent'
  if (absent && !incomplete && pending.length === 0) return null
  return (
    <div className="max-w-full text-xs text-secondary">
      <div className="flex flex-wrap items-center gap-1" role="status">
        {view.dispatchHalt === 'unknown' && !error && <span className="text-mediumtext">Response dispatch halt state unknown</span>}
        {absent && <span>Response dispatch not halted</span>}
        {view.dispatchHalt === 'confirmed' && <span>Response dispatch halted ({superseded || error ? 'last confirmed generation' : 'generation'} {view.generation})</span>}
        {pending.length > 0 && (
          <span className="text-mediumtext">· {!view.verificationKnown && 'at least '}{pending.length} {pending.length === 1 ? 'command awaits' : 'commands await'} verification</span>
        )}
        {incomplete}
      </div>
      {details.length > 0 && (
        <details className="max-w-md">
          <summary className="min-h-6 cursor-pointer rounded py-1 font-semibold focus-visible:ring-2 focus-visible:ring-brand">
            {lastKnown ? `Last known verification details (${lastKnown.verificationKnown ? '' : 'at least '}${details.length})` : 'Verification details'}
          </summary>
          {view.dispatchHalt === 'confirmed' && <p>These commands were dispatched before the halt. The halt cannot retract them or confirm their effects.</p>}
          <ul className="list-disc space-y-1 pl-4">
            {details.map((p) => (
              <li key={`${p.actionId}:${p.reversal}`}>{p.actionId} · {p.reversal ? 'Reversal' : 'Apply'} · {p.state}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

function PlanApply({ onApplied }: { onApplied: () => void }) {
  const [engagements, setEngagements] = useState<Engagement[]>([])
  const [engagementId, setEngagementId] = useState('')
  const [kind, setKind] = useState<ResponseKind>('isolate_host')
  const [target, setTarget] = useState('')
  const [asset, setAsset] = useState('')
  const [plan, setPlan] = useState<{ result: ResponsePlan; engagementId: string; body: { kind: ResponseKind; target: string; target_kind?: string; fingerprint?: ResponseFingerprint } } | null>(null)
  const generation = useRef(0)
  const [busy, setBusy] = useState(false)
  const [applyResult, setApplyResult] = useState<{ record: ResponseRecord; pending: boolean } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [engagementError, setEngagementError] = useState<string | null>(null)

  useEffect(() => {
    let live = true
    api.listEngagements().then((es) => {
      if (!live) return
      setEngagements(es)
      if (es.length) setEngagementId((current) => current || es[0].id)
    }).catch((e) => { if (live) setEngagementError(e instanceof Error ? e.message : 'Failed to load engagements') })
    return () => { live = false }
  }, [])

  const validProcess = /^pe_[0-9a-f]{32}$/.test(target) && asset.trim() !== '' && asset === asset.trim()
  const canPlan = engagementId !== '' && target.trim() !== '' && (kind !== 'stop_process' || validProcess) && !busy
  const invalidate = () => { generation.current++; setPlan(null); setApplyResult(null); setError(null) }
  useEffect(() => () => { generation.current++ }, [])

  const doPlan = async () => {
    if (!canPlan) return
    const current = ++generation.current
    const body = kind === 'stop_process'
      ? { kind, target, target_kind: 'process', fingerprint: { kind: 'process', process_asset_id: asset, process_entity_id: target } }
      : { kind, target: target.trim() }
    const selectedEngagement = engagementId
    setBusy(true); setError(null); setApplyResult(null); setPlan(null)
    try {
      const result = await api.planResponse(selectedEngagement, body)
      if (current === generation.current) setPlan({ result, engagementId: selectedEngagement, body })
    } catch (e) {
      if (current === generation.current) setError(e instanceof Error ? e.message : 'Plan failed')
    } finally { setBusy(false) }
  }

  const doApply = async () => {
    if (!plan || busy) return
    const current = generation.current
    setBusy(true); setError(null)
    try {
      const { record, pending } = await api.applyResponse(plan.engagementId, plan.body)
      if (current === generation.current) { setApplyResult({ record, pending }); setPlan(null) }
      onApplied()
    } catch (e) {
      if (current === generation.current) setError(e instanceof Error ? e.message : 'Apply failed')
      // A 409 means the server stored an outcome for this request (for example a halt cancelled it).
      // Reload the ledger so that record appears; the conflict message above stays.
      if (e instanceof ApiError && e.status === 409) onApplied()
    } finally { setBusy(false) }
  }

  return (
    <Card title="Plan a response">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Field label="Engagement" htmlFor="ro-eng">
          <Select id="ro-eng" value={engagementId} onValueChange={(v) => { invalidate(); setEngagementId(v) }} ariaLabel="Engagement"
            options={engagements.map((e) => ({ value: e.id, label: e.name || e.id }))} placeholder="Select an engagement" />
        </Field>
        <Field label="Action" htmlFor="ro-kind">
          <Select id="ro-kind" value={kind} onValueChange={(v) => { invalidate(); setKind(v as ResponseKind) }} ariaLabel="Response action"
            options={KINDS} />
        </Field>
        <Field label={kind === 'stop_process' ? 'Process entity ID' : 'Target'} htmlFor="ro-target" hint={kind === 'stop_process' ? 'Exact pe_ ID followed by 32 lowercase hexadecimal characters.' : 'A target in the engagement scope.'}>
        <Input id="ro-target" aria-describedby="ro-target-hint" value={target} onChange={(e) => { invalidate(); setTarget(e.target.value) }} placeholder={kind === 'stop_process' ? 'pe_…' : 'asset-id or host'} spellCheck={false} />
        </Field>
        {kind === 'stop_process' && <Field label="Process asset ID" htmlFor="ro-asset" hint="The asset reporting this process."><Input id="ro-asset" aria-describedby="ro-asset-hint" value={asset} onChange={(e) => { invalidate(); setAsset(e.target.value) }} spellCheck={false} /></Field>}
      </div>
      <div className="mt-4 flex items-center gap-3">
        <Button variant="secondary" onClick={doPlan} disabled={!canPlan}>
          <RefreshCw01 className="size-4" /> Plan (dry run)
        </Button>
        {plan && (
          <Button onClick={doApply} loading={busy}>
            <Play className="size-4" /> Apply through the gate
          </Button>
        )}
      </div>
      {engagementError && <div className="mt-3"><ErrorState message={engagementError} /></div>}
      {error && <div className="mt-3"><ErrorState message={error} /></div>}
      {applyResult && (
        <div className={cn('mt-4 rounded-lg border p-4 text-sm',
          applyResult.pending ? 'border-warning-primary bg-warning-secondary' : 'border-utility-green-300 bg-success-secondary')}>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className={cn('font-semibold', applyResult.pending ? 'text-warning-primary' : 'text-success-primary')}>
              {applyResult.record.verification === 'pending' ? 'Applied, awaiting verification' : applyResult.pending ? 'Recorded, awaiting a second human approval' : 'Action recorded; check approval and verification'}
            </span>
            <span className="font-mono text-xs text-tertiary">action {applyResult.record.id}</span>
            {applyResult.record.evidenceId && <span className="font-mono text-xs text-tertiary">evidence {applyResult.record.evidenceId}</span>}
          </div>
          <p className="mt-1 text-xs text-tertiary">
            {applyResult.pending
              ? 'A reviewer approves it from the actions ledger below; the kill switch can cancel a pending action.'
              : 'Check the verification result in the actions ledger.'}
          </p>
        </div>
      )}
      {plan && (
        <div className="mt-4 rounded-lg border border-secondary bg-secondary/30 p-4">
          <p className="mb-2 text-xs font-semibold uppercase tracking-wider text-tertiary">Plan (executes nothing and does not authorize the target)</p>
          {plan.body.fingerprint?.process_asset_id && <p className="mb-2 text-xs text-secondary">Process {plan.body.target} on asset {plan.body.fingerprint.process_asset_id}; scope kind process.</p>}
          <ol className="space-y-2">
            {plan.result.steps.map((s, i) => (
              <li key={i} className="flex items-start gap-3 text-sm">
                <span className="mt-0.5 font-mono text-xs text-quaternary">{i + 1}</span>
                <div className="min-w-0">
                  <div className="text-primary">{s.label} <Pill className="ml-1">{s.blastRadius}</Pill></div>
                  <div className="truncate font-mono text-xs text-tertiary" title={s.argv.join(' ')}>{s.argv.join(' ')}</div>
                </div>
              </li>
            ))}
          </ol>
        </div>
      )}
    </Card>
  )
}

function ResponseList({ records, loadError, confirmedGeneration, onChanged }: {
  records: ResponseRecord[] | null | undefined
  loadError: string | null
  confirmedGeneration: number
  onChanged: () => number
}) {
  const [filter, setFilter] = useState<string>('all')
  // A 409 means the stored action moved (for example a response halt cancelled it). The row reloads
  // into its durable state, which removes its controls, so the server's explanation is kept here
  // through that reload. It belongs to one record: a later action on that record that succeeds
  // clears it, and a conflict on another record replaces it.
  const [conflict, setConflict] = useState<{ recordId: string; message: string } | null>(null)
  // A decision or reversal moves the stored action, and a 409 means something else already moved it.
  // Either way the row on screen is stale, so its controls stay hidden until a read that started
  // after the change completes. A pending or failed read keeps them hidden; Refresh responses retries.
  const [awaitingRead, setAwaitingRead] = useState<Record<string, number>>({})
  const reread = (recordId: string) => {
    const generation = onChanged()
    setAwaitingRead((current) => ({ ...current, [recordId]: generation }))
  }
  const stale = (recordId: string) => (awaitingRead[recordId] ?? 0) > confirmedGeneration
  const onConflict = (recordId: string, message: string) => { setConflict({ recordId, message }); reread(recordId) }
  const onSucceeded = (recordId: string) => {
    setConflict((current) => (current?.recordId === recordId ? null : current))
    reread(recordId)
  }
  const states = useMemo(() => ['all', 'pending', 'applied', 'reverted', 'cancelled', 'violation'], [])
  const visible = (records ?? []).filter((r) => filter === 'all' || r.state === filter)

  return (
    <Card
      title="Response actions"
      actions={
        <div className="flex flex-wrap gap-1" role="group" aria-label="Filter by state">
          {states.map((s) => (
            <button key={s} type="button" aria-pressed={filter === s} onClick={() => setFilter(s)}
              className={cn('rounded-md px-2.5 py-1 text-xs font-semibold capitalize transition-colors',
                filter === s ? 'bg-secondary text-primary ring-1 ring-inset ring-border' : 'text-tertiary hover:bg-secondary')}>
              {s}
            </button>
          ))}
        </div>
      }
      bodyClass="p-0"
    >
      {loadError && <div className="p-4"><ErrorState message={loadError} /></div>}
      {conflict && <p role="alert" className="border-b border-secondary px-4 py-3 text-sm text-error-primary">{conflict.message}</p>}
      {records === undefined && <div className="p-6"><Spinner label="Loading responses…" /></div>}
      {records && visible.length === 0 && !loadError && (
        <div className="p-6"><EmptyState icon={ShieldTick} title="No response actions" hint="Plan and apply one above." /></div>
      )}
      {records && visible.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[56rem] text-left text-sm">
            <thead className="border-b border-secondary text-[11px] font-semibold uppercase tracking-wider text-tertiary">
              <tr>
                <th className="px-4 py-2.5">Action</th>
                <th className="px-3 py-2.5">Target</th>
                <th className="px-3 py-2.5">State</th>
                <th className="px-3 py-2.5">Verification</th>
                <th className="px-3 py-2.5">Approver</th>
                <th className="px-3 py-2.5">Evidence</th>
                <th className="px-4 py-2.5 text-right">&nbsp;</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-secondary">
              {visible.map((r) => (
                <tr key={r.id} className="hover:bg-secondary/40">
                  <td className="px-4 py-2.5 font-medium text-primary">{r.kind.replaceAll('_', ' ')}</td>
                  <td className="px-3 py-2.5 font-mono text-xs text-tertiary"><div title={r.target}>{r.target}</div><div>Scope: {r.targetKind || 'unavailable'}</div>{r.fingerprint?.process_asset_id && <div>Asset: {r.fingerprint.process_asset_id}</div>}</td>
                  <td className={cn('px-3 py-2.5 text-xs font-semibold capitalize', STATE_TONE[r.state] ?? 'text-tertiary')}>{r.state}{r.reversalRequestedBy && <div>Reversal requested by {r.reversalRequestedBy}</div>}<div>{r.reversalRequestedBy ? 'Reversal approval' : 'Approval'}: {r.approvalState || 'unavailable'}</div></td>
                  <td className="px-3 py-2.5 text-xs text-tertiary">{r.verification || (r.state === 'applied' ? 'Not yet verified' : '—')}</td>
                  <td className="px-3 py-2.5 text-xs text-tertiary">{r.approver || '—'}{r.submittedBy && <div>Submitted by {r.submittedBy}</div>}</td>
                  <td className="px-3 py-2.5 font-mono text-xs text-tertiary" title={r.evidenceId}>{r.evidenceId || '—'}</td>
                  <td className="px-4 py-2.5 text-right">
                    {stale(r.id) ? (
                      <p className="text-xs text-tertiary">
                        {loadError ? 'Current state could not be read. Refresh responses to act on this action.' : 'Confirming the current state…'}
                      </p>
                    ) : (
                      <>
                        {r.approvalState === 'pending' && (r.state === 'pending' && !r.reversalRequestedBy || r.state === 'applied' && r.reversalRequestedBy) && <DecisionControls record={r} onDone={() => onSucceeded(r.id)} onConflict={(message) => onConflict(r.id, message)} />}
                        {r.state === 'applied' && !r.reversalRequestedBy && <RevertButton record={r} onDone={() => onSucceeded(r.id)} onConflict={(message) => onConflict(r.id, message)} />}
                      </>
                    )}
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

function RevertButton({ record, onDone, onConflict }: { record: ResponseRecord; onDone: () => void; onConflict: (message: string) => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const fingerprint = record.fingerprint
  const validBinding = Boolean(record.targetKind && fingerprint && (
    record.kind === 'stop_process' ? record.targetKind === 'process' && fingerprint.kind === 'process' && fingerprint.process_asset_id && fingerprint.process_entity_id === record.target && /^pe_[0-9a-f]{32}$/.test(record.target)
      : record.kind === 'isolate_host' ? fingerprint.kind === 'host' && fingerprint.host_id === record.target && Number.isSafeInteger(fingerprint.netpol_generation) && (fingerprint.netpol_generation ?? 0) > 0
        : record.kind === 'quarantine_file' && fingerprint.kind === 'file' && fingerprint.file_path === record.target &&
          (Boolean(fingerprint.file_hash) || (Number.isSafeInteger(fingerprint.file_device) && (fingerprint.file_device ?? 0) > 0 && Number.isSafeInteger(fingerprint.file_inode) && (fingerprint.file_inode ?? 0) > 0)) &&
          (fingerprint.file_device === undefined || Number.isSafeInteger(fingerprint.file_device)) && (fingerprint.file_inode === undefined || Number.isSafeInteger(fingerprint.file_inode))
  ))
  const revert = async () => {
    if (!validBinding || !fingerprint || !record.targetKind || busy) return
    if (!window.confirm(`Revert ${record.kind} on ${record.target}? The reversal is itself an audited, approved action.`)) return
    setBusy(true); setError(null)
    try {
      await api.revertResponse(record.id, { target: record.target, target_kind: record.targetKind, fingerprint })
      onDone()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) { onConflict(e.message); return }
      setError(e instanceof Error ? e.message : 'Revert failed')
    } finally { setBusy(false) }
  }
  return (
    <div><Button variant="secondary" onClick={revert} loading={busy} disabled={!validBinding} className="text-xs">
      <RefreshCw01 className="size-3.5" /> Revert
    </Button>{!validBinding && <p className="text-xs text-error-primary">Target binding unavailable; cannot revert.</p>}{error && <p role="alert" className="text-xs text-error-primary">{error}</p>}</div>
  )
}

function DecisionControls({ record, onDone, onConflict }: { record: ResponseRecord; onDone: () => void; onConflict: (message: string) => void }) {
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  async function decide(approve: boolean) {
    if (busy) return
    setBusy(true); setError(null)
    try {
      await api.decideResponse(record.id, { approve, reason: reason.trim() })
      onDone()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) { onConflict(e.message); return }
      setError(e instanceof Error ? e.message : 'Decision failed')
    } finally { setBusy(false) }
  }
  return <div className="space-y-1"><Input aria-label={`Decision reason for ${record.id}`} placeholder="Decision reason" value={reason} onChange={(e) => setReason(e.target.value)} disabled={busy} /><div className="flex gap-1"><Button variant="secondary" disabled={busy} onClick={() => decide(true)}>Approve</Button><Button variant="secondary" disabled={busy} onClick={() => decide(false)}>Deny</Button></div>{error && <p role="alert" className="text-xs text-error-primary">{error}</p>}</div>
}

export default ResponseOps
