import { useEffect, useState } from 'react'
import { ClockRewind, Play, ShieldZap, Target04 } from '@untitledui/icons'
import { Button, Card, EmptyState, ErrorState, Field, InfoNote, Input, Pill, Select, Spinner, cn } from '../../components/ui'
import { useToast } from '../../components/synapse/Toast'
import { useFetch } from '../../hooks'
import { ApiError, api } from '../../lib/api'
import { catalogOperationHint, catalogOperationOffered, historyVisible, useCapabilityCatalog } from '../../lib/capabilities'
import type { DastProposal, DastScanInput, DastScanResult, RuntimeVerifyInput, RuntimeVerifyOutcome } from '../../lib/api'
import { latestStoredDastOutcome, phaseLabel, scanCompletion, storedPhaseStatuses, type DastPhaseStatuses, type StoredDastOutcome, type StoredDastView } from '../../lib/dastStoredOutcome'
import type { EvidenceLedger, Judgment } from '../../lib/types'

// Judgment capabilities whose exploitability claim a live probe can confirm or refute.
const PROBEABLE = new Set(['sast', 'dast', 'reachability'])

function decisionTone(state: string): string {
  switch (state) {
    case 'approved':
      return 'bg-success-primary/10 text-success-primary ring-1 ring-inset ring-success-primary/25'
    case 'denied':
    case 'timeout':
      return 'bg-error-primary/10 text-error-primary ring-1 ring-inset ring-error-primary/25'
    case 'consumed':
      return 'bg-brand-primary/10 text-brand-secondary ring-1 ring-inset ring-brand/25'
    default:
      return 'bg-warning-primary/10 text-warning-primary ring-1 ring-inset ring-warning-primary/25'
  }
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="flex flex-col">
      <span className="text-lg font-semibold tabular-nums text-primary">{value.toLocaleString()}</span>
      <span className="text-[11px] uppercase tracking-wide text-quaternary">{label}</span>
    </div>
  )
}

// Both badges sit on their own translucent fill over the card. `text-success-primary` is green-600
// and reads at about 3.2:1 there in light mode, so Complete uses the green-700 utility text, the
// same pair the shared success badge uses.
const INCOMPLETE_TONE = 'bg-warning-primary/10 text-warning-primary ring-1 ring-inset ring-warning-primary/25'
const COMPLETE_TONE = 'bg-success-primary/10 text-utility-green-700 ring-1 ring-inset ring-success-primary/25'

function ScanPhases({ label, phases }: { label: string; phases: DastPhaseStatuses }) {
  return (
    <ul aria-label={label} className="space-y-2">
      {(['passive', 'active'] as const).map((phase) => {
        const status = phases[phase]
        return (
          <li key={phase} className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium text-primary">{phaseLabel(phase)}</span>
            <Pill className={status.state === 'complete' && !status.noCheckRequests ? COMPLETE_TONE : status.state === 'incomplete' ? INCOMPLETE_TONE : undefined}>{status.state === 'not_requested' ? 'not requested' : status.state}</Pill>
            {status.noCheckRequests && <span className="text-sm text-secondary">No check request was sent</span>}
            {status.state === 'incomplete' && <span className="text-sm text-secondary">Reason: {status.reason || 'no reason was recorded'}</span>}
          </li>
        )
      })}
    </ul>
  )
}

function StoredPhaseDetails({ outcome }: { outcome: StoredDastOutcome }) {
  const { accounting } = outcome
  return (
    <div className="space-y-2 border-t border-secondary pt-2">
      <p className="text-xs text-tertiary">{phaseLabel(outcome.phase)} {outcome.sealedAt && `sealed ${new Date(outcome.sealedAt).toLocaleString()}`}</p>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        {outcome.requests !== null && <Stat label="Requests" value={outcome.requests} />}
        {accounting && <Stat label="Preparation requests" value={accounting.preparationRequests} />}
        {accounting && <Stat label="Check requests" value={accounting.checkRequests} />}
        {outcome.insertionPoints !== null && <Stat label="Insertion points" value={outcome.insertionPoints} />}
        {outcome.skipped !== null && <Stat label="Skipped" value={outcome.skipped} />}
        {outcome.proofs !== null && <Stat label="Proofs" value={outcome.proofs} />}
        {outcome.confirmed !== null && <Stat label="Confirmed" value={outcome.confirmed} />}
      </div>
      {outcome.phase === 'active' && (
        <p className="text-sm text-secondary">
          {accounting ? (
            <>
              Insertion points: {accounting.pointsChecked} checked, {accounting.pointsNotApplicable} not applicable, {accounting.pointsAlreadyConfirmed} already confirmed, {accounting.pointsNotReached} not reached.
              {accounting.checkRequests === 0 && ' Any recorded request is shared preparation, not a completed check.'}
              {accounting.checkRequests === 0 && !!outcome.insertionPoints && accounting.pointsNotApplicable === outcome.insertionPoints && ' No selected check applied to any insertion point found.'}
            </>
          ) : (
            'This record has no usable split between preparation and check requests, so its check activity is unknown.'
          )}
        </p>
      )}
      <p className="font-mono text-[11px] text-quaternary" title={outcome.hash}>evidence {outcome.evidenceId}</p>
    </div>
  )
}

// No ledger yet answers 404, which is an honest "nothing stored", not a failed read.
async function readLedger(engagementId: string): Promise<EvidenceLedger> {
  try {
    return await api.evidenceLedger(engagementId)
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return { items: [], intact: true, head: '', verified: 0 }
    throw e
  }
}

/**
 * The latest scan outcome stored in the engagement's sealed evidence. It reads history only: it
 * shows for every role that can view the engagement and whether or not this deployment can start
 * a new scan, and it never starts work.
 */
function StoredScanOutcome({ view, loading, error }: { view: StoredDastView | null; loading: boolean; error: string | null }) {
  let body
  if (error) {
    body = <ErrorState message={`Could not read the stored scan outcome: ${error}`} />
  } else if (loading || view === null) {
    body = <Spinner label="Loading the stored scan outcome…" className="py-6" />
  } else if (view.state === 'empty') {
    body = <EmptyState icon={ClockRewind} title="No local scan outcome is stored for this engagement" hint="A scan run on this instance appears here once its outcome is sealed into the evidence chain." />
  } else if (view.state === 'imported') {
    const n = view.importedSummaries
    body = (
      <div data-testid="stored-scan-imported">
        <EmptyState
          icon={ClockRewind}
          title="No local scan outcome is stored for this engagement"
          hint={`The verified evidence holds ${n} imported scan ${n === 1 ? 'summary' : 'summaries'} from another instance. Imported summaries stay in the evidence chain and are not shown here as a local outcome.`}
        />
      </div>
    )
  } else if (view.state === 'unverified') {
    body = <ErrorState message={`The stored scan outcome is not shown because the evidence chain is not verified: ${view.reason}`} />
  } else if (view.state === 'unreadable') {
    body = <ErrorState message={`The latest stored scan record (${view.evidenceId}) could not be read, so its status is unknown.`} />
  } else {
    body = (
      <div className="space-y-3" data-testid="stored-scan-outcome">
        <ScanPhases label="Stored scan phases" phases={storedPhaseStatuses(view.outcome, view.linkedPassive)} />
        {view.linkedPassive && <StoredPhaseDetails outcome={view.linkedPassive} />}
        <StoredPhaseDetails outcome={view.outcome} />
      </div>
    )
  }
  return (
    <Card
      title="Latest local scan outcome"
      titleClassName="flex items-center gap-2"
      actions={
        <InfoNote label="Where this comes from">
          The most recent scan outcome sealed on this instance into the engagement's hash-chained
          evidence. It is read from the stored record, so it stays visible after the session ends and
          when new scans cannot be started. Scan summaries that arrived in an imported engagement
          bundle are another instance's history: they stay in the evidence chain and are counted
          here, but never shown as a local outcome.
        </InfoNote>
      }
    >
      {body}
    </Card>
  )
}

/** Propose, approve, and run a live runtime-verification probe against a specific judgment's claim. */
function RuntimeVerifyCard({ engagementId, canOperate, canReview, offered, unavailableHint }: { engagementId: string; canOperate: boolean; canReview: boolean; offered: boolean; unavailableHint: string }) {
  const { data: judgments } = useFetch<Judgment[]>(() => api.judgments(engagementId), { deps: [engagementId] })
  const probeable = (judgments ?? []).filter((j) => PROBEABLE.has(j.capability))
  const { notify } = useToast()

  const [judgmentId, setJudgmentId] = useState('')
  const [input, setInput] = useState<RuntimeVerifyInput>({ url: '', method: 'GET', expectedStatus: 200, expectedBodyContains: '', scoreIfConfirmed: 90, scoreIfRefuted: 10, version: 0, rationale: '' })
  const [proposal, setProposal] = useState<DastProposal | null>(null)
  const [outcome, setOutcome] = useState<RuntimeVerifyOutcome | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [reason, setReason] = useState('')

  const pendingRun = outcome?.durable && (outcome.run?.status === 'queued' || outcome.run?.status === 'running') ? outcome.run.id : ''
  useEffect(() => {
    if (!pendingRun) return
    let active = true
    let timer: ReturnType<typeof setTimeout> | undefined
    async function poll() {
      try {
        const next = await api.getDastRun(engagementId, pendingRun)
        if (!active) return
        if (next.id !== pendingRun) throw new Error('Run status did not match the requested run')
        setOutcome((current) => current?.durable && current.run?.id === next.id ? { ...current, run: next } : current)
        setErr('')
        if (next.status !== 'queued' && next.status !== 'running') return
      } catch (e) {
        if (!active) return
        setErr(e instanceof Error ? e.message : 'Could not read the probe status')
      }
      timer = setTimeout(poll, 1500)
    }
    void poll()
    return () => { active = false; clearTimeout(timer) }
  }, [engagementId, pendingRun])

  const selected = probeable.find((j) => j.id === judgmentId) ?? null

  function patch(p: Partial<RuntimeVerifyInput>) {
    setInput((cur) => ({ ...cur, ...p }))
  }

  async function propose() {
    if (!selected) return
    setBusy(true)
    setErr('')
    setOutcome(null)
    try {
      const p = await api.proposeRuntimeVerification(engagementId, selected.id, { ...input, version: selected.version })
      setProposal(p)
      notify('Runtime verification proposed.', 'success')
    } catch (e) {
      const m = e instanceof Error ? e.message : 'Could not propose the probe'
      setErr(m); notify(m, 'error')
    } finally {
      setBusy(false)
    }
  }

  async function decide(approve: boolean) {
    if (!proposal) return
    setBusy(true); setErr('')
    try {
      const d = await api.decideDastApproval(engagementId, proposal.actionId, approve, reason.trim())
      setProposal({ ...proposal, decisionState: d.state, decidedBy: d.decidedBy, decisionReason: d.reason })
      setReason('')
    } catch (e) {
      const m = e instanceof Error ? e.message : 'Could not record the decision'
      setErr(m); notify(m, 'error')
    } finally {
      setBusy(false)
    }
  }

  async function run() {
    if (!proposal || !selected) return
    setBusy(true); setErr('')
    try {
      const o = await api.runRuntimeVerification(engagementId, selected.id, proposal.actionId, { ...input, version: selected.version })
      setOutcome(o)
      notify('Runtime verification ran.', 'success')
    } catch (e) {
      const m = e instanceof Error ? e.message : 'The probe failed to run'
      setErr(m); notify(m, 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card
      title="Runtime verification"
      titleClassName="flex items-center gap-2"
      actions={
        <InfoNote label="What is this">
          A live HTTP probe that confirms or refutes a specific judgment's exploitability claim. It is
          proposed against the judgment, approved under separation of duties, then run; the verdict adjusts
          the judgment's score.
        </InfoNote>
      }
    >
      {probeable.length === 0 ? (
        <p className="text-sm text-tertiary">No probeable judgments (SAST, DAST, or reachability) are available for this engagement yet.</p>
      ) : (
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <Field label="Judgment">
              <Select ariaLabel="Judgment to verify" value={judgmentId} onValueChange={setJudgmentId} placeholder="select a judgment" options={probeable.map((j) => ({ value: j.id, label: j.presentedState === 'unsupported' ? `${j.capability} · ${j.id.slice(0, 8)} · unsupported` : `${j.capability} · ${j.id.slice(0, 8)}` }))} />
            </Field>
            <Field label="Probe URL">
              <Input value={input.url} onChange={(e) => patch({ url: e.target.value })} placeholder="https://target/path" className="font-mono" aria-label="Probe URL" />
            </Field>
            <Field label="Method">
              <Select ariaLabel="Probe method" value={input.method} onValueChange={(v) => patch({ method: v })} options={[{ value: 'GET', label: 'GET' }, { value: 'HEAD', label: 'HEAD' }]} />
            </Field>
            <Field label="Expected status">
              <Input type="number" value={input.expectedStatus} onChange={(e) => patch({ expectedStatus: Number(e.target.value) || 0 })} aria-label="Expected status" />
            </Field>
            <Field label="Body contains (optional)">
              <Input value={input.expectedBodyContains} onChange={(e) => patch({ expectedBodyContains: e.target.value })} className="font-mono" aria-label="Expected body contains" />
            </Field>
          </div>
          <div className="flex items-center gap-3">
            <Button variant="primary" loading={busy} disabled={busy || !offered || !!pendingRun || !canOperate || !selected || !input.url.trim()} onClick={propose}>
              <Target04 className="size-4" /> Propose probe
            </Button>
            {!offered && <span className="text-xs text-tertiary">{unavailableHint}</span>}
            {offered && !canOperate && <span className="text-xs text-tertiary">Proposing a probe needs the operator role.</span>}
          </div>

          {proposal && (
            <div className="space-y-2 rounded-lg border border-secondary bg-secondary/30 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className={cn('inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium capitalize', decisionTone(proposal.decisionState))}>{proposal.decisionState}</span>
                <span className="font-mono text-[11px] text-quaternary">approval {proposal.actionId}</span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {proposal.decisionState === 'pending' && canReview && offered && (
                  <>
                    <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="decision reason" className="w-48" aria-label="Probe decision reason" />
                    <Button variant="primary" loading={busy} disabled={busy} onClick={() => decide(true)}>Approve</Button>
                    <Button variant="secondary" loading={busy} disabled={busy} onClick={() => decide(false)}>Deny</Button>
                  </>
                )}
                {proposal.decisionState === 'pending' && !canReview && <span className="text-xs text-tertiary">Awaiting a reviewer's decision.</span>}
                {(proposal.decisionState === 'approved' || proposal.decisionState === 'consumed') && canOperate && offered && (
                  <Button variant="primary" loading={busy} disabled={busy || !!outcome?.durable} onClick={run}><Play className="size-4" /> Run probe</Button>
                )}
              </div>
            </div>
          )}

          {outcome && (
            <div aria-live="polite" className="flex flex-wrap items-center gap-3 rounded-lg border border-secondary p-3 text-sm">
              {outcome.durable && outcome.run ? (
                <>
                  <Pill className="capitalize">{outcome.run.status}</Pill>
                  {outcome.run.verdict && <span className="text-tertiary">verdict {outcome.run.verdict}</span>}
                  {outcome.run.httpStatus > 0 && <span className="text-tertiary">HTTP {outcome.run.httpStatus}</span>}
                  {outcome.run.errorCode && <span className="text-error-primary">{outcome.run.errorCode}</span>}
                  {outcome.run.outcome && (
                    <span className="wrap-anywhere text-secondary">
                      Outcome {outcome.run.outcome.state}
                      {outcome.run.outcome.reason?.trim() && ` (${outcome.run.outcome.reason})`}
                    </span>
                  )}
                  {outcome.run.evidenceId && <span className="font-mono text-[11px] text-quaternary">evidence {outcome.run.evidenceId}</span>}
                  <span className="ml-auto font-mono text-[11px] text-quaternary">run {outcome.run.id}</span>
                </>
              ) : (
                <>
                  <Pill className={outcome.proof === 'runtime_confirmed' ? 'bg-success-primary/10 text-success-primary ring-1 ring-inset ring-success-primary/25' : outcome.proof === 'runtime_refuted' ? 'bg-error-primary/10 text-error-primary ring-1 ring-inset ring-error-primary/25' : ''}>{outcome.proof || 'no proof'}</Pill>
                  {outcome.status > 0 && <span className="text-tertiary">HTTP {outcome.status}</span>}
                  {outcome.evidenceId && <span className="ml-auto font-mono text-[11px] text-quaternary">evidence {outcome.evidenceId}</span>}
                </>
              )}
            </div>
          )}
          {err && <ErrorState message={err} />}
        </div>
      )}
    </Card>
  )
}

export function DASTTab({ engagementId }: { engagementId: string }) {
  const { data: me } = useFetch(() => api.me(), { deps: [] })
  const canOperate = me?.role === 'admin' || me?.role === 'consultant' || me?.role === 'member'
  const canReview = me?.role === 'admin' || me?.role === 'reviewer'
  const { notify } = useToast()
  // Recorded outcomes stay readable when new work is unavailable; only the actions follow the
  // routes this server registered (GET /api/v1/capabilities, `dast` operations). The actions stay
  // disabled until that read settles, so none is enabled and then withdrawn when it answers.
  const catalog = useCapabilityCatalog()
  const scanOffered = catalogOperationOffered(catalog, 'dast', 'execution')
  const scanHint = catalogOperationHint(catalog, 'dast', 'execution', 'Starting a DAST scan')
  const verifyOffered = catalogOperationOffered(catalog, 'dast', 'verification')
  const verifyHint = catalogOperationHint(catalog, 'dast', 'verification', 'Runtime verification')
  const stored = useFetch(async () => latestStoredDastOutcome(await readLedger(engagementId)), { deps: [engagementId] })

  const [input, setInput] = useState<DastScanInput>({ target: '', maxPages: 50, maxRequests: 200, ratePerSec: 2, wallClock: '30s' })
  const [proposal, setProposal] = useState<DastProposal | null>(null)
  const [result, setResult] = useState<DastScanResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const [reason, setReason] = useState('')

  function patch(p: Partial<DastScanInput>) {
    setInput((cur) => ({ ...cur, ...p }))
  }

  async function propose() {
    setBusy(true)
    setErr('')
    setResult(null)
    try {
      const p = await api.proposeDastScan(engagementId, input)
      setProposal(p)
      notify('Scan proposed. It needs an approval before it runs.', 'success')
    } catch (e) {
      const m = e instanceof Error ? e.message : 'Could not propose the scan'
      setErr(m)
      notify(m, 'error')
    } finally {
      setBusy(false)
    }
  }

  async function decide(approve: boolean) {
    if (!proposal) return
    setBusy(true)
    setErr('')
    try {
      const d = await api.decideDastApproval(engagementId, proposal.actionId, approve, reason.trim())
      setProposal({ ...proposal, decisionState: d.state, decidedBy: d.decidedBy, decisionReason: d.reason })
      setReason('')
      notify(approve ? 'Scan approved.' : 'Scan denied.', 'success')
    } catch (e) {
      const m = e instanceof Error ? e.message : 'Could not record the decision'
      setErr(m)
      notify(m, 'error')
    } finally {
      setBusy(false)
    }
  }

  async function run() {
    if (!proposal) return
    setBusy(true)
    setErr('')
    try {
      const r = await api.runDastScan(engagementId, proposal.actionId, input)
      setResult(r)
      stored.refetch()
      const complete = Object.values(r.phases).every((phase) => phase.state === 'complete' || phase.state === 'not_requested')
      notify(scanCompletion(r.phases), complete && !r.phases.active.noCheckRequests ? 'success' : 'info')
    } catch (e) {
      const m = e instanceof Error ? e.message : 'The scan failed to run'
      setErr(m)
      notify(m, 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-4">
      {historyVisible(catalog.index, 'dast') && <StoredScanOutcome view={stored.data} loading={stored.loading} error={stored.error} />}
      <Card
        title="Authenticated DAST scan"
        titleClassName="flex items-center gap-2"
        actions={
          <InfoNote label="How this works">
            A crawl-and-probe scan of a running target. Every scan is proposed first with an egress preview,
            approved by a reviewer under separation of duties, and only then run. Credentials are referenced
            from the vault, never entered here.
          </InfoNote>
        }
      >
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Target URL">
            <Input value={input.target} onChange={(e) => patch({ target: e.target.value })} placeholder="https://staging.example.internal" className="font-mono" aria-label="DAST target URL" />
          </Field>
          <Field label="Max pages">
            <Input type="number" min={1} value={input.maxPages} onChange={(e) => patch({ maxPages: Number(e.target.value) || 1 })} aria-label="Max pages" />
          </Field>
          <Field label="Max requests">
            <Input type="number" min={1} value={input.maxRequests} onChange={(e) => patch({ maxRequests: Number(e.target.value) || 1 })} aria-label="Max requests" />
          </Field>
          <Field label="Rate (req/s)">
            <Input type="number" min={1} value={input.ratePerSec} onChange={(e) => patch({ ratePerSec: Number(e.target.value) || 1 })} aria-label="Rate per second" />
          </Field>
          <Field label="Wall clock">
            <Input value={input.wallClock} onChange={(e) => patch({ wallClock: e.target.value })} placeholder="30s" className="font-mono" aria-label="Wall clock" />
          </Field>
        </div>
        <div className="mt-3 flex items-center gap-3">
          <Button variant="primary" className="px-3 py-2" loading={busy} disabled={busy || !scanOffered || !canOperate || !input.target.trim()} onClick={propose}>
            <Target04 className="size-4" /> Propose scan
          </Button>
          {!scanOffered && <span className="text-xs text-tertiary">{scanHint}</span>}
          {scanOffered && !canOperate && <span className="text-xs text-tertiary">Proposing a scan needs the operator role.</span>}
        </div>
        {err && <div className="mt-3"><ErrorState message={err} /></div>}
      </Card>

      {proposal && (
        <Card title="Proposal" titleClassName="flex items-center gap-2">
          <div className="flex flex-wrap items-center gap-3">
            <span className={cn('inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium capitalize', decisionTone(proposal.decisionState))}>{proposal.decisionState}</span>
            {proposal.risk && <Pill className="capitalize">risk: {proposal.risk}</Pill>}
            {proposal.tool && <span className="font-mono text-xs text-tertiary">{proposal.tool}{proposal.action ? ` · ${proposal.action}` : ''}</span>}
          </div>
          {(proposal.targetValue || proposal.egressPreview) && (
            <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
              {proposal.targetValue && <div><dt className="text-[11px] uppercase tracking-wide text-quaternary">Target</dt><dd className="font-mono text-secondary">{proposal.targetKind ? `${proposal.targetKind}: ` : ''}{proposal.targetValue}</dd></div>}
              {proposal.egressPreview && <div><dt className="text-[11px] uppercase tracking-wide text-quaternary">Egress preview</dt><dd className="font-mono text-secondary">{proposal.egressPreview}</dd></div>}
            </dl>
          )}
          {proposal.rationale && <p className="mt-2 text-sm text-tertiary">{proposal.rationale}</p>}
          {proposal.decisionReason && <p className="mt-1 text-xs text-quaternary">decision: {proposal.decisionReason}{proposal.decidedBy ? ` · ${proposal.decidedBy}` : ''}</p>}

          <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-secondary pt-3">
            {proposal.decisionState === 'pending' && canReview && scanOffered && (
              <>
                <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="decision reason" className="w-56" aria-label="Decision reason" />
                <Button variant="primary" loading={busy} disabled={busy} onClick={() => decide(true)}>Approve</Button>
                <Button variant="secondary" loading={busy} disabled={busy} onClick={() => decide(false)}>Deny</Button>
              </>
            )}
            {proposal.decisionState === 'pending' && !canReview && <span className="text-xs text-tertiary">Awaiting a reviewer's decision (separation of duties).</span>}
            {(proposal.decisionState === 'approved' || proposal.decisionState === 'consumed') && canOperate && scanOffered && (
              <Button variant="primary" loading={busy} disabled={busy} onClick={run}><Play className="size-4" /> Run scan</Button>
            )}
          </div>
          <p className="mt-3 font-mono text-[11px] text-quaternary">approval {proposal.actionId}</p>
        </Card>
      )}

      {result && (
        <Card title="Scan result" titleClassName="flex items-center gap-2">
          <ScanPhases label="Scan result phases" phases={result.phases} />
          <div className="mt-3 flex flex-wrap items-center gap-x-6 gap-y-3">
            <Stat label="Requests" value={result.requestCount} />
            <Stat label="Coverage entries" value={result.coverageCount} />
            <Stat label="Proofs" value={result.proofs.length} />
          </div>
          {result.proofs.length > 0 && (
            <ul className="mt-3 divide-y divide-secondary">
              {result.proofs.map((p, i) => (
                <li key={`${p.checkId}-${i}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                  <ShieldZap className="size-4 shrink-0 text-brand-secondary" aria-hidden />
                  <span className="text-sm font-medium text-primary">{p.checkId}</span>
                  {p.normalizedEndpoint && <span className="font-mono text-xs text-tertiary">{p.normalizedEndpoint}</span>}
                  {p.hash && <span className="ml-auto font-mono text-[11px] text-quaternary" title={p.hash}>{p.hash.slice(0, 16)}…</span>}
                </li>
              ))}
            </ul>
          )}
          {result.digest && <p className="mt-3 font-mono text-[11px] text-quaternary" title={result.digest}>config {result.digest.slice(0, 16)}…</p>}
        </Card>
      )}

      <RuntimeVerifyCard key={engagementId} engagementId={engagementId} canOperate={canOperate} canReview={canReview} offered={verifyOffered} unavailableHint={verifyHint} />
    </div>
  )
}

export default DASTTab
