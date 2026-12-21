import { ChevronRight, HelpCircle, Shield01, ShieldTick } from '@untitledui/icons'
import { useState } from 'react'
import { useOptionalAuth } from '../../../auth/AuthContext'
import { Tooltip, TooltipTrigger } from '../../../components/base/tooltip/tooltip'
import { Button, cn } from '../../../components/ui'
import { ApiError, api } from '../../../lib/api'
import { canTriage } from '../../../lib/roles'
import type { Finding, Vulnerability } from '../../../lib/types'
import { ConfidenceBadge, DetectedBy, shortPkg } from '../VulnsTab'
import { AssigneeControl, CommentsPanel, RetestPanel } from './FindingCollab'
import { EVIDENCE_BAR, ExplainJudgments } from './FindingJudgments'
import { FindingOwnership } from '../../Ownership/OwnershipPanel'
import { TicketsPanel } from './TicketsPanel'

export function frameworkShort(framework: string): string {
  switch (framework) {
    case 'OWASP-2021':
      return 'OWASP'
    case 'PCI-DSS-4.0':
      return 'PCI DSS'
    case 'ISO-27001-2022':
      return 'ISO 27001'
    default:
      return framework
  }
}

export function ComplianceChips({ controls }: { controls: Finding['complianceControls'] }) {
  if (!controls || controls.length === 0) return null
  return (
    <div className="flex flex-wrap items-center gap-1.5" role="list" aria-label="Controls impacted by this finding">
      <Shield01 aria-hidden className="size-3.5 shrink-0 text-fg-tertiary" />
      <Tooltip title="Controls this finding maps to (bears on). A mapping marks the control as affected by this finding; it is not a pass, certification, or statement of full-framework compliance.">
        <TooltipTrigger aria-label="What Controls impacted means">
          <span className="text-[11px] font-bold uppercase tracking-wide text-secondary">Controls impacted</span>
        </TooltipTrigger>
      </Tooltip>
      {controls.map((c) => (
        <span
          key={`${c.framework}:${c.id}`}
          role="listitem"
          className="inline-flex items-center gap-1.5 rounded-md border border-secondary bg-primary px-2 py-0.5 text-xs text-secondary"
        >
          <span className="text-tertiary">{frameworkShort(c.framework)}</span>
          <span className="font-mono font-bold tabular-nums text-primary">{c.id}</span>
          <span className="text-tertiary">{c.title}</span>
        </span>
      ))}
    </div>
  )
}

export function DetailKV({ label, value, valueClass }: { label: string; value: string; valueClass?: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span className="text-[11px] font-bold uppercase tracking-wide text-tertiary">{label}:</span>
      <span className={cn('font-semibold text-primary', valueClass)}>{value}</span>
    </span>
  )
}

const sourceOriginLabel: Record<string, string> = {
  field: 'Authored field',
  resource: 'Resource declaration',
  patch: 'Inline patch entry',
  render: 'Kustomization',
}

export function FindingSourcePosition({ finding }: { finding: Finding }) {
  const source = finding.sourceLocation
  if (finding.kind !== 'misconfig' || !source) return null

  const label = source.origin && Object.hasOwn(sourceOriginLabel, source.origin) ? sourceOriginLabel[source.origin] : 'Source location'
  return (
    <div className="rounded-lg border border-secondary bg-primary p-3.5 text-xs">
      <DetailKV label={label} value={`${source.file}:${source.startLine}`} valueClass="font-mono" />
    </div>
  )
}

function EvidenceGate({
  finding,
  engagementId,
  onUpdated,
  onReload,
}: {
  finding: Finding
  engagementId: string
  onUpdated: (f: Finding) => void
  onReload: () => void
}) {
  const [open, setOpen] = useState(false)
  const [score, setScore] = useState(90)
  const [rationale, setRationale] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState('')
  const role = useOptionalAuth()?.currentUser?.role
  const mayVerify = role === 'admin' || role === 'reviewer'
  const proven = finding.evidenceScore >= EVIDENCE_BAR

  async function submit() {
    setBusy(true)
    setErr('')
    try {
      onUpdated(await api.verifyFinding(engagementId, finding.id, score, rationale.trim(), finding.version))
      setOpen(false)
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setErr('This finding changed: reloading latest state.')
        onReload()
      } else {
        setErr(e instanceof ApiError ? e.message : 'Verify failed')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="rounded-lg border border-secondary bg-primary p-3 shadow-2xs">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
        <span className="flex items-center gap-1.5">
          {proven ? (
            <ShieldTick className="size-4 text-success-primary" />
          ) : (
            <Shield01 className="size-4 text-warning-primary" />
          )}
          <span className={cn('font-semibold', proven ? 'text-success-primary' : 'text-warning-primary')}>
            {proven ? 'Verified (Reportable)' : 'Unproven (Not reportable)'}
          </span>
        </span>
        <DetailKV label="evidence" value={`${finding.evidenceScore}/${EVIDENCE_BAR}`} valueClass="font-mono font-bold tabular-nums" />
        {finding.proposedBy && <DetailKV label="proposed by" value={finding.proposedBy} />}
      </div>

      {!proven && mayVerify && (
        <div className="mt-2">
          {!open ? (
            <Button variant="secondary" onClick={() => setOpen(true)} className="px-2.5 py-1 text-xs">
              <ShieldTick className="size-3.5" /> Verify finding
            </Button>
          ) : (
            <div className="space-y-2">
              <p className="text-[11px] text-tertiary">
                Record an adversarial verdict. The verifier must be a different person than the proposer; the verdict is
                sealed into the evidence chain. A score ≥ {EVIDENCE_BAR} makes it promotable.
              </p>
              <label htmlFor="evidence-score-input" className="flex items-center gap-2 text-xs">
                <span className="text-secondary font-medium">Score</span>
                <input
                  id="evidence-score-input"
                  type="number"
                  min={0}
                  max={100}
                  value={score}
                  onChange={(e) => setScore(Math.max(0, Math.min(100, Number(e.target.value))))}
                  className="w-20 rounded-md border border-secondary bg-secondary px-2 py-1 font-mono tabular-nums text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-solid"
                />
              </label>
              <textarea
                value={rationale}
                onChange={(e) => setRationale(e.target.value)}
                placeholder="Rationale (how it was reproduced / refuted)"
                aria-label="Verdict rationale"
                rows={2}
                className="w-full rounded-md border border-secondary bg-secondary px-2.5 py-1.5 text-xs text-primary placeholder:text-quaternary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-solid"
              />
              {err && <p className="text-xs text-error-primary">{err}</p>}
              <div className="flex gap-2">
                <Button loading={busy} onClick={submit} className="px-2.5 py-1 text-xs">
                  Seal verdict
                </Button>
                <Button variant="ghost" onClick={() => setOpen(false)} className="px-2.5 py-1 text-xs">
                  Cancel
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export function FindingDetail({
  finding,
  vuln,
  engagementId,
  onUpdated,
  onReload,
}: {
  finding: Finding
  vuln: Vulnerability | undefined
  engagementId: string
  onUpdated: (f: Finding) => void
  onReload: () => void
}) {
  const readOnly = !canTriage(useOptionalAuth()?.currentUser?.role)
  return (
    <div className="grid min-w-0 grid-cols-1 items-start gap-4 wrap-anywhere lg:grid-cols-12">
      {/* Left Column (7 cols): Technical Analysis & Remediation Specs */}
      <div className="min-w-0 space-y-3.5 lg:col-span-7">
        <FindingSourcePosition finding={finding} />
        {/* Description & Remediation Section */}
        {finding.description && (
          <div className="rounded-lg border border-secondary bg-primary p-3.5 shadow-2xs">
            <div className="mb-1 text-xs font-bold uppercase tracking-wider text-secondary">
              Vulnerability Description &amp; Impact
            </div>
            <p className="whitespace-pre-line text-xs leading-relaxed text-secondary font-sans">
              {finding.description}
            </p>
          </div>
        )}

        {/* Advisory & Package Metrics Ribbon */}
        {vuln ? (
          <div className="rounded-lg border border-secondary bg-primary p-3.5 shadow-2xs space-y-3">
            <div className="text-xs font-bold uppercase tracking-wider text-secondary">
              Advisory &amp; Dependency Metrics
            </div>

            {/* 4-Stat Metric Strip */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div className="rounded-lg border border-secondary bg-secondary p-2.5">
                <span className="text-[10px] font-bold uppercase tracking-wider text-tertiary">CVSS Score</span>
                <div className="mt-0.5 font-mono text-base font-bold tabular-nums text-primary">
                  {vuln.cvssScore > 0 ? vuln.cvssScore.toFixed(1) : '0.0'}
                </div>
              </div>
              <div className="rounded-lg border border-secondary bg-secondary p-2.5">
                <span className="text-[10px] font-bold uppercase tracking-wider text-tertiary">EPSS Score</span>
                <div className="mt-0.5 font-mono text-base font-bold tabular-nums text-primary">
                  {vuln.epss > 0 ? `${(vuln.epss * 100).toFixed(1)}%` : '0.0%'}
                </div>
              </div>
              <div className="rounded-lg border border-secondary bg-secondary p-2.5">
                <span className="text-[10px] font-bold uppercase tracking-wider text-tertiary">Installed</span>
                <div className="mt-0.5 truncate font-mono text-xs font-bold text-primary" title={`${vuln.component}@${vuln.version}`}>
                  {vuln.component}@{vuln.version}
                </div>
              </div>
              <div className="rounded-lg border border-secondary bg-secondary p-2.5">
                <span className="text-[10px] font-bold uppercase tracking-wider text-tertiary">Fixed In</span>
                <div className="mt-0.5 flex items-center gap-1.5 font-mono text-xs font-bold">
                  {vuln.fixedVersion ? (
                    <span className="text-success-primary font-bold">{vuln.fixedVersion}</span>
                  ) : (
                    <span className="text-quaternary font-normal">None</span>
                  )}
                </div>
              </div>
            </div>

            {/* Detection & Path */}
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-secondary pt-2.5 text-xs">
              <span className="flex items-center gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wide text-tertiary">Detected By:</span>
                <DetectedBy sources={vuln.sources} />
              </span>
              <span className="flex items-center gap-2">
                <span className="text-[11px] font-bold uppercase tracking-wide text-tertiary">Confidence:</span>
                <ConfidenceBadge confidence={vuln.confidence} />
              </span>
            </div>

            {vuln.path.length > 1 && (
              <div className="border-t border-secondary pt-2.5 text-xs">
                <span className="text-[11px] font-bold uppercase tracking-wide text-tertiary">Dependency Path:</span>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-xs text-secondary">
                  {vuln.path.map((p, i) => (
                    <span key={i} className="flex items-center gap-1.5">
                      {i > 0 && <ChevronRight className="size-3 text-fg-quaternary" />}
                      <span className={i === vuln.path.length - 1 ? 'font-bold text-primary' : ''}>
                        {shortPkg(p)}
                      </span>
                    </span>
                  ))}
                </div>
              </div>
            )}

            {(vuln.introducers?.length ?? 0) > 1 && (
              <div className="border-t border-secondary pt-2.5 text-xs">
                <span className="flex items-center gap-1.5">
                  <span className="text-[11px] font-bold uppercase tracking-wide text-tertiary">Introduced By:</span>
                  <Tooltip title="Every direct dependency that pulls this transitive package in. Bump all of them to remove the vulnerability.">
                    <TooltipTrigger aria-label="What Introduced By means">
                      <HelpCircle className="size-3.5 text-fg-quaternary" />
                    </TooltipTrigger>
                  </Tooltip>
                </span>
                <div className="mt-1 flex flex-wrap items-center gap-1.5">
                  {vuln.introducers!.map((p, i) => (
                    <span key={i} className="rounded bg-secondary px-1.5 py-0.5 font-mono text-xs text-secondary">
                      {shortPkg(p)}
                    </span>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="rounded-lg border border-secondary bg-primary p-3 text-xs text-tertiary">
            {finding.dedupKey.startsWith('license:')
              ? 'License-policy finding: Review module licensing compliance below.'
              : 'No matching scanner advisory detail found for this finding.'}
          </div>
        )}

        {/* Compliance Controls */}
        <ComplianceChips controls={finding.complianceControls} />

        {/* Evidence Gate for Exploitation findings */}
        {finding.kind === 'exploitation' && (
          <EvidenceGate
            finding={finding}
            engagementId={engagementId}
            onUpdated={onUpdated}
            onReload={onReload}
          />
        )}

        {/* Explain Judgments / AI Analysis */}
        <ExplainJudgments engagementId={engagementId} findingId={finding.id} />
      </div>

      {/* Right Column (5 cols): Collaboration, Assignment & Retests */}
      <div className="min-w-0 space-y-3.5 lg:col-span-5">
        <FindingOwnership engagement={engagementId} finding={finding.id} version={finding.version} onChanged={onReload} />
        {/* Assignment & Status Box */}
        <div className="rounded-lg border border-secondary bg-primary p-3.5 shadow-2xs space-y-3">
          <div className="text-xs font-bold uppercase tracking-wider text-secondary">
            Triage &amp; Assignment
          </div>
          {readOnly
            ? <DetailKV label="Assignee" value={finding.assignee || finding.assigneeUserId || 'Unassigned'} />
            : <AssigneeControl finding={finding} engagementId={engagementId} onUpdated={onUpdated} onReload={onReload} />}
        </div>

        {/* Retests History & Form */}
        <div className="rounded-lg border border-secondary bg-primary p-3.5 shadow-2xs space-y-3">
          <RetestPanel finding={finding} engagementId={engagementId} onUpdated={onUpdated} readOnly={readOnly} />
        </div>

        {/* Comments Thread */}
        <div className="rounded-lg border border-secondary bg-primary p-3.5 shadow-2xs space-y-3">
          <CommentsPanel engagementId={engagementId} findingId={finding.id} readOnly={readOnly} />
        </div>
      </div>
      <div className="min-w-0 lg:col-span-12">
        <TicketsPanel engagementId={engagementId} findingId={finding.id} findingTitle={finding.title} />
      </div>
    </div>
  )
}
