import { useState, useEffect } from 'react'
import { AlertTriangle, Plus, Save01, Trash01 } from '@untitledui/icons'
import { Button, Card, ErrorState, Field, Input, Pill, Select, Spinner, cn } from '../../components/ui'
import { Checkbox } from '../../components/base/checkbox/checkbox'
import { ConfirmDialog } from '../../components/synapse/ConfirmDialog'
import { useToast } from '../../components/synapse/Toast'
import { useFetch } from '../../hooks'
import { api, ApiError } from '../../lib/api'
import type { EngagementExternalNotifications, NotificationEngagementSetting } from '../../lib/api'
import { kindLabel } from '../../lib/format'
import { EDIT_SCOPE_KINDS, PROCESS_SCOPE_HINT } from '../../lib/scopeTargets'
import { AUTHORIZATION_WINDOW_TOLERANCE_NOTE } from '../../lib/authorizationWindow'
import { canManageIntegrations, isAdminRole } from '../../lib/roles'
import type { BusinessAsset, Engagement, ScopeTarget } from '../../lib/types'
import { StatusPill } from '../Engagements'

export function SettingsTab({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  return (
    <div className="space-y-4">
      <LifecycleCard eng={eng} onUpdated={onUpdated} />
      <ExternalNotificationCard key={eng.id} eng={eng} />
      <AssetAssignmentCard eng={eng} onUpdated={onUpdated} />
      <ScopeEditorCard eng={eng} onUpdated={onUpdated} />
      <WindowEditorCard eng={eng} onUpdated={onUpdated} />
      <RoeEditorCard eng={eng} onUpdated={onUpdated} />
      <OffensiveRoeCard eng={eng} onUpdated={onUpdated} />
      <LiveReconCard eng={eng} onUpdated={onUpdated} />
    </div>
  )
}

const EXTERNAL_NOTIFICATION_OPTIONS: {
  value: EngagementExternalNotifications
  label: string
}[] = [
  { value: 'none', label: 'None — keep this engagement inside Synapse' },
  { value: 'signal', label: 'Signal — event, severity, counts and link only' },
  { value: 'inherit', label: 'Inherit — use each destination’s data class' },
]

function externalNotificationRank(value: EngagementExternalNotifications): number {
  return EXTERNAL_NOTIFICATION_OPTIONS.findIndex((option) => option.value === value)
}

/** Controls how much information about this engagement may leave through notification channels. */
export function ExternalNotificationCard({ eng }: { eng: Engagement }) {
  const permissions = useFetch(() => api.me())
  const me = permissions.data
  const canManage = canManageIntegrations(me?.role)
  const canAdmin = isAdminRole(me?.role)
  const { data, loading, error, refetch } = useFetch(
    () => api.getNotificationEngagementSetting(eng.id),
    { enabled: canManage, deps: [eng.id] },
  )
  const [saved, setSaved] = useState<NotificationEngagementSetting | null>(null)
  const setting = saved ?? data
  const [draft, setDraft] = useState<EngagementExternalNotifications>()
  const selection = draft ?? setting?.external_notifications ?? 'inherit'
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)

  async function save() {
    if (!setting || saving) return
    setSaving(true)
    setSaveError(null)
    try {
      const updated = await api.updateNotificationEngagementSetting(eng.id, {
        external_notifications: selection,
        revision: setting.revision,
      })
      setSaved(updated)
      setDraft(undefined)
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setDraft(undefined)
        setSaved(null)
        setSaveError('This setting changed elsewhere. Review the latest limit before saving again.')
        refetch()
      } else {
        setSaveError(e instanceof Error ? e.message : 'Could not save external notification setting')
      }
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card title="External notifications">
      {permissions.loading ? (
        <Spinner label="Loading notification permissions…" />
      ) : permissions.error ? (
        <div className="space-y-3">
          <ErrorState message={permissions.error} />
          <Button variant="secondary" onClick={permissions.refetch}>Retry</Button>
        </div>
      ) : !canManage ? (
        <p className="text-sm text-tertiary">
          Tenant administrators and integration administrators can view and manage external
          notification limits for this engagement.
        </p>
      ) : loading ? (
        <Spinner label="Loading external notification setting…" />
      ) : error ? (
        <div className="space-y-3">
          <ErrorState message={error} />
          <Button variant="secondary" onClick={refetch}>
            Retry
          </Button>
        </div>
      ) : setting ? (
        <div className="@container max-w-2xl space-y-2">
          <div className="grid grid-cols-1 items-end gap-4 @2xl:grid-cols-[minmax(0,24rem)_auto] @2xl:justify-start">
            <Field
              label="External notification limit"
              htmlFor="engagement-external-notifications"
              hint={
                selection === 'none'
                  ? 'No external channel receives events about this engagement.'
                  : canAdmin
                    ? 'Raising the limit can disclose more event data to an external destination.'
                    : 'You can lower this limit. Raising it requires a tenant administrator.'
              }
            >
              <Select
                id="engagement-external-notifications"
                className="h-auto min-h-10 py-2 [&>span:first-child]:whitespace-normal"
                ariaDescribedBy="engagement-external-notifications-hint"
                value={selection}
                disabled={saving}
                onValueChange={(value) => {
                  setDraft(value as EngagementExternalNotifications)
                  setSaveError(null)
                }}
                options={EXTERNAL_NOTIFICATION_OPTIONS.filter(
                  (option) =>
                    canAdmin ||
                    externalNotificationRank(option.value) <=
                      externalNotificationRank(setting.external_notifications),
                )}
              />
            </Field>
            <Button
              className="min-h-10"
              loading={saving}
              disabled={saving || selection === setting.external_notifications}
              onClick={() => void save()}
            >
              Save notification limit
            </Button>
          </div>
          {saveError ? <ErrorState message={saveError} /> : saved && draft === undefined && (
            <p role="status" className="text-sm text-success-primary">Notification limit saved.</p>
          )}
        </div>
      ) : null}
    </Card>
  )
}

export function AssetAssignmentCard({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  const { data: assets } = useFetch(
    () => api.listBusinessAssets('limit=200').then((r) => r.items).catch(() => [] as BusinessAsset[]),
    { deps: [] },
  )
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  async function assign(assetId: string) {
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      await api.assignEngagementAsset(eng.id, assetId)
      const updated = await api.getEngagement(eng.id)
      if (updated) onUpdated(updated)
      setSaved(true)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to assign Asset')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card title="Asset assignment">
      <div className="flex flex-wrap items-center gap-3">
        <label className="text-sm text-tertiary" htmlFor="engagement-asset">Link to a business asset</label>
        <Select
          id="engagement-asset"
          placeholder="Unassigned"
          value={eng.businessAssetId || ''}
          onValueChange={assign}
          disabled={saving}
          size="sm"
          className="w-72 max-w-full"
          options={[
            { value: '', label: 'Unassigned' },
            ...(assets ?? []).map((a) => ({ value: a.id, label: `${a.name} (${a.key})` })),
          ]}
        />
        {saved && !error && <span className="text-xs text-accent">Updated.</span>}
        {error && <span className="text-xs text-critical">{error}</span>}
      </div>
    </Card>
  )
}

export function LiveReconCard({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  async function toggle() {
    setBusy(true)
    setErr(null)
    try {
      onUpdated(await api.setLiveRecon(eng.id, !eng.liveReconEnabled))
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Update failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Live reconnaissance">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="max-w-xl space-y-2 text-sm text-tertiary">
          <p>
            Live recon shells out to network tools against in-scope targets. Until the hardened sandbox + egress
            allowlist ship, it is <span className="font-medium text-primary">lab-only</span>: enable it only for
            authorized test environments.
          </p>
          <p className="flex items-center gap-2">
            <span className="text-tertiary">Status:</span>
            {eng.liveReconEnabled ? (
              <Pill className="bg-accent/10 text-accent ring-1 ring-inset ring-accent/25">Enabled</Pill>
            ) : (
              <Pill className="bg-secondary text-tertiary ring-1 ring-inset ring-secondary">Disabled</Pill>
            )}
          </p>
          {err && <span className="text-xs text-critical">{err}</span>}
        </div>
        <Button
          variant={eng.liveReconEnabled ? 'secondary' : 'primary'}
          loading={busy}
          onClick={toggle}
          className="px-3 py-1.5"
        >
          {eng.liveReconEnabled ? 'Disable live recon' : 'Enable live recon'}
        </Button>
      </div>
    </Card>
  )
}

export const LIFECYCLE_NEXT: Record<string, { status: string; label: string; variant: 'secondary-color' | 'secondary' }[]> = {
  draft: [
    { status: 'active', label: 'Activate', variant: 'secondary-color' },
    { status: 'archived', label: 'Archive', variant: 'secondary' },
  ],
  active: [
    { status: 'completed', label: 'Complete', variant: 'secondary-color' },
    { status: 'archived', label: 'Archive', variant: 'secondary' },
  ],
  completed: [{ status: 'archived', label: 'Archive', variant: 'secondary' }],
  archived: [],
}

/** Statuses with no outbound transition: entering one cannot be undone from the UI. */
export const TERMINAL_STATUSES = new Set(
  Object.entries(LIFECYCLE_NEXT)
    .filter(([, transitions]) => transitions.length === 0)
    .map(([status]) => status),
)

export function isTerminalStatus(status: string): boolean {
  return TERMINAL_STATUSES.has(status)
}

export function LifecycleCard({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  const [busy, setBusy] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [pending, setPending] = useState<{ status: string; label: string } | null>(null)
  const { notify } = useToast()
  const next = LIFECYCLE_NEXT[eng.status] ?? []

  async function go(status: string) {
    setBusy(status)
    setErr(null)
    try {
      const updated = await api.transitionEngagement(eng.id, status)
      onUpdated(updated)
      setPending(null)
      notify(`Engagement is now ${status}.`, 'success')
    } catch (e) {
      const message = e instanceof Error ? e.message : 'Transition failed'
      setErr(message)
      notify(message, 'error')
    } finally {
      setBusy(null)
    }
  }

  // A terminal transition has no way back, so it is confirmed before the PATCH.
  function request(transition: { status: string; label: string }) {
    if (isTerminalStatus(transition.status)) {
      setErr(null)
      setPending(transition)
      return
    }
    void go(transition.status)
  }

  return (
    <Card title="Lifecycle">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-sm text-tertiary">Status</span>
        <StatusPill status={eng.status} />
        <span className="hidden text-quaternary sm:inline">·</span>
        <span className="text-xs text-quaternary">
          {isTerminalStatus(eng.status) ? 'Terminal state' : 'Scope and authorization enforced on every run'}
        </span>
        <div className="ml-auto flex flex-wrap gap-2">
          {next.length === 0 ? (
            <span className="text-xs text-quaternary">No further transitions.</span>
          ) : (
            next.map((n) => (
              <Button
                key={n.status}
                variant={n.variant}
                loading={busy === n.status}
                disabled={busy !== null}
                onClick={() => request(n)}
              >
                {n.label}
              </Button>
            ))
          )}
        </div>
      </div>
      {err && !pending && (
        <div className="mt-2">
          <ErrorState message={err} />
        </div>
      )}
      <ConfirmDialog
        open={pending !== null}
        title={`${pending?.label ?? 'Archive'} this engagement?`}
        description={
          <>
            <strong className="font-semibold text-primary">{eng.name}</strong> moves to{' '}
            <span className="font-mono">{pending?.status}</span>, which is a terminal state: there is no transition
            back, and scans and edits stay closed from then on.
          </>
        }
        confirmLabel={pending?.label ?? 'Archive'}
        busy={busy !== null}
        error={err}
        onConfirm={() => pending && go(pending.status)}
        onCancel={() => {
          setPending(null)
          setErr(null)
        }}
      />
    </Card>
  )
}

export function ScopeEditorCard({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  const [inScope, setInScope] = useState<ScopeTarget[]>(eng.inScope)
  const [outScope, setOutScope] = useState<ScopeTarget[]>(eng.outOfScope)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  // Re-seed when navigating to a different engagement.
  useEffect(() => {
    setInScope(eng.inScope)
    setOutScope(eng.outOfScope)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [eng.id])

  async function save() {
    setBusy(true)
    setErr(null)
    setSaved(false)
    const clean = (xs: ScopeTarget[]) => xs.filter((t) => t.value.trim() !== '')
    try {
      const updated = await api.updateScope(eng.id, clean(inScope), clean(outScope))
      onUpdated(updated)
      setInScope(updated.inScope)
      setOutScope(updated.outOfScope)
      setSaved(true)
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to save scope')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card
      title="Scope"
      actions={
        <Button loading={busy} onClick={save} variant="secondary-color" className="px-3 py-1.5">
          <Save01 className="size-4" /> Save scope
        </Button>
      }
    >
      <div className="space-y-4">
        <TargetList label="In scope" targets={inScope} onChange={setInScope} />
        <TargetList label="Out of scope" targets={outScope} onChange={setOutScope} />
      </div>
      <p className="mt-3 text-[11px] text-quaternary">
        Out-of-scope always wins. The execution gate reads this live.
      </p>
      {err && (
        <div className="mt-3">
          <ErrorState message={err} />
        </div>
      )}
      {saved && !err && <p className="mt-3 text-xs text-accent">Scope saved.</p>}
    </Card>
  )
}

export function TargetList({
  label,
  targets,
  onChange,
}: {
  label: string
  targets: ScopeTarget[]
  onChange: (t: ScopeTarget[]) => void
}) {
  function update(i: number, patch: Partial<ScopeTarget>) {
    onChange(targets.map((t, j) => (j === i ? { ...t, ...patch } : t)))
  }
  return (
    <div>
      <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-tertiary">{label}</div>
      <div className="space-y-2">
        {targets.length === 0 && <p className="text-xs text-quaternary">No targets.</p>}
        {targets.map((t, i) => (
          <div key={i}>
            <div className="flex items-center gap-2">
              <Select
                value={t.kind}
                onValueChange={(v) => update(i, { kind: v })}
                ariaLabel={`${label} target ${i + 1} kind`}
                options={EDIT_SCOPE_KINDS.map((k) => ({ value: k, label: kindLabel(k) }))}
                className="w-32 shrink-0"
              />
              <Input
                value={t.value}
                onChange={(e) => update(i, { value: e.target.value })}
                placeholder={t.kind === 'process' ? 'pe_ followed by 32 lowercase hex characters' : 'value (e.g. *.example.com, 10.0.0.0/24)'}
                className="flex-1 font-mono"
                aria-label={`${label} target ${i + 1} value`}
                aria-describedby={t.kind === 'process' ? `${label === 'In scope' ? 'in' : 'out'}-process-hint-${i}` : undefined}
              />
              <button
                type="button"
                onClick={() => onChange(targets.filter((_, j) => j !== i))}
                aria-label={`Remove ${label} target ${i + 1}`}
                className="rounded-md p-2 text-quaternary transition-colors hover:bg-secondary hover:text-critical focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/40"
              >
                <Trash01 className="size-4" />
              </button>
            </div>
            {t.kind === 'process' && <p id={`${label === 'In scope' ? 'in' : 'out'}-process-hint-${i}`} className="mt-1 text-xs text-tertiary">{PROCESS_SCOPE_HINT}</p>}
          </div>
        ))}
      </div>
      <button
        type="button"
        onClick={() => onChange([...targets, { kind: 'domain', value: '' }])}
        className="mt-2 inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs font-medium text-brand-secondary transition-colors hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/40"
      >
        <Plus className="size-3.5" /> Add target
      </button>
    </div>
  )
}

const RISK_CEILINGS = [
  { value: '', label: 'Unset (offensive actions refused)' },
  { value: 'low', label: 'Low' },
  { value: 'medium', label: 'Medium' },
  { value: 'high', label: 'High' },
  { value: 'prohibited', label: 'Prohibited (no offensive actions)' },
]

// OffensiveRoeCard captures the rules of engagement the offensive governance policy requires before
// adversary emulation or exploitation chains may run. The readiness pill mirrors the policy's own
// required-field check, so an operator sees at a glance why offensive actions would be refused.
export function OffensiveRoeCard({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  const roe = eng.offensiveRoe ?? { customerContact: '', emergencyContact: '', riskCeiling: '', exclusionsChecked: false }
  const [customer, setCustomer] = useState(roe.customerContact)
  const [emergency, setEmergency] = useState(roe.emergencyContact)
  const [ceiling, setCeiling] = useState(roe.riskCeiling)
  const [checked, setChecked] = useState(roe.exclusionsChecked)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    setCustomer(roe.customerContact)
    setEmergency(roe.emergencyContact)
    setCeiling(roe.riskCeiling)
    setChecked(roe.exclusionsChecked)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [eng.id])

  // Readiness mirrors the offensive policy's required fields: RoE fields here plus the window and scope
  // captured in the other cards.
  const windowSet = !!eng.authorizedFrom && !!eng.authorizedTo
  const scopeSet = eng.inScope.length > 0
  const roeComplete =
    roe.customerContact !== '' && roe.emergencyContact !== '' && roe.riskCeiling !== '' && roe.exclusionsChecked
  const ready = roeComplete && windowSet && scopeSet

  const missing: string[] = []
  if (roe.customerContact === '') missing.push('customer contact')
  if (roe.emergencyContact === '') missing.push('emergency contact')
  if (roe.riskCeiling === '') missing.push('risk ceiling')
  if (!roe.exclusionsChecked) missing.push('exclusions review')
  if (!windowSet) missing.push('authorization window')
  if (!scopeSet) missing.push('in-scope target')

  async function save() {
    setBusy(true)
    setErr(null)
    setSaved(false)
    try {
      onUpdated(
        await api.setOffensiveRoE(eng.id, {
          customerContact: customer.trim(),
          emergencyContact: emergency.trim(),
          riskCeiling: ceiling,
          exclusionsChecked: checked,
        }),
      )
      setSaved(true)
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to save rules of engagement')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card
      title="Offensive rules of engagement"
      actions={
        <div className="flex items-center gap-2">
          <Pill className={ready ? 'text-success-primary' : 'text-warning-primary'}>
            {ready ? 'Offensive ready' : 'Incomplete'}
          </Pill>
          <Button loading={busy} onClick={save} variant="secondary-color" className="px-3 py-1.5">
            <Save01 className="size-4" /> Save rules
          </Button>
        </div>
      }
    >
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Field label="Customer contact" hint="Who to reach on the customer side">
          <Input
            value={customer}
            onChange={(e) => setCustomer(e.target.value)}
            placeholder="Name <email> / phone"
            aria-label="Customer contact"
          />
        </Field>
        <Field label="Emergency contact" hint="Out-of-hours contact">
          <Input
            value={emergency}
            onChange={(e) => setEmergency(e.target.value)}
            placeholder="Name <email> / phone"
            aria-label="Emergency contact"
          />
        </Field>
        <Field label="Risk ceiling" hint="Highest risk class an action may carry">
          <Select
            value={ceiling}
            onValueChange={setCeiling}
            size="sm"
            aria-label="Risk ceiling"
            options={RISK_CEILINGS}
          />
        </Field>
        <Field label="Excluded assets reviewed">
          <div className="pt-1.5">
            <Checkbox
              isSelected={checked}
              onChange={setChecked}
              label="The out-of-scope list was reviewed"
            />
          </div>
        </Field>
      </div>
      {!ready && (
        <div className="mt-4 flex items-start gap-2 rounded-xl border border-warning-primary/40 bg-warning-primary/10 p-3">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warning-primary" aria-hidden="true" />
          <div className="text-xs">
            <span className="font-semibold text-warning-primary">Offensive actions blocked.</span>{' '}
            <span className="text-secondary">
              Adversary emulation and exploitation chains are refused until this engagement's rules of
              engagement, authorization window and scope are complete.
            </span>
            <div className="mt-1.5 text-secondary">
              <span className="font-medium text-primary">Missing:</span> {missing.join(', ')}
            </div>
          </div>
        </div>
      )}
      {saved && <p className="mt-2 text-[11px] text-success-primary">Rules of engagement saved.</p>}
      {err && <p className="mt-2 text-[11px] text-error-primary">{err}</p>}
    </Card>
  )
}

export function WindowEditorCard({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  const [from, setFrom] = useState(toLocalInput(eng.authorizedFrom))
  const [to, setTo] = useState(toLocalInput(eng.authorizedTo))
  const [tz, setTz] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    setFrom(toLocalInput(eng.authorizedFrom))
    setTo(toLocalInput(eng.authorizedTo))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [eng.id])

  const clearsWindow = from === '' && to === ''

  async function save() {
    setBusy(true)
    setErr(null)
    setSaved(false)
    try {
      const f = from ? new Date(from).toISOString() : ''
      const t = to ? new Date(to).toISOString() : ''
      onUpdated(await api.setAuthorizationWindow(eng.id, f, t, tz.trim()))
      setSaved(true)
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to save window')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card
      title="Authorization window"
      actions={
        <Button loading={busy} onClick={save} variant="secondary-color" className="px-3 py-1.5">
          <Save01 className="size-4" /> Save window
        </Button>
      }
    >
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <Field label="From">
          <Input
            type="datetime-local"
            value={from}
            onChange={(e) => setFrom(e.target.value)}
            aria-label="Authorization window start"
          />
        </Field>
        <Field label="To">
          <Input
            type="datetime-local"
            value={to}
            onChange={(e) => setTo(e.target.value)}
            aria-label="Authorization window end"
          />
        </Field>
        <Field label="Timezone" hint="IANA name (display/audit)">
          <Input
            value={tz}
            onChange={(e) => setTz(e.target.value)}
            placeholder="UTC"
            aria-label="Authorization window timezone"
          />
        </Field>
      </div>
      <p className="mt-3 text-[11px] text-quaternary">
        Tools are refused outside this window. {AUTHORIZATION_WINDOW_TOLERANCE_NOTE} Leave a bound empty for open-ended.
      </p>
      {clearsWindow && (
        <div className="mt-3 flex items-start gap-2 rounded-lg border border-medium/40 bg-medium/10 p-3 text-xs text-medium">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>Both bounds are empty – saving removes the authorization window (testing allowed at any time).</span>
        </div>
      )}
      {err && (
        <div className="mt-3">
          <ErrorState message={err} />
        </div>
      )}
      {saved && !err && <p className="mt-3 text-xs text-accent">Window saved.</p>}
    </Card>
  )
}

export const KNOWN_TOOL_CLASSES = ['sca', 'recon', 'exploit']

export function RoeEditorCard({ eng, onUpdated }: { eng: Engagement; onUpdated: (e: Engagement) => void }) {
  const seedBlackouts = () => eng.roe.blackouts.map((b) => ({ from: toLocalInput(b.from), to: toLocalInput(b.to) }))
  const [classes, setClasses] = useState<string[]>(eng.roe.allowedToolClasses)
  const [blackouts, setBlackouts] = useState<{ from: string; to: string }[]>(seedBlackouts)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  useEffect(() => {
    setClasses(eng.roe.allowedToolClasses)
    setBlackouts(seedBlackouts())
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [eng.id])

  function toggleClass(c: string) {
    setClasses((cur) => (cur.includes(c) ? cur.filter((x) => x !== c) : [...cur, c]))
  }

  async function save() {
    setBusy(true)
    setErr(null)
    setSaved(false)
    try {
      const bs = blackouts
        .filter((b) => b.from && b.to)
        .map((b) => ({ from: new Date(b.from).toISOString(), to: new Date(b.to).toISOString() }))
      onUpdated(await api.setRoE(eng.id, classes, bs))
      setSaved(true)
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Failed to save rules of engagement')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card
      title="Rules of engagement"
      actions={
        <Button loading={busy} onClick={save} variant="secondary-color" className="px-3 py-1.5">
          <Save01 className="size-4" /> Save RoE
        </Button>
      }
    >
      <div className="space-y-4">
        <div>
          <div id="roe-classes-label" className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-tertiary">
            Allowed tool classes
          </div>
          <div role="group" aria-labelledby="roe-classes-label" className="flex flex-wrap gap-2">
            {KNOWN_TOOL_CLASSES.map((c) => {
              const on = classes.includes(c)
              return (
                <button
                  key={c}
                  type="button"
                  aria-pressed={on}
                  aria-label={`Allow ${c} tools`}
                  onClick={() => toggleClass(c)}
                  className={cn(
                    'rounded-md px-3 py-1.5 text-sm font-medium capitalize ring-1 ring-inset transition-colors',
                    'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/40',
                    on
                      ? 'bg-brand-primary_alt text-primary ring-brand'
                      : 'bg-secondary text-tertiary ring-secondary hover:text-primary',
                  )}
                >
                  {c}
                </button>
              )
            })}
          </div>
          {classes.length === 0 ? (
            <div className="mt-2 flex items-start gap-2 rounded-lg border border-medium/40 bg-medium/10 p-3 text-xs text-medium">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>
                None selected – <strong>all</strong> tool classes are allowed. Select one or more to restrict execution.
              </span>
            </div>
          ) : (
            <p className="mt-2 text-xs text-quaternary">
              Only the selected tool classes may run; everything else is denied.
            </p>
          )}
        </div>

        <div>
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-tertiary">Blackout windows</div>
          <div className="space-y-2">
            {blackouts.length === 0 && <p className="text-xs text-quaternary">No blackout windows.</p>}
            {blackouts.map((b, i) => (
              <div key={i} className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[1fr_auto_1fr_auto]">
                <Input
                  type="datetime-local"
                  value={b.from}
                  onChange={(e) =>
                    setBlackouts((cur) => cur.map((x, j) => (j === i ? { ...x, from: e.target.value } : x)))
                  }
                  aria-label={`Blackout ${i + 1} start`}
                />
                <span className="hidden text-center text-quaternary sm:inline">→</span>
                <Input
                  type="datetime-local"
                  value={b.to}
                  onChange={(e) => setBlackouts((cur) => cur.map((x, j) => (j === i ? { ...x, to: e.target.value } : x)))}
                  aria-label={`Blackout ${i + 1} end`}
                />
                <button
                  type="button"
                  onClick={() => setBlackouts((cur) => cur.filter((_, j) => j !== i))}
                  aria-label={`Remove blackout ${i + 1}`}
                  className="justify-self-start rounded-md p-2 text-quaternary transition-colors hover:bg-secondary hover:text-critical focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/40 sm:justify-self-auto"
                >
                  <Trash01 className="size-4" />
                </button>
              </div>
            ))}
          </div>
          <button
            type="button"
            onClick={() => setBlackouts((cur) => [...cur, { from: '', to: '' }])}
            className="mt-2 inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs font-medium text-brand-secondary transition-colors hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/40"
          >
            <Plus className="size-3.5" /> Add blackout
          </button>
        </div>
      </div>
      <p className="mt-3 text-[11px] text-quaternary">
        Enforced on every run: disallowed tool classes and blackout windows are denied and audited.
      </p>
      {err && (
        <div className="mt-3">
          <ErrorState message={err} />
        </div>
      )}
      {saved && !err && <p className="mt-3 text-xs text-accent">Rules of engagement saved.</p>}
    </Card>
  )
}

export function toLocalInput(rfc: string | null): string {
  if (!rfc) return ''
  const d = new Date(rfc)
  if (Number.isNaN(d.getTime())) return ''
  return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
}
