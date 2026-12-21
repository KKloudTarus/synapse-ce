import { useEffect, useRef, useState, type SelectHTMLAttributes } from 'react'
import { Time, fromDate, toCalendarDate, toCalendarDateTime, toZoned } from '@internationalized/date'
import { Calendar, RefreshCw01, Trash01 } from '@untitledui/icons'
import { Link } from 'react-router-dom'
import { Button, ErrorState, Field, Input, Spinner } from '../../../components/ui'
import { ConfirmDialog } from '../../../components/synapse/ConfirmDialog'
import { useFetch } from '../../../hooks/useFetch'
import { api } from '../../../lib/api'
import { documentSchedulesApi, type DocumentSchedule, type DocumentScheduleDestination, type DocumentScheduleFrequency, type DocumentScheduleRun, type DocumentScheduleScope } from '../../../lib/api/document-schedules'
import type { Integration } from '../../../lib/types'
import type { DocumentSourceOption } from './DocumentPublishingPanel'

// Browsers clamp longer timeouts to zero. Monthly schedules can be 31 days away.
const maxTimeout = 2_147_483_647
const weekdayNames = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']

function message(cause: unknown): string {
  return cause instanceof Error ? cause.message : 'The schedule request could not be completed.'
}

function displayDue(value: string | Date, zone: string) {
  try {
    const format = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'short', timeZone: zone })
    return `${format.format(new Date(value))} (${zone})`
  } catch {
    return `${value} (${zone})`
  }
}

function dueTimes(value: string | Date, zone: string, tenant?: string) {
  const local = displayDue(value, zone)
  if (!tenant) return local
  return tenant === zone ? `${local} · Same as tenant time` : `${local} · Tenant time ${displayDue(value, tenant)}`
}

// Match Schedule.NextDueAfter. Calendar dates avoid midnight DST gaps. A fold uses
// its first occurrence and a missing minute moves to the first valid wall minute.
function nextDelivery(now: Date, zone: string, frequency: DocumentScheduleFrequency, weekday: number, day: number, wallTime: string) {
  if (!/^[A-Za-z][A-Za-z0-9_+/-]{0,127}$/.test(zone) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(wallTime)) return null
  const [hour, minute] = wallTime.split(':').map(Number)
  try {
    const today = toCalendarDate(fromDate(now, zone))
    const delta = (weekday - today.toDate('UTC').getUTCDay() + 7) % 7
    for (const offset of [0, 1]) {
      const date = frequency === 'weekly'
        ? today.add({ days: delta + 7 * offset })
        : today.add({ months: offset }).set({ day })
      let local = toCalendarDateTime(date, new Time(hour, minute))
      while (local.day === date.day) {
        const zoned = toZoned(local, zone, 'compatible')
        if (toCalendarDateTime(zoned).compare(local) === 0) {
          const due = zoned.toDate()
          if (due > now) return due
          break
        }
        local = local.add({ minutes: 1 })
      }
    }
  } catch {
    // An unfinished or unsupported IANA name cannot be previewed.
  }
  return null
}

export function DocumentSelect({ label, ...props }: SelectHTMLAttributes<HTMLSelectElement> & { label: string }) {
  return (
    <div className="min-w-0 flex-1 basis-56">
      <Field label={label}>
        <select className="h-11 w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 text-sm text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand disabled:opacity-60" {...props} />
      </Field>
    </div>
  )
}

type ScheduleProps = {
  scope: DocumentScheduleScope
  scopeID: string
  sources: DocumentSourceOption[]
  canManage: boolean
  canSetUp?: boolean
  publishableIntegrations: Integration[]
  refreshIntegrations: () => Promise<void>
}

export function DocumentSchedulePanel(props: ScheduleProps) {
  return <Schedules key={`${props.scope}:${props.scopeID}:${props.canManage}`} {...props} />
}

function Schedules({ scope, scopeID, sources, canManage, canSetUp, publishableIntegrations, refreshIntegrations }: ScheduleProps) {
  const schedules = useFetch(async () => {
    const items = await documentSchedulesApi.list(scope, scopeID)
    const rows = await Promise.all(items.slice(0, 10).map(async ({ id }) => {
      try { return [id, await documentSchedulesApi.runs(id)] as const } catch { return [id, null] as const }
    }))
    return { items, runs: Object.fromEntries(rows), runsUnavailable: rows.some(([, runs]) => !runs) }
  })
  const email = useFetch(() => documentSchedulesApi.emailDestinations(), { enabled: canManage })
  const tenant = useFetch(() => api.getTenantSettings())
  const [sourceRef, setSourceRef] = useState(sources[0]?.sourceRef ?? '')
  const [selected, setSelected] = useState<{ type: DocumentScheduleDestination; id: string } | null>(null)
  const [frequency, setFrequency] = useState<DocumentScheduleFrequency>('weekly')
  const [weekday, setWeekday] = useState(1)
  const [day, setDay] = useState('1')
  const [wallTime, setWallTime] = useState('09:00')
  const [timezone, setTimezone] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [success, setSuccess] = useState('')
  const [removing, setRemoving] = useState<DocumentSchedule | null>(null)
  const active = useRef(true)
  useEffect(() => {
    active.current = true
    return () => { active.current = false }
  }, [])

  const documents = publishableIntegrations.filter((item) => item.provider !== 'notion')
  const emails = email.error ? [] : (email.data ?? []).filter((item) => item.id && item.recipientCount > 0)
  const firstDocument = documents[0]?.id
  const firstEmail = emails[0]?.id
  const destination = selected?.type ?? (firstDocument ? 'confluence' : 'email')
  const destinations = destination === 'email' ? emails : documents
  const destinationID = selected ? destinations.find((item) => item.id === selected.id)?.id ?? '' : destinations[0]?.id ?? ''
  const source = sources.find((item) => item.sourceRef === sourceRef)
  const busy = saving || schedules.loading || email.loading
  const hasDestinations = !!(firstDocument || firstEmail)
  const showForm = canManage && hasDestinations && !!schedules.data && !schedules.error
  const zone = timezone.trim()
  const validDay = frequency === 'weekly' || (Number.isInteger(Number(day)) && Number(day) >= 1 && Number(day) <= 31)
  const [now, setNow] = useState(() => new Date())
  const preview = showForm && validDay ? nextDelivery(now, zone, frequency, weekday, Number(day), wallTime) : null
  const dueAt = preview?.getTime()

  useEffect(() => {
    if (!dueAt) return
    const timeout = window.setTimeout(() => setNow(new Date()), Math.min(maxTimeout, dueAt - Date.now()))
    return () => window.clearTimeout(timeout)
  }, [dueAt, now])

  useEffect(() => {
    if (selected) return
    if (firstDocument) setSelected({ type: 'confluence', id: firstDocument })
    else if (firstEmail) setSelected({ type: 'email', id: firstEmail })
  }, [firstDocument, firstEmail, selected])

  function refresh() {
    schedules.refetch()
    if (canManage) email.refetch()
    tenant.refetch()
  }

  async function save() {
    if (!showForm || !source || !destinationID || !preview || busy) return
    setSaving(true)
    setError(null)
    setSuccess('')
    const [hour, minute] = wallTime.split(':').map(Number)
    try {
      await documentSchedulesApi.save({
        sourceKind: source.kind, sourceRef, scopeId: scopeID, destination,
        integrationId: destination === 'confluence' ? destinationID : undefined,
        emailChannelId: destination === 'email' ? destinationID : undefined,
        timezone: zone, frequency, weekday: frequency === 'weekly' ? weekday : 0,
        day: frequency === 'monthly' ? Number(day) : 0, hour, minute, enabled: true,
      })
      if (!active.current) return
      setSuccess('Schedule saved.')
      refresh()
      if (destination === 'confluence') await refreshIntegrations()
    } catch (cause) {
      setError(message(cause))
    } finally {
      setSaving(false)
    }
  }

  async function disable() {
    if (!canManage || !removing || busy) return
    setSaving(true)
    setError(null)
    setSuccess('')
    try {
      await documentSchedulesApi.disable(removing.id, removing.version)
      if (!active.current) return
      setRemoving(null)
      setSuccess('Schedule disabled.')
      refresh()
    } catch (cause) {
      setError(message(cause))
    } finally {
      setSaving(false)
    }
  }

  const { items = [], runsUnavailable } = schedules.data ?? {}
  const runs: Record<string, DocumentScheduleRun[] | null> = schedules.data?.runs ?? {}
  const tenantZone = tenant.error ? undefined : tenant.data?.timeZone
  return (
    <section aria-labelledby="document-schedule-title" className="min-w-0 space-y-3 border-t border-secondary pt-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="document-schedule-title" className="flex items-center gap-2 text-sm font-semibold text-primary">
          <Calendar className="size-4" aria-hidden />Scheduled delivery
        </h3>
        <Button variant="ghost" aria-label="Refresh schedules" disabled={busy} onClick={() => { refresh(); void refreshIntegrations() }}>
          <RefreshCw01 className="size-4" aria-hidden />Refresh
        </Button>
      </div>
      {success && <p role="status" className="text-sm text-success">{success}</p>}
      {schedules.error && <ErrorState message={`${schedules.error} Refresh schedules before making changes.`} />}
      {email.error && <p role="alert" className="text-sm text-warning-primary">Verified email channels could not be loaded. Refresh schedules to try again.</p>}
      {tenant.error && <p className="text-sm text-warning-primary">Tenant time zone unavailable. Refresh schedules to try again.</p>}
      {schedules.loading && !schedules.data && <Spinner label="Loading scheduled deliveries…" />}
      {items.length > 0 && (
        <ul className="space-y-2">
          {items.map((item) => {
            const sourceLabel = sources.find((candidate) => candidate.sourceRef === item.sourceRef)?.label
            const choices = item.destination === 'email' ? emails : documents
            const target = item.destination === 'email' ? item.emailChannelId : item.integrationId
            const name = choices.find((choice) => choice.id === target)?.name
            const unavailable = item.enabled && canManage && target && !name && (item.destination !== 'email' || (!email.loading && !email.error))
            return (
              <li key={item.id} className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-secondary px-3 py-2 text-sm">
                <div className="min-w-0">
                  <p className="font-medium text-primary">
                    {scope === 'project' && `${sourceLabel ?? (item.sourceKind === 'assessment_closure_report' ? 'Closure report' : 'Project quality summary')} · `}
                    {item.frequency === 'weekly' ? weekdayNames[item.weekday] : `Day ${item.day}`} at {String(item.hour).padStart(2, '0')}:{String(item.minute).padStart(2, '0')} · {item.destination === 'email' ? 'Email' : 'Document publishing'}{name && ` · ${name}`}
                  </p>
                  <p className="mt-1 text-xs text-tertiary">
                    {item.enabled ? `Next due: ${dueTimes(item.nextDueAt, item.timezone, tenantZone)}` : 'Disabled'} · v{item.version}
                  </p>
                  {unavailable && <p className="mt-1 text-xs text-warning-primary">Destination unavailable. Check its settings or disable this schedule before creating a replacement.</p>}
                  {runs[item.id]?.length ? (
                    <ul aria-label={`Recent runs for ${item.id}`} className="mt-2 space-y-1 border-t border-secondary pt-2 text-xs text-secondary">
                      {runs[item.id]?.slice(0, 3).map((run) => (
                        <li key={run.id}>
                          <span className="font-medium text-primary">{run.state.replaceAll('_', ' ')}</span> · due {displayDue(run.dueAt, item.timezone)} · delivered {run.deliveredCount}, uncertain {run.uncertainCount}, failed {run.failedCount}
                          {run.contentHash && ` · ${run.contentHash.slice(0, 12)}`}{run.remotePageId && ` · page ${run.remotePageId} v${run.remoteVersion}`}
                          {run.state === 'uncertain' && <p className="text-warning-primary">Check the destination before sending again to avoid a duplicate.</p>}
                          {run.state === 'failed' && <p className="text-warning-primary">Check the destination and source access before the next run.</p>}
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </div>
                {canManage && item.enabled && <Button variant="secondary" disabled={busy || !!schedules.error} onClick={() => { setError(null); setRemoving(item) }}>
                  <Trash01 className="size-4" aria-hidden />Disable
                </Button>}
              </li>
            )
          })}
        </ul>
      )}
      {runsUnavailable && <p className="text-sm text-warning-primary">Some recent run history is unavailable. Refresh schedules to try again.</p>}
      {selected && !destinationID && !email.loading && !(destination === 'email' && email.error) && (
        <p role="status" className="text-sm text-warning-primary">
          <span>The selected destination is no longer available.</span> {hasDestinations ? 'Choose another destination before saving.' : 'Restore it or set up another destination.'}
        </p>
      )}
      {schedules.data && !schedules.error && !showForm && !email.loading && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-tertiary">
          {!items.length && <span>No scheduled delivery</span>}
          {canManage && !email.error && (
            <>
              {!selected && <span>{publishableIntegrations.length > 0 && 'Notion supports manual publishing only. '}To schedule by email, use a detail channel with verified recipients.</span>}
              {canSetUp && <Link className="inline-flex min-h-9 items-center font-semibold text-brand-secondary underline" to="/settings/alerting?section=channels">Set up email</Link>}
            </>
          )}
        </div>
      )}
      {showForm && (
        <form className="@container max-w-4xl space-y-3" onSubmit={(event) => { event.preventDefault(); void save() }} onChange={() => { setNow(new Date()); setError(null); setSuccess('') }}>
          <fieldset className="grid min-w-0 grid-cols-1 gap-3 @md:grid-cols-2 @3xl:grid-cols-3" disabled={busy}>
            {(sources.length > 1 || !source) && (
              <div className="col-span-full">
                <DocumentSelect label="Report source" aria-label="Schedule report source" value={source?.sourceRef ?? ''} onChange={(event) => setSourceRef(event.target.value)}>
                  {!source && <option value="" disabled>Choose another report</option>}
                  {sources.map((item) => <option key={item.sourceRef} value={item.sourceRef}>{item.label}</option>)}
                </DocumentSelect>
              </div>
            )}
            <DocumentSelect label="Destination type" aria-label="Schedule destination type" value={destination} onChange={(event) => {
              const type = event.target.value === 'email' ? 'email' : 'confluence'
              setSelected({ type, id: (type === 'email' ? firstEmail : firstDocument) ?? '' })
            }}>
              <option value="confluence" disabled={!firstDocument}>Document publishing</option>
              <option value="email" disabled={!firstEmail}>Verified email channel</option>
            </DocumentSelect>
            <DocumentSelect label="Destination" aria-label="Schedule destination" value={destinationID} onChange={(event) => setSelected({ type: destination, id: event.target.value })} disabled={!destinations.length}>
              {!destinationID && <option value="" disabled>Choose a destination</option>}
              {destinations.map((item) => <option key={item.id} value={item.id}>{item.name}{'recipientCount' in item ? ` (${item.recipientCount} ${item.recipientCount === 1 ? 'recipient' : 'recipients'})` : ''}</option>)}
            </DocumentSelect>
            <DocumentSelect label="Frequency" aria-label="Schedule frequency" value={frequency} onChange={(event) => setFrequency(event.target.value === 'monthly' ? 'monthly' : 'weekly')}>
              <option value="weekly">Weekly</option>
              <option value="monthly">Monthly</option>
            </DocumentSelect>
            {frequency === 'weekly' ? (
              <DocumentSelect label="Day of week" aria-label="Schedule weekday" value={weekday} onChange={(event) => setWeekday(Number(event.target.value))}>
                {weekdayNames.map((name, value) => <option key={name} value={value}>{name}</option>)}
              </DocumentSelect>
            ) : (
              <Field label="Day of month"><Input className="h-11" aria-label="Schedule day" type="number" min="1" max="31" required value={day} onChange={(event) => setDay(event.target.value)} aria-invalid={!validDay} /></Field>
            )}
            <Field label="Calendar time"><Input className="h-11" aria-label="Schedule time" type="time" required value={wallTime} onChange={(event) => setWallTime(event.target.value)} /></Field>
            <Field label="IANA time zone" htmlFor="schedule-zone">
              <Input className="h-11" id="schedule-zone" aria-label="Schedule timezone" aria-describedby="schedule-zone-help" aria-invalid={validDay && !!wallTime && !preview} required autoComplete="off" spellCheck={false} value={timezone} onChange={(event) => setTimezone(event.target.value)} />
            </Field>
          </fieldset>
          <div className="space-y-1 text-sm text-secondary">
            <p id="schedule-zone-help" className="text-xs text-tertiary">New schedules start in your browser time zone. Saved schedules keep their own time zone.</p>
            {frequency === 'monthly' && Number(day) > 28 && <p className="text-xs text-tertiary">Shorter months use the last day of the month.</p>}
            <p aria-live="polite">{preview ? <>Next run <time aria-label="Next scheduled delivery" dateTime={preview.toISOString()}>{dueTimes(preview, zone, tenantZone)}</time></>
              : !validDay ? 'Choose a day from 1 to 31.' : !wallTime ? 'Choose a delivery time.' : 'Enter an IANA time zone such as Asia/Ho_Chi_Minh or UTC.'}</p>
          </div>
          {error && !removing && <ErrorState message={`${error} Check the destination and refresh schedules before trying again.`} />}
          <Button type="submit" loading={saving && !removing} disabled={busy || !source || !destinationID || !preview}>Schedule delivery</Button>
        </form>
      )}
      <ConfirmDialog open={removing !== null} title="Disable scheduled delivery" description="This stops future scheduled report deliveries." confirmLabel="Disable schedule" busy={saving} error={error} onCancel={() => { if (!saving) { setRemoving(null); setError(null) } }} onConfirm={() => void disable()} />
    </section>
  )
}
