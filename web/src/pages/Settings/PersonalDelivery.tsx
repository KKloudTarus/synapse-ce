import { useEffect, useRef, useState } from 'react'
import { api, ApiError } from '../../lib/api'
import type {
  NotificationEngagementSetting,
  NotificationEventSpec,
  NotificationPersonalDefault,
} from '../../lib/api'
import { Button, Card, ErrorState, Field, Input, Select, Spinner } from '../../components/ui'
import { useFetch } from '../../hooks'
import { UserPicker } from '../Ownership/UserPicker'

const CHANNEL_LABEL: Record<NotificationPersonalDefault['channel'], string> = {
  email: 'Email',
  slack: 'Slack DM',
  teams: 'Microsoft Teams',
}
const CHANNEL_ORDER: NotificationPersonalDefault['channel'][] = ['email', 'slack', 'teams']

function label(eventTypes: NotificationEventSpec[], event: string): string {
  if (event === 'notification.destination_changed') return 'Destination changed (admins)'
  if (event === 'notification.channel_paused') return 'Channel paused (admins)'
  return eventTypes.find((e) => e.type === event)?.label ?? event
}

/**
 * Personal delivery settings an integration administrator manages (#1415, #1418): what each
 * person gets by email, Slack or Teams until they choose themselves, and who leads each engagement
 * for rules that notify the engagement lead.
 */
export function PersonalDelivery({
  canManage,
  eventTypes,
}: {
  canManage: boolean
  eventTypes: NotificationEventSpec[]
}) {
  return (
    <>
      <EngagementLeads canManage={canManage} />
      <PersonalDefaults canManage={canManage} eventTypes={eventTypes} />
    </>
  )
}

function PersonalDefaults({ canManage, eventTypes }: { canManage: boolean; eventTypes: NotificationEventSpec[] }) {
  const [items, setItems] = useState<NotificationPersonalDefault[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [query, setQuery] = useState('')
  const [retry, setRetry] = useState(0)
  const [unsupported, setUnsupported] = useState(false)
  useEffect(() => {
    let live = true
    Promise.resolve()
      .then(() => api.listPersonalDefaults())
      .then((rows) => live && setItems(Array.isArray(rows) ? rows : []))
      .catch((e: unknown) => {
        if (!live) return
        if (e instanceof ApiError && e.status === 404) setUnsupported(true)
        else setError(e instanceof Error ? e.message : 'Could not load personal defaults')
      })
    return () => {
      live = false
    }
  }, [retry])
  async function toggle(item: NotificationPersonalDefault) {
    const key = `${item.event_type}:${item.channel}`
    setBusy(key)
    setError(null)
    try {
      const saved = await api.savePersonalDefault({ event_type: item.event_type, channel: item.channel, enabled: !item.enabled, revision: item.revision })
      setItems((rows) => rows?.map((row) => (row.event_type === item.event_type && row.channel === item.channel ? { ...row, ...saved, builtin: false } : row)) ?? null)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not save the default')
    } finally {
      setBusy(null)
    }
  }
  const term = query.trim().toLowerCase()
  const events = Array.from(new Set((items ?? []).map((i) => i.event_type)))
    .filter((event) => !term || `${label(eventTypes, event)} ${event}`.toLowerCase().includes(term))
  return (
    <Card title="Personal delivery defaults">
      <p className="mb-3 text-sm text-tertiary">
        What people get about their own work until they choose in their inbox settings. A person&apos;s
        choice always wins, and a mandatory notice always reaches the inbox. Email, Slack and Teams
        need a verified contact in the person&apos;s profile.
      </p>
      {error && (
        <div className="mb-3 space-y-2">
          <ErrorState message={error} />
          <Button variant="secondary" onClick={() => { setItems(null); setError(null); setRetry((n) => n + 1) }}>Retry defaults</Button>
        </div>
      )}
      {unsupported ? (
        <p className="text-sm text-secondary">Personal delivery defaults are unavailable on this deployment.</p>
      ) : items === null ? (
        !error && <Spinner label="Loading personal delivery defaults…" />
      ) : !items.length ? (
        <p className="text-sm text-secondary">No personal delivery defaults are configured.</p>
      ) : (
        <div className="space-y-3">
          <Input type="search" className="max-w-md" aria-label="Search personal delivery events" value={query} placeholder="Search events" onChange={(e) => setQuery(e.target.value)} />
          {!events.length && <p className="text-sm text-tertiary">No events match your search.</p>}
          <table className="block w-full text-sm [overflow-wrap:anywhere] lg:table">
            <thead className="hidden lg:table-header-group">
              <tr className="text-left text-tertiary">
                <th className="py-2 pr-4 font-medium">Event</th>
                {CHANNEL_ORDER.map((channel) => (
                  <th key={channel} className="py-2 pr-4 font-medium">
                    {CHANNEL_LABEL[channel]}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="block lg:table-row-group">
              {events.map((event) => (
                <tr key={event} className="grid grid-cols-2 gap-x-3 border-t border-secondary py-2 sm:grid-cols-3 lg:table-row">
                  <th scope="row" className="col-span-full py-2 pr-4 text-left font-medium text-primary">{label(eventTypes, event)}</th>
                  {CHANNEL_ORDER.map((channel) => {
                    const item = items.find((i) => i.event_type === event && i.channel === channel)
                    if (!item) return <td key={channel} className="hidden text-tertiary lg:table-cell">—</td>
                    return (
                      <td key={channel} className="lg:pr-4">
                        <label className="inline-flex min-h-10 items-center gap-2 text-secondary">
                          <input
                            className="size-4 shrink-0"
                            type="checkbox"
                            aria-label={`${label(eventTypes, event)} by ${CHANNEL_LABEL[channel]}`}
                            checked={item.enabled}
                            disabled={!canManage || busy !== null}
                            onChange={() => void toggle(item)}
                          />
                          <span className="lg:hidden">{CHANNEL_LABEL[channel]}</span>
                        </label>
                      </td>
                    )
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

function EngagementLeads({ canManage }: { canManage: boolean }) {
  const { data: engagements, error: directoryError, refetch } = useFetch(async () => api.listEngagements())
  const [retry, setRetry] = useState(0)
  const [engagement, setEngagement] = useState('')
  const [setting, setSetting] = useState<NotificationEngagementSetting | null>(null)
  const [lead, setLead] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const [busy, setBusy] = useState(false)
  // The engagement shown now. A load or save answers for the engagement it was made for, so a reply
  // that arrives after the administrator chose another one is dropped instead of being shown, or
  // saved again, as the new one's settings.
  const current = useRef('')
  current.current = engagement
  useEffect(() => {
    if (!engagement) return
    let live = true
    setSetting(null)
    setSaved(false)
    setError(null)
    api
      .getNotificationEngagementSetting(engagement)
      .then((s) => {
        if (!live || current.current !== engagement) return
        setSetting(s)
        setLead(s.lead_user_id ?? '')
      })
      .catch((e: unknown) => live && setError(e instanceof Error ? e.message : 'Could not load the engagement'))
    return () => {
      live = false
    }
  }, [engagement, retry])
  async function save(next: string) {
    if (!setting || setting.engagement_id !== engagement) return
    const target = engagement
    setBusy(true)
    setError(null)
    setSaved(false)
    try {
      const stored = await api.updateNotificationEngagementSetting(target, {
        external_notifications: setting.external_notifications,
        revision: setting.revision,
        lead_user_id: next,
      })
      if (current.current !== target) return
      setSetting(stored)
      setLead(stored.lead_user_id ?? '')
      setSaved(true)
    } catch (e) {
      if (current.current !== target) return
      setError(e instanceof Error ? e.message : 'Could not save the engagement lead')
    } finally {
      if (current.current === target) setBusy(false)
    }
  }

  return (
    <Card title="Engagement leads" bodyClass="@container">
      <p className="mb-3 text-sm text-tertiary">
        Rules that notify &quot;the engagement lead&quot; reach the person chosen here.
      </p>
      {directoryError ? (
        <div className="space-y-2">
          <ErrorState message={directoryError} />
          <Button variant="secondary" onClick={refetch}>Retry engagements</Button>
        </div>
      ) : !engagements ? (
        <Spinner label="Loading engagements…" />
      ) : !engagements.length ? (
        <p className="text-sm text-secondary">No engagements are available.</p>
      ) : (
        <div className="grid max-w-3xl grid-cols-1 gap-4 @xl:grid-cols-2">
          <Field label="Engagement" htmlFor="engagement-lead-engagement">
            <Select
              id="engagement-lead-engagement"
              value={engagement}
              placeholder="Choose an engagement"
              // A save in flight belongs to the engagement shown; switching waits for it.
              disabled={busy}
              onValueChange={(id) => {
                setBusy(false)
                setEngagement(id)
              }}
              options={engagements.map((e) => ({ value: e.id, label: e.name || e.id }))}
            />
          </Field>
          {engagement && !setting && !error && <Spinner label="Loading engagement lead…" />}
          {engagement && setting?.engagement_id === engagement && (
            <div className="space-y-2">
              <UserPicker label="Lead" team="" allowAll value={lead} onChange={(id) => { setLead(id); setSaved(false) }} disabled={!canManage || busy} />
              <div className="flex flex-wrap gap-2">
                <Button type="button" loading={busy} disabled={!canManage || lead === (setting.lead_user_id ?? '')} onClick={() => void save(lead)}>
                  Save lead
                </Button>
                {setting.lead_user_id && (
                  <Button type="button" variant="secondary" disabled={!canManage || busy} onClick={() => void save('')}>
                    Clear lead
                  </Button>
                )}
              </div>
              {saved && <p role="status" className="text-sm text-success-primary">Engagement lead saved.</p>}
            </div>
          )}
        </div>
      )}
      {error && (
        <div className="mt-3 space-y-2">
          <ErrorState message={error} />
          <Button variant="secondary" disabled={busy} onClick={() => setRetry((n) => n + 1)}>
            {setting ? 'Reload saved lead' : 'Retry engagement lead'}
          </Button>
        </div>
      )}
    </Card>
  )
}
