import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { ChevronDown } from '@untitledui/icons'
import { inboxEvents } from '../../components/layout/NotificationBell'
import { useFetch } from '../../hooks/useFetch'
import { api, type InboxItem, type InboxPreference } from '../../lib/api'

function safePath(path: string) {
  return path.startsWith('/') && !path.startsWith('//') && !path.includes('://') && !path.includes('\\')
}

const CHANNEL_LABELS: Record<string, string> = { in_app: 'In-app', email: 'Email', slack: 'Slack DM', teams: 'Microsoft Teams' }

function DeliveryChoice({ initial, eventLabelId }: { initial: InboxPreference; eventLabelId: string }) {
  const [item, setItem] = useState(initial)
  const [pending, setPending] = useState<InboxPreference['state'] | 'reload' | null>(null)
  const [feedback, setFeedback] = useState('')
  const [error, setError] = useState('')
  const id = useId()
  const { event_type, channel, revision } = item
  const editable = item.available && !item.mandatory
  const descriptions = [item.reason && `${id}-reason`, error && `${id}-error`].filter(Boolean)

  async function update(choice: InboxPreference['state'] | 'reload') {
    if (pending) return
    setPending(choice)
    setError('')
    setFeedback('')
    try {
      if (choice === 'reload') {
        const { items } = await api.inboxPreferences()
        const fresh = items?.find(row => row.event_type === event_type && row.channel === channel)
        if (!fresh) throw new Error('This delivery choice is no longer available.')
        setItem(fresh)
        setFeedback('Choice reloaded')
      } else {
        const saved = await api.saveInboxPreference({ event_type, channel, state: choice, revision })
        // A partial save response must not change the listed default or channel availability.
        setItem({ ...item, state: saved.state, revision: saved.revision })
        setFeedback('Saved')
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update this delivery choice.')
    } finally {
      setPending(null)
    }
  }

  return (
    <div className="grid min-w-0 items-center gap-1.5 py-3 sm:grid-cols-[minmax(0,1fr)_14rem] sm:gap-x-5">
      <div className="min-w-0">
        <span id={id} className="font-medium text-primary">{CHANNEL_LABELS[channel] ?? channel}</span>
        {item.reason && <p id={`${id}-reason`} className="mt-0.5 text-sm text-secondary">{item.reason}</p>}
      </div>
      <div className="min-w-0">
        {editable ? (
          <select
            aria-label={`${event_type} ${channel}`}
            aria-labelledby={`${id} ${eventLabelId}`}
            aria-describedby={descriptions.join(' ') || undefined}
            className="min-h-11 w-full min-w-0 rounded-lg border border-primary bg-primary px-2 text-sm text-primary shadow-xs focus-visible:outline-2 focus-visible:outline-brand disabled:opacity-60 sm:min-h-10"
            value={pending && pending !== 'reload' ? pending : item.state}
            disabled={!!pending}
            onChange={event => void update(event.target.value as InboxPreference['state'])}
          >
            <option value="inherit">Use the default ({item.default ? 'on' : 'off'})</option>
            <option value="enabled">Enabled</option>
            <option value="disabled">Disabled</option>
          </select>
        ) : (
          <span className="text-sm text-secondary">{item.mandatory ? 'In-app delivery is required.' : 'Unavailable'}</span>
        )}
        {(pending || feedback) && <p role="status" className="mt-1 text-xs text-secondary">{pending === 'reload' ? 'Reloading…' : pending ? 'Saving…' : feedback}</p>}
        {error && (
          <div className="mt-1 text-sm">
            <p role="alert" id={`${id}-error`} className="text-error-primary">{error}</p>
            <button type="button" className="min-h-10 text-brand-primary underline" onClick={() => void update('reload')}>Reload choice</button>
          </div>
        )}
      </div>
    </div>
  )
}

function EventPreferences({ event, channels, first }: { event: string; channels: InboxPreference[]; first: boolean }) {
  // Mount channels on first expansion and retain their pending edits when collapsed.
  const [expanded, setExpanded] = useState<boolean | undefined>(first || undefined)
  const id = useId()
  return (
    <div>
      <button
        type="button"
        id={id}
        aria-expanded={!!expanded}
        aria-controls={`${id}-choices`}
        className="flex min-h-12 w-full items-center justify-between gap-3 px-4 py-3 text-left font-medium text-primary hover:bg-secondary focus-visible:ring-2 focus-visible:ring-brand focus-visible:ring-inset"
        onClick={() => setExpanded(!expanded)}
      >
        <span className="min-w-0 capitalize">{event.replaceAll('_', ' ').replaceAll('.', ' · ')}</span>
        <ChevronDown aria-hidden className={`size-4 shrink-0 text-secondary ${expanded ? 'rotate-180' : ''}`} />
      </button>
      <div id={`${id}-choices`} hidden={!expanded} className="divide-y divide-secondary border-t border-secondary bg-secondary/30 px-4">
        {expanded !== undefined && channels.map(item => <DeliveryChoice key={item.channel} initial={item} eventLabelId={id} />)}
      </div>
    </div>
  )
}

function DeliveryPreferences() {
  const { data, loading, error, refetch } = useFetch(api.inboxPreferences)
  const groups = new Map<string, InboxPreference[]>()
  for (const item of data?.items ?? []) {
    const channels = groups.get(item.event_type) ?? []
    channels.push(item)
    groups.set(item.event_type, channels)
  }

  return (
    <section aria-labelledby="notification-preferences" className="space-y-3 text-sm wrap-anywhere">
      <h2 id="notification-preferences" className="text-lg font-semibold text-primary">Delivery preferences</h2>
      {loading ? <p role="status" className="text-secondary">Loading delivery preferences…</p> : error ? (
        <div className="flex flex-wrap items-center gap-x-3">
          <p role="alert" className="text-error-primary">{error}</p>
          <button type="button" className="min-h-11 text-brand-primary underline" onClick={refetch}>Retry</button>
        </div>
      ) : groups.size === 0 ? <p className="text-secondary">No delivery preferences available.</p> : (
        <div className="divide-y divide-secondary rounded-xl border border-secondary bg-primary">
          {Array.from(groups, ([event, channels], index) => (
            <EventPreferences key={event} event={event} channels={channels} first={index === 0} />
          ))}
        </div>
      )}
    </section>
  )
}

export function InboxPage() {
  const [items, setItems] = useState<InboxItem[] | null>(null)
  const [next, setNext] = useState<string>()
  const [unreadOnly, setUnreadOnly] = useState(false)
  const [unreadCount, setUnreadCount] = useState<number | null>(null)
  const [marking, setMarking] = useState(false)
  const [error, setError] = useState('')
  const [loadError, setLoadError] = useState<{ message: string; cursor?: string }>()
  const [loading, setLoading] = useState(false)
  const generation = useRef(0)

  const load = useCallback(async (cursor?: string) => {
    const current = ++generation.current
    setLoading(true)
    setLoadError(undefined)
    setError('')
    try {
      const page = await api.inboxPage(cursor, unreadOnly)
      if (current !== generation.current) return
      setItems((existing) => cursor ? [...(existing ?? []), ...(page.items ?? [])] : (page.items ?? []))
      setNext(page.next)
    } catch (err) {
      if (current !== generation.current) return
      setLoadError({ message: err instanceof Error ? err.message : 'Could not load notifications', cursor })
    } finally {
      if (current === generation.current) setLoading(false)
    }
  }, [unreadOnly])

  useEffect(() => {
    setItems(null)
    setNext(undefined)
    void load()
    return () => { generation.current += 1 }
  }, [load])

  useEffect(() => {
    const onCount = (event: Event) => setUnreadCount((event as CustomEvent<number>).detail)
    inboxEvents.addEventListener('count', onCount)
    inboxEvents.dispatchEvent(new Event('refresh'))
    return () => inboxEvents.removeEventListener('count', onCount)
  }, [])

  // Reconcile the latest bell update once the list settles, even if the count never changes again.
  const reconciledCount = useRef<number | null>(null)
  useEffect(() => {
    if (!items || loading || marking || loadError || unreadCount === reconciledCount.current) return
    const previous = reconciledCount.current
    reconciledCount.current = unreadCount
    if (unreadCount === null) return
    const visible = items.filter(row => !row.read_at).length
    // Unread messages can be beyond the first page. A later change still requires a refresh.
    if (next ? previous !== null || unreadCount < visible : unreadCount !== visible) void load()
  }, [items, loading, marking, loadError, unreadCount, next, load])

  async function readOne(item: InboxItem) {
    if (item.read_at || marking) return
    setMarking(true)
    setError('')
    try {
      await api.markInboxRead(item.id)
      setItems(current => current && (unreadOnly
        ? current.filter(row => row.id !== item.id)
        : current.map(row => row.id === item.id ? { ...row, read_at: new Date().toISOString() } : row)))
      setUnreadCount(null)
      inboxEvents.dispatchEvent(new Event('refresh'))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not mark the notification read')
    } finally {
      setMarking(false)
    }
  }

  async function readAll() {
    setMarking(true)
    setError('')
    try {
      await api.markInboxAllRead()
      setUnreadCount(0)
      inboxEvents.dispatchEvent(new Event('refresh'))
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not mark notifications read')
    } finally {
      setMarking(false)
    }
  }

  const hasUnread = unreadCount === null ? items?.some(row => !row.read_at) : unreadCount > 0
  return (
    <div className="mx-auto max-w-3xl space-y-4 wrap-anywhere">
      <header>
        <h1 className="text-2xl font-semibold text-primary">Notifications</h1>
        <p className="mt-1 text-sm text-secondary">Only you can open these messages.</p>
      </header>
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <label className="flex min-h-11 items-center gap-2 text-secondary">
          <input type="checkbox" className="size-4" checked={unreadOnly} disabled={marking} onChange={(event) => setUnreadOnly(event.target.checked)} />
          Unread only
        </label>
        <button type="button" disabled={loading || marking || !items || !hasUnread} onClick={() => void readAll()} className="min-h-11 rounded-lg border border-secondary px-3 text-primary disabled:cursor-not-allowed disabled:text-tertiary">Mark all read</button>
      </div>
      {error && <p role="alert" className="rounded-lg border border-error-primary p-3 text-sm text-error-primary">{error}</p>}
      {loadError && <div className="flex flex-wrap items-center gap-x-3 rounded-lg border border-error-primary px-3 text-sm">
        <p role="alert" className="text-error-primary">{loadError.message}</p>
        <button type="button" className="min-h-11 text-brand-primary underline" onClick={() => void load(loadError.cursor)}>Retry</button>
      </div>}
      {loading && <p role="status" className="text-secondary">Loading notifications…</p>}
      {items && items.length === 0 && !loading && !loadError && !next && (
        <div className="flex flex-wrap items-center justify-between gap-x-3 rounded-lg border border-secondary px-4 py-2 text-sm text-secondary">
          <p>{unreadOnly ? 'No unread notifications.' : 'No notifications.'}</p>
          {unreadOnly && <button type="button" className="min-h-11 text-brand-primary underline" onClick={() => setUnreadOnly(false)}>Show all notifications</button>}
        </div>
      )}
      {items && items.length > 0 && (
        <ul className="divide-y divide-secondary rounded-xl border border-secondary bg-primary">
          {items.map((item) => (
            <li key={item.id} className="space-y-1 px-4 py-3">
              <p className="font-medium text-primary">{item.title}</p>
              <p className="text-sm text-secondary">{item.summary}</p>
              <div className="flex flex-wrap items-center gap-x-4 text-sm">
                {safePath(item.link_path) ? <Link className="inline-flex min-h-11 items-center text-brand-primary underline" to={item.link_path} onClick={() => void readOne(item)}>Open</Link> : <span className="text-tertiary">No linked page</span>}
                {!item.read_at && <button type="button" disabled={marking || loading} className="min-h-11 text-primary underline disabled:opacity-50" onClick={() => void readOne(item)}>Mark read</button>}
              </div>
            </li>
          ))}
        </ul>
      )}
      {next && !loadError && <button type="button" disabled={loading || marking} onClick={() => void load(next)} className="min-h-11 text-sm text-brand-primary underline disabled:opacity-50">Load more</button>}
      <DeliveryPreferences />
    </div>
  )
}
