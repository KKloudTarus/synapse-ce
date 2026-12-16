import { BellRinging01, Copy01, FileCode02, Plus, RefreshCw01 } from '@untitledui/icons'
import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { VirtualTable, type Column } from '../../../components/synapse/VirtualTable'
import { Button, Card, EmptyState, ErrorState, InfoNote, Input, Pill, Select, Spinner } from '../../../components/ui'
import {
  api,
  TEMPLATE_FAMILIES,
  TEMPLATE_LOCALES,
  TEMPLATE_STATUSES,
  type BuiltinNotificationTemplate,
  type NotificationEventSpec,
  type NotificationTemplate,
  type NotificationTemplateFamily,
  type NotificationTemplateLocale,
  type NotificationTemplateStatus,
} from '../../../lib/api'
import {
  ANY_EVENT,
  FAMILY_INFO,
  FAMILY_LABEL,
  LOCALE_LABEL,
  PermissionDenied,
  SELECT_WIDTH,
  StatusBadge,
  errorMessage,
  eventLabel,
  formatDateTime,
  isForbidden,
  useTemplateAccess,
  versionSummary,
} from './shared'

const ALL = 'all'

/** State handed to the editor when a built-in is cloned; the editor pre-fills a new draft from it. */
export interface TemplateCloneState {
  clone: BuiltinNotificationTemplate
}

/**
 * Settings → Templates (#1373): the built-in defaults, read-only with "clone to customize", and the
 * tenant's custom templates grouped by event type, then channel family.
 */
export function TemplateLibrary() {
  const access = useTemplateAccess()

  if (access.state === 'loading') return <Spinner label="Loading message templates…" />
  if (access.state === 'error') {
    return (
      <div className="space-y-3">
        <ErrorState message={`Could not load your permissions: ${access.message}`} />
        <Button variant="secondary" onClick={access.retry}>
          <RefreshCw01 className="size-4" /> Retry
        </Button>
      </div>
    )
  }
  if (access.state === 'denied') return <PermissionDenied />
  if (access.state === 'off') return <EmptyState icon={BellRinging01} title="Notifications are off" hint={access.hint} />
  return <Library />
}

function Library() {
  const navigate = useNavigate()
  const [catalog, setCatalog] = useState<NotificationEventSpec[]>([])
  const [builtins, setBuiltins] = useState<BuiltinNotificationTemplate[] | undefined>(undefined)
  const [builtinsError, setBuiltinsError] = useState<string | null>(null)
  const [templates, setTemplates] = useState<NotificationTemplate[] | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)
  const [forbidden, setForbidden] = useState(false)
  const [eventFilter, setEventFilter] = useState(ALL)
  const [query, setQuery] = useState('')
  const [familyFilter, setFamilyFilter] = useState(ALL)
  const [localeFilter, setLocaleFilter] = useState(ALL)
  const [statusFilter, setStatusFilter] = useState(ALL)
  const [generation, setGeneration] = useState(0)
  const reload = useCallback(() => setGeneration((value) => value + 1), [])

  useEffect(() => {
    let live = true
    setBuiltins(undefined)
    setBuiltinsError(null)
    // The catalog only names event types; the list still renders raw types when it fails.
    api.listNotificationEventTypes().then(
      (items) => live && setCatalog(items),
      () => undefined,
    )
    api.listBuiltinNotificationTemplates().then(
      (items) => live && setBuiltins(items),
      (caught) => {
        if (!live) return
        setBuiltinsError(errorMessage(caught))
        setBuiltins([])
      },
    )
    return () => {
      live = false
    }
  }, [generation])

  useEffect(() => {
    let live = true
    setTemplates(undefined)
    setError(null)
    api
      .listNotificationTemplates({
        event_type: eventFilter === ALL ? undefined : eventFilter,
        family: familyFilter === ALL ? undefined : (familyFilter as NotificationTemplateFamily),
        locale: localeFilter === ALL ? undefined : (localeFilter as NotificationTemplateLocale),
        status: statusFilter === ALL ? undefined : (statusFilter as NotificationTemplateStatus),
      })
      .then(
        (items) => live && setTemplates(items),
        (caught) => {
          if (!live) return
          if (isForbidden(caught)) setForbidden(true)
          setError(errorMessage(caught))
          setTemplates([])
        },
      )
    return () => {
      live = false
    }
  }, [eventFilter, familyFilter, localeFilter, statusFilter, generation])

  const search = query.trim().toLowerCase()
  const matches = useCallback((item: BuiltinNotificationTemplate | NotificationTemplate) => {
    if (!search) return true
    const name = 'name' in item ? item.name : ''
    return [name, item.event_type, eventLabel(catalog, item.event_type)].some((value) => value.toLowerCase().includes(search))
  }, [catalog, search])
  const defaults = builtins?.filter((item) =>
    (eventFilter === ALL || item.event_type === eventFilter) &&
    (familyFilter === ALL || item.family === familyFilter) &&
    (localeFilter === ALL || item.locale === localeFilter) && matches(item))
  const groups = useMemo(() => groupTemplates((templates ?? []).filter(matches)), [templates, matches])
  const filtered = Boolean(search) || eventFilter !== ALL || familyFilter !== ALL || localeFilter !== ALL || statusFilter !== ALL

  function clearFilters() {
    setQuery('')
    setEventFilter(ALL)
    setFamilyFilter(ALL)
    setLocaleFilter(ALL)
    setStatusFilter(ALL)
  }

  if (forbidden) return <PermissionDenied />

  const eventOptions = [
    { value: ALL, label: 'All events' },
    { value: ANY_EVENT, label: 'Any event (*)' },
    ...catalog.map((spec) => ({ value: spec.type, label: spec.label || spec.type })),
  ]

  function clone(builtin: BuiltinNotificationTemplate) {
    const state: TemplateCloneState = { clone: builtin }
    navigate('/settings/templates/new', { state })
  }

  return (
    <div className="@container space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-sm text-secondary">
          Message templates decide the wording of notifications. Each template is keyed by event type, channel
          family and language; the active one replaces the built-in default for that key.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button variant="secondary" onClick={reload}>
            <RefreshCw01 className="size-4" /> Refresh
          </Button>
          <Link
            to="/settings/templates/new"
            className="inline-flex items-center gap-2 rounded-lg bg-brand-solid px-3.5 py-2 text-sm font-semibold text-primary_on-brand shadow-xs hover:bg-brand-solid_hover"
          >
            <Plus className="size-4" /> New template
          </Link>
        </div>
      </div>

      <div role="search" aria-label="Template filters" className="grid grid-cols-2 items-center gap-2 @2xl:grid-cols-4 @4xl:grid-cols-[minmax(12rem,2fr)_minmax(0,1.5fr)_1fr_1fr_auto]">
        <Input
          className="col-span-full h-10 @4xl:col-span-1"
          type="search"
          aria-label="Search templates"
          placeholder="Search by name or event key"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        <Select className={SELECT_WIDTH} ariaLabel="Filter by event" value={eventFilter} onValueChange={setEventFilter} options={eventOptions} />
        <Select
          ariaLabel="Filter by channel family"
          className={SELECT_WIDTH}
          value={familyFilter}
          onValueChange={setFamilyFilter}
          options={[{ value: ALL, label: 'All families' }, ...TEMPLATE_FAMILIES.map((family) => ({ value: family, label: FAMILY_LABEL[family] }))]}
        />
        <Select
          ariaLabel="Filter by language"
          className={SELECT_WIDTH}
          value={localeFilter}
          onValueChange={setLocaleFilter}
          options={[{ value: ALL, label: 'All languages' }, ...TEMPLATE_LOCALES.map((locale) => ({ value: locale, label: LOCALE_LABEL[locale] }))]}
        />
        <Button variant="ghost" className="min-h-10" disabled={!filtered} onClick={clearFilters}>Clear filters</Button>
      </div>

      <Card
        bodyClass="max-sm:p-3"
        title={
          <span className="inline-flex items-center gap-1.5">
            Built-in defaults
            <InfoNote label="About built-in defaults">
              Clone a read-only default to start a custom template for that event, channel family and language.
              On a Clone button, use the up and down arrows to move between rows, or Home and End to jump to the first and last.
            </InfoNote>
          </span>
        }
      >
        {builtins && builtins.length > 0 && defaults?.length === 0 ? (
          <p role="status" className="text-sm text-tertiary">No built-in defaults match these filters</p>
        ) : (
          <BuiltinList key={JSON.stringify([search, eventFilter, familyFilter, localeFilter])} builtins={defaults} error={builtinsError} catalog={catalog} onClone={clone} />
        )}
      </Card>

      <Card
        title={
          <span className="inline-flex items-center gap-1.5">
            Custom templates
            <InfoNote label="About custom templates">
              A draft does not render until it is activated. Saving creates a new version; activating a version makes
              it render and archives any other active template with the same key.
            </InfoNote>
          </span>
        }
      >
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <span className="text-sm font-medium text-secondary">Custom status</span>
          <Select
            ariaLabel="Filter by status"
            value={statusFilter}
            onValueChange={setStatusFilter}
            options={[{ value: ALL, label: 'All statuses' }, ...TEMPLATE_STATUSES.map((status) => ({ value: status, label: status[0].toUpperCase() + status.slice(1) }))]}
          />
        </div>
        {templates === undefined ? (
          <Spinner label="Loading templates…" />
        ) : error ? (
          <div className="space-y-3">
            <ErrorState message={`Could not load templates: ${error}`} />
            <Button variant="secondary" onClick={reload}>
              <RefreshCw01 className="size-4" /> Retry
            </Button>
          </div>
        ) : groups.length === 0 ? (
          <EmptyState
            icon={FileCode02}
            title={filtered ? 'No templates match these filters' : 'No custom templates yet'}
            hint={
              filtered
                ? 'Clear a filter to see more templates.'
                : 'Notifications use the built-in defaults. Create a template, or clone a built-in, to change the wording.'
            }
          />
        ) : (
          <div className="space-y-6">
            {groups.map((group) => (
              <section key={group.eventType} aria-label={eventLabel(catalog, group.eventType)} className="space-y-3">
                <h3 className="wrap-anywhere text-sm font-semibold text-primary">
                  {eventLabel(catalog, group.eventType)}{' '}
                  {group.eventType !== ANY_EVENT && <span className="font-mono text-xs font-normal text-tertiary">{group.eventType}</span>}
                </h3>
                {group.families.map(({ family, items }) => (
                  <div key={family} className="space-y-2">
                    <div className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-tertiary">
                      {FAMILY_LABEL[family]}
                      <InfoNote label={`About the ${FAMILY_LABEL[family]} family`}>{FAMILY_INFO[family]}</InfoNote>
                    </div>
                    <ul className="divide-y divide-secondary rounded-lg border border-secondary">
                      {items.map((template) => (
                        <TemplateRow key={template.id} template={template} />
                      ))}
                    </ul>
                  </div>
                ))}
              </section>
            ))}
          </div>
        )}
      </Card>
    </div>
  )
}

function TemplateRow({ template }: { template: NotificationTemplate }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
      <div className="min-w-0 space-y-1">
        <Link to={`/settings/templates/${encodeURIComponent(template.id)}`} className="wrap-anywhere text-sm font-semibold text-brand-secondary hover:underline">
          {template.name}
        </Link>
        <div className="flex flex-wrap items-center gap-2 text-xs text-tertiary">
          <StatusBadge status={template.status} />
          <Pill>{LOCALE_LABEL[template.locale] ?? template.locale}</Pill>
          <span>{versionSummary(template)}</span>
        </div>
      </div>
      <span className="text-xs text-tertiary">Updated {formatDateTime(template.updated_at)}</span>
    </li>
  )
}

function BuiltinList({
  builtins,
  error,
  catalog,
  onClone,
}: {
  builtins: BuiltinNotificationTemplate[] | undefined
  error: string | null
  catalog: NotificationEventSpec[]
  onClone: (builtin: BuiltinNotificationTemplate) => void
}) {
  const pendingFocus = useRef<BuiltinNotificationTemplate | null>(null)
  if (builtins === undefined) return <Spinner label="Loading built-in defaults…" />
  if (error) return <ErrorState message={`Could not load the built-in defaults: ${error}`} />
  if (builtins.length === 0) {
    return (
      <EmptyState
        icon={FileCode02}
        title="No built-in defaults available"
        hint="Create a custom template to set the wording for this event."
      />
    )
  }
  const rowHeight = 64
  function moveFocus(event: KeyboardEvent<HTMLButtonElement>, current: BuiltinNotificationTemplate) {
    if (!builtins || event.altKey || event.ctrlKey || event.metaKey) return
    let next: number
    switch (event.key) {
      case 'Home': next = 0; break
      case 'End': next = builtins.length - 1; break
      case 'ArrowUp': next = builtins.indexOf(current) - 1; break
      case 'ArrowDown': next = builtins.indexOf(current) + 1; break
      default: return
    }
    const table = event.currentTarget.closest('[role="table"]')
    if (!table || !builtins[next]) return
    event.preventDefault()
    pendingFocus.current = null
    // The header occupies row 1. A distant row receives focus when the virtual window moves.
    const button = table.querySelector<HTMLButtonElement>(`[aria-rowindex="${next + 2}"] button`)
    if (button) {
      button.focus()
    } else {
      pendingFocus.current = builtins[next]
      table.scrollTop = next * rowHeight
    }
  }

  const columns: Column<BuiltinNotificationTemplate>[] = [
    {
      header: 'Event',
      className: 'min-w-0 flex-1',
      cell: (builtin) => (
        <div className="min-w-0">
          <div className="line-clamp-2 text-sm leading-4 font-medium whitespace-normal wrap-anywhere text-primary @2xl:line-clamp-1" title={eventLabel(catalog, builtin.event_type)}>
            {eventLabel(catalog, builtin.event_type)}
          </div>
          <div className="mt-0.5 text-xs text-secondary @2xl:hidden">
            {FAMILY_LABEL[builtin.family]} · {LOCALE_LABEL[builtin.locale] ?? builtin.locale}
          </div>
          {builtin.event_type !== ANY_EVENT && <div className="hidden truncate font-mono text-[11px] text-tertiary @2xl:block">{builtin.event_type}</div>}
        </div>
      ),
    },
    { header: 'Family', className: 'hidden w-24 shrink-0 text-secondary @2xl:block', cell: (builtin) => FAMILY_LABEL[builtin.family] },
    { header: 'Language', className: 'hidden w-32 shrink-0 text-secondary @2xl:block', cell: (builtin) => LOCALE_LABEL[builtin.locale] ?? builtin.locale },
    {
      header: <span className="sr-only">Clone</span>,
      className: 'shrink-0 text-right @2xl:w-28',
      cell: (builtin) => (
        <div
          className="p-1"
          ref={(node) => {
            if (node && pendingFocus.current === builtin) {
              pendingFocus.current = null
              node.querySelector('button')?.focus()
            }
          }}
        >
          <Button
            variant="secondary"
            className="min-h-10 @max-2xl:px-2.5"
            aria-label={`Clone ${builtinLabel(catalog, builtin)}`}
            aria-keyshortcuts="ArrowUp ArrowDown Home End"
            onKeyDown={(event) => moveFocus(event, builtin)}
            onClick={() => onClone(builtin)}
          >
            <Copy01 className="hidden size-4 @2xl:block" /> Clone
          </Button>
        </div>
      ),
    },
  ]
  return (
    <div className="@container rounded-lg border border-secondary">
      <VirtualTable
        items={builtins}
        columns={columns}
        rowKey={(builtin) => `${builtin.event_type}/${builtin.family}/${builtin.locale}`}
        rowHeight={rowHeight}
        maxHeightClass="max-h-[60dvh] scroll-pt-12"
        headerClassName="@max-2xl:px-2"
        rowClassName="@max-2xl:gap-2 @max-2xl:px-2"
      />
    </div>
  )
}

function builtinLabel(catalog: NotificationEventSpec[], builtin: BuiltinNotificationTemplate) {
  return `${eventLabel(catalog, builtin.event_type)} · ${FAMILY_LABEL[builtin.family]} · ${LOCALE_LABEL[builtin.locale] ?? builtin.locale}`
}

interface TemplateGroup {
  eventType: string
  families: Array<{ family: NotificationTemplateFamily; items: NotificationTemplate[] }>
}

/** Groups by event type (`*` first, then alphabetical), then by family in catalog order. */
export function groupTemplates(templates: NotificationTemplate[]): TemplateGroup[] {
  const byEvent = new Map<string, NotificationTemplate[]>()
  for (const template of templates) {
    const list = byEvent.get(template.event_type) ?? []
    list.push(template)
    byEvent.set(template.event_type, list)
  }
  const eventTypes = [...byEvent.keys()].sort((a, b) => (a === ANY_EVENT ? -1 : b === ANY_EVENT ? 1 : a.localeCompare(b)))
  return eventTypes.map((eventType) => {
    const items = byEvent.get(eventType) ?? []
    return {
      eventType,
      families: TEMPLATE_FAMILIES.map((family) => ({
        family,
        items: items.filter((item) => item.family === family).sort((a, b) => a.name.localeCompare(b.name)),
      })).filter((entry) => entry.items.length > 0),
    }
  })
}

export default TemplateLibrary
