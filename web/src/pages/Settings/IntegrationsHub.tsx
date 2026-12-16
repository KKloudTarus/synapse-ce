import {
  BellRinging01,
  BookOpen01,
  CheckDone01,
  Dataflow01,
  GitBranch01,
  RefreshCw01,
  Send01,
  ShieldTick,
} from '@untitledui/icons'
import { useCallback, useEffect, useId, useState, type ComponentType, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useFetch } from '../../hooks'
import { Badge } from '../../components/base/badges/badges'
import { Button, ErrorState, InfoNote, Pill, Spinner, cn } from '../../components/ui'
import { api, ApiError, type Connector, type NotificationChannel, type NotificationDelivery } from '../../lib/api'
import {
  capabilityActionBlocked, capabilityHint, disabledCapability, disabledChannelTypeReason,
  loadCapabilities, notificationChannelTypes, resetCapabilityCache, type CapabilityIndex,
} from '../../lib/capabilities'
import type { Capability, Integration, IntegrationOperation, IntegrationProviderDescriptor } from '../../lib/types'
import { canManageIntegrations } from '../../lib/roles'
import { hasCurrentSuccessfulTest, testHistoryIncomplete } from './integrationHealth'

export type HealthTone = 'good' | 'warning' | 'danger' | 'neutral'
export interface Health {
  label: string
  tone: HealthTone
}

interface CardFact {
  /** ISO timestamp, or null when there is none yet. */
  at: string | null
  detail?: string
}

/** Unavailable means the API behind this card does not expose the field at all. */
type Fact = CardFact | 'unavailable'

const UNAVAILABLE = 'Not reported by this integration'

type ProviderCategory = 'ci' | 'documentation' | 'tickets'
type ProviderConnection = { integration: Integration; provider: IntegrationProviderDescriptor | undefined }
type ProviderInventory =
  | { state: 'ready'; connections: Record<ProviderCategory, ProviderConnection[]> }
  | { state: 'off' }
  | { state: 'error'; error: string }

async function loadProviderInventory(): Promise<ProviderInventory> {
  try {
    const [providers, integrations] = await Promise.all([api.listIntegrationProviders(), api.listIntegrations()])
    const descriptors = new Map(providers.map((provider) => [provider.provider, provider]))
    const connections: Record<ProviderCategory, ProviderConnection[]> = { ci: [], documentation: [], tickets: [] }
    for (const integration of integrations) {
      if (integration.archived) continue
      const provider = descriptors.get(integration.provider)
      const category = provider?.capabilities.includes('tickets') ? 'tickets'
        : provider?.capabilities.includes('documents') ? 'documentation' : 'ci'
      connections[category].push({ integration, provider })
    }
    return { state: 'ready', connections }
  } catch (caught) {
    return caught instanceof ApiError && caught.status === 404 ? { state: 'off' } : { state: 'error', error: message(caught) }
  }
}

export function IntegrationsHub() {
  const { data: capabilities, loading: checking, refetch } = useFetch(loadCapabilities)
  const [role, setRole] = useState<string | undefined>(undefined)
  const [meError, setMeError] = useState<string | null>(null)
  const [generation, setGeneration] = useState(0)
  const [loaded, setLoaded] = useState<{ generation: number; inventory: ProviderInventory }>()
  const permissionsLoaded = !meError && role !== undefined
  const inventory = loaded?.generation === generation ? loaded.inventory : undefined

  useEffect(() => {
    let live = true
    api
      .me()
      .then((me) => {
        if (live) setRole(me?.role ?? '')
      })
      .catch((caught) => {
        if (live) setMeError(message(caught))
      })
    return () => {
      live = false
    }
  }, [])

  useEffect(() => {
    if (!permissionsLoaded) return
    let live = true
    void loadProviderInventory().then((inventory) => {
      if (live) setLoaded({ generation, inventory })
    })
    return () => { live = false }
  }, [permissionsLoaded, generation])

  if (meError) return <ErrorState message={`Could not load your permissions: ${meError}`} />
  if (role === undefined || (checking && generation === 0)) return <Spinner label="Loading integrations…" />

  const canAdmin = canManageIntegrations(role)
  const documentation = capabilities?.get('docpublish')
  const documentationOff = documentation && !documentation.enabled && !documentation.planned

  const content = checking ? <Spinner label="Loading integrations…" /> : (
    <>
      {capabilities === undefined && <ErrorState message="The capability catalog is unavailable. Refresh to check readiness." />}
      {!canAdmin && (
        <p className="rounded-lg border border-secondary bg-secondary/40 px-4 py-3 text-sm text-tertiary">
          You can view external integrations. Source control, messaging, SIEM and test actions need a tenant administrator or an integration administrator.
        </p>
      )}
      <ProviderIntegrationGroup key={`ci-${generation}`} category="ci" canAdmin={canAdmin} inventory={inventory} />
      <SourceControlGroup key={`scm-${generation}`} canAdmin={canAdmin} />
      <MessagingGroup key={`msg-${generation}`} canAdmin={canAdmin} capabilities={capabilities} />
      <TicketingGroup key={`tickets-${generation}`} canAdmin={canAdmin} capabilities={capabilities} inventory={inventory} />
      {documentation?.enabled || capabilities === undefined ? (
        <ProviderIntegrationGroup
          key={`documentation-${generation}`}
          category="documentation"
          canAdmin={canAdmin}
          inventory={inventory}
          testBlocked={capabilityActionBlocked(capabilities, 'docpublish')}
          capability={documentation}
        />
      ) : (
        <Group title="Documentation" icon={BookOpen01} info={PROVIDER_GROUP.documentation.info} status={documentationOff ? 'off' : 'planned'}>
          {documentationOff ? (
            <GroupMessage title="Documentation is off" hint={capabilityHint(documentation)} />
          ) : (
            <GroupMessage title="Documentation is not available in this build yet" />
          )}
        </Group>
      )}
      <SIEMGroup key={`siem-${generation}`} canAdmin={canAdmin} />
    </>
  )

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-sm text-secondary">
          Manage connections by category. Cards show health and history when the provider reports them.
        </p>
        <Button variant="secondary" aria-disabled={checking} onClick={() => {
          if (checking) return
          resetCapabilityCache()
          refetch()
          setGeneration((value) => value + 1)
        }}>
          <RefreshCw01 className="size-4" /> Refresh
        </Button>
      </div>
      {content}
    </div>
  )
}

// ---- Group shell ----

type GroupStatus = 'on' | 'off' | 'planned' | 'restricted' | 'unknown' | 'available' | 'unavailable'

const GROUP_STATUS: Record<GroupStatus, string> = {
  on: 'On',
  off: 'Off',
  planned: 'Not available yet',
  restricted: 'Admin only',
  unknown: 'Unknown',
  available: 'Available',
  unavailable: 'Unavailable',
}

function Group({
  title,
  icon: Icon,
  info,
  status,
  manage,
  links = [],
  children,
}: {
  title: string
  icon: ComponentType<{ className?: string }>
  info: string
  status: GroupStatus
  manage?: { to: string; label: string }
  /** Further configuration pages of the group, shown beside `manage`. */
  links?: Array<{ to: string; label: string }>
  children: ReactNode
}) {
  const headingId = `integration-group-${title.toLowerCase().replace(/[^a-z]+/g, '-')}`
  return (
    <section aria-labelledby={headingId} className="space-y-3">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <div className="flex size-8 items-center justify-center rounded-lg bg-secondary text-tertiary">
            <Icon className="size-4" />
          </div>
          <h2 id={headingId} className="text-base font-semibold text-primary">{title}</h2>
          <InfoNote label={`About ${title}`}>{info}</InfoNote>
          <Badge size="sm" color={status === 'on' || status === 'available' ? 'success' : 'gray'}>{GROUP_STATUS[status]}</Badge>
        </div>
        {(manage || links.length > 0) && (
          <div className="flex flex-wrap items-center gap-4">
            {[...(manage ? [manage] : []), ...links].map((link) => (
              <Link key={link.to} to={link.to} className="text-sm font-semibold text-brand-secondary hover:underline">
                {link.label}
              </Link>
            ))}
          </div>
        )}
      </header>
      {children}
    </section>
  )
}

function GroupMessage({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="rounded-lg border border-dashed border-secondary px-4 py-3 text-sm">
      <p className="font-medium text-primary">{title}</p>
      {hint && <p className="mt-1 text-tertiary">{hint}</p>}
    </div>
  )
}

function Notice({ tone = 'neutral', children }: { tone?: 'neutral' | 'success'; children: ReactNode }) {
  return (
    <p role="status" className={cn('text-sm', tone === 'success' ? 'text-utility-green-700' : 'text-tertiary')}>
      {children}
    </p>
  )
}

// ---- Integration card ----

const TONE = { good: 'success', warning: 'warning', danger: 'error', neutral: 'gray' } as const

function IntegrationCard({
  name,
  kind,
  detail,
  health,
  lastSuccess,
  lastError,
  test,
}: {
  name: string
  kind: string
  detail: string
  health: Health | 'unavailable'
  lastSuccess: Fact
  lastError: Fact
  test: ReactNode
}) {
  return (
    <li aria-label={name} className="flex flex-col gap-4 rounded-xl border border-secondary bg-primary p-5 shadow-xs">
      <div className="min-w-0 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="truncate text-sm font-semibold text-primary">{name}</span>
          <Pill>{kind}</Pill>
        </div>
        <p className="truncate font-mono text-xs text-tertiary" title={detail}>{detail}</p>
      </div>
      <dl className="grid gap-3 text-sm">
        <Row label="Health">
          {health === 'unavailable' ? <Unavailable /> : <Badge size="sm" color={TONE[health.tone]}>{health.label}</Badge>}
        </Row>
        <Row label="Last success"><FactValue fact={lastSuccess} /></Row>
        <Row label="Last error"><FactValue fact={lastError} error /></Row>
      </dl>
      <div className="mt-auto">{test}</div>
    </li>
  )
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[96px_minmax(0,1fr)] items-start gap-2">
      <dt className="text-xs font-medium uppercase tracking-wide text-tertiary">{label}</dt>
      <dd className="min-w-0 text-primary">{children}</dd>
    </div>
  )
}

function Unavailable() {
  return <span className="text-tertiary">{UNAVAILABLE}</span>
}

function FactValue({ fact, error }: { fact: Fact; error?: boolean }) {
  if (fact === 'unavailable') return <Unavailable />
  if (!fact.at) return <span className="text-tertiary">{fact.detail ?? (error ? 'None' : 'Never')}</span>
  return (
    <span className="block min-w-0">
      <span>{formatDate(fact.at)}</span>
      {fact.detail && <span className={cn('block break-words text-xs', error ? 'text-utility-red-700' : 'text-tertiary')}>{fact.detail}</span>}
    </span>
  )
}

function CardGrid({ children }: { children: ReactNode }) {
  return <ul className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{children}</ul>
}

function TestButton({
  name,
  canAdmin,
  disabledReason,
  onTest,
}: {
  name: string
  canAdmin: boolean
  disabledReason?: string
  onTest: () => Promise<void>
}) {
  const [busy, setBusy] = useState(false)
  const reasonId = useId()
  const reason = !canAdmin ? 'Only tenant administrators and integration administrators can run a test.' : disabledReason
  return (
    <div className="space-y-1">
      <Button
        variant="secondary"
        aria-label={`Test ${name}`}
        aria-describedby={reason ? reasonId : undefined}
        disabled={!!reason}
        loading={busy}
        onClick={async () => {
          setBusy(true)
          try {
            await onTest()
          } finally {
            setBusy(false)
          }
        }}
      >
        <Send01 className="size-4" /> Test
      </Button>
      {reason && <p id={reasonId} className="break-words text-xs text-tertiary">{reason}</p>}
    </div>
  )
}

// ---- External provider groups ----

const TERMINAL = new Set(['succeeded', 'partial', 'failed', 'cancelled'])

/** Mirrors the health the CI/CD detail page shows for the same integration. */
export function ciHealth(integration: Integration, operations: IntegrationOperation[], now = Date.now(), supportsPoll = true, documentation = false): Health {
  const latest = operations[0]
  const active = operations.find((operation) => !TERMINAL.has(operation.state))
  if (active) return { label: 'Running', tone: 'neutral' }
  if (latest?.state === 'failed') return { label: 'Error', tone: 'danger' }
  if (latest?.state === 'partial') return { label: 'Partial', tone: 'warning' }
  if (!integration.enabled) return { label: 'Disabled', tone: 'neutral' }
  if (documentation && !hasCurrentSuccessfulTest(integration, operations)) {
    return { label: testHistoryIncomplete(operations) ? 'Test unconfirmed' : 'Untested', tone: 'neutral' }
  }
  if (!supportsPoll) return { label: 'Healthy', tone: 'good' }
  const poll = operations.find((operation) => operation.type === 'poll' && operation.state === 'succeeded')
  const staleAfter = Math.max(integration.pollIntervalSeconds * 2, 600) * 1000
  if (!poll || now - Date.parse(poll.finishedAt ?? poll.updatedAt) > staleAfter) return { label: 'Stale', tone: 'warning' }
  return { label: 'Healthy', tone: 'good' }
}

function ciLastSuccess(operations: IntegrationOperation[], documentation: boolean): CardFact {
  const operation = operations.find((item) => item.state === 'succeeded')
  if (!operation && documentation && testHistoryIncomplete(operations)) return { at: null, detail: 'None in recent history' }
  return operation ? { at: operation.finishedAt ?? operation.updatedAt, detail: operationLabel(operation.type) } : { at: null }
}

function ciLastError(operations: IntegrationOperation[]): CardFact {
  const operation = operations.find((item) => item.state === 'failed' || item.state === 'partial')
  if (!operation) return { at: null }
  return { at: operation.finishedAt ?? operation.updatedAt, detail: operation.errors[0] ?? `${operationLabel(operation.type)} ${operation.state}` }
}

function operationLabel(type: IntegrationOperation['type']) {
  return type === 'test' ? 'Connection test' : type === 'discover' ? 'Discovery' : 'Poll'
}

type ProviderItem = ProviderConnection & {
  operations: IntegrationOperation[] | null
}

const PROVIDER_GROUP: Record<Exclude<ProviderCategory, 'tickets'>, {
  title: string
  icon: ComponentType<{ className?: string }>
  info: string
  manageLabel: string
  loadingLabel: string
  disabledTitle: string
  emptyTitle: string
  emptyHint: (canAdmin: boolean) => string
}> = {
  ci: {
    title: 'CI/CD', icon: Dataflow01,
    info: 'CI/CD and inbound SCM integrations. Poll-capable providers link external runs to Project analyses; inbound-only providers receive authenticated events.',
    manageLabel: 'Manage CI/CD', loadingLabel: 'Loading CI/CD integrations…',
    disabledTitle: 'CI/CD integrations are not enabled on this deployment', emptyTitle: 'No CI/CD integrations yet',
    emptyHint: (canAdmin) => canAdmin ? 'Add a CI/CD or inbound repository connection.' : 'A tenant administrator can add one.',
  },
  documentation: {
    title: 'Documentation', icon: BookOpen01,
    info: 'Publish engagement and assessment reports to Confluence and other documentation spaces.',
    manageLabel: 'Manage documentation', loadingLabel: 'Loading documentation integrations…',
    disabledTitle: 'Documentation integrations are not enabled on this deployment', emptyTitle: 'No documentation integrations yet',
    emptyHint: (canAdmin) => canAdmin ? 'Add a report publishing destination.' : 'A tenant administrator can add one.',
  },
}

function loadOperations(integrationId: string) {
  return api.listIntegrationOperations(integrationId).then(
    (list) => [...list].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)),
    () => null,
  )
}

function ProviderIntegrationGroup({ category, canAdmin, inventory, testBlocked, capability }: {
  category: Exclude<ProviderCategory, 'tickets'>
  canAdmin: boolean
  inventory?: ProviderInventory
  testBlocked?: string | null
  capability?: Capability
}) {
  const copy = PROVIDER_GROUP[category]
  const [items, setItems] = useState<ProviderItem[] | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  useEffect(() => {
    if (inventory?.state !== 'ready') return
    let live = true
    void Promise.all(inventory.connections[category].map(async (connection) => ({
      ...connection,
      operations: await loadOperations(connection.integration.id),
    }))).then((items) => {
      if (live) setItems(items)
    })
    return () => { live = false }
  }, [category, inventory])

  async function test(item: ProviderItem) {
    setNotice(null)
    setError(null)
    try {
      await api.startIntegrationOperation(item.integration.id, 'test')
      setNotice(`Connection test queued for ${item.integration.name}.`)
      const operations = await loadOperations(item.integration.id)
      setItems((current) => current?.map((entry) => entry.integration.id === item.integration.id ? { ...entry, operations } : entry))
    } catch (caught) {
      setError(message(caught))
    }
  }

  return (
    <Group
      title={copy.title}
      icon={copy.icon}
      info={copy.info}
      status={inventory?.state === 'off' ? 'off' : capability?.readiness?.state === 'unavailable'
        ? 'unavailable' : inventory?.state === 'ready' && !testBlocked ? 'on' : 'unknown'}
      manage={inventory?.state === 'off' ? undefined : { to: '/settings/integrations/ci', label: copy.manageLabel }}
    >
      {capability?.readiness && (!testBlocked || !items?.length) && <Notice>{capabilityHint(capability)}</Notice>}
      {notice && <Notice tone="success">{notice}</Notice>}
      {error && <ErrorState message={error} />}
      {inventory?.state === 'off' ? (
        <GroupMessage title={copy.disabledTitle} hint="The server was started without the integrations framework." />
      ) : inventory?.state === 'error' ? (
        <ErrorState message={inventory.error} />
      ) : items === undefined ? (
        <Spinner label={copy.loadingLabel} />
      ) : items.length === 0 ? (
        <GroupMessage title={copy.emptyTitle} hint={copy.emptyHint(canAdmin)} />
      ) : (
        <CardGrid>
          {items.map((item) => {
            const history = item.operations
            const supportsTest = item.provider?.capabilities.includes('test_connection') ?? false
            const supportsPoll = item.provider?.capabilities.includes('read_runs') ?? true
            const running = history?.some((operation) => !TERMINAL.has(operation.state)) ?? false
            return (
              <IntegrationCard
                key={item.integration.id}
                name={item.integration.name}
                kind={item.provider?.name || item.integration.provider}
                detail={item.integration.endpoint}
                health={history ? ciHealth(item.integration, history, Date.now(), supportsPoll, category === 'documentation') : 'unavailable'}
                lastSuccess={history ? ciLastSuccess(history, category === 'documentation') : 'unavailable'}
                lastError={history ? ciLastError(history) : 'unavailable'}
                test={
                  <TestButton
                    name={item.integration.name}
                    canAdmin={canAdmin}
                    disabledReason={
                      !supportsTest ? 'This provider has no connection test.'
                        : !item.integration.credentialConfigured ? 'Add credentials before testing.'
                          : running ? 'An operation is already running.' : testBlocked ?? undefined
                    }
                    onTest={() => test(item)}
                  />
                }
              />
            )
          })}
        </CardGrid>
      )}
    </Group>
  )
}

// ---- Source control ----

const SCM_LABEL: Record<string, string> = { github: 'GitHub', gitlab: 'GitLab', bitbucket: 'Bitbucket', generic: 'Generic' }

function SourceControlGroup({ canAdmin }: { canAdmin: boolean }) {
  const [connectors, setConnectors] = useState<Connector[] | null | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!canAdmin) return
    let live = true
    api.listConnectors().then(
      (list) => { if (live) setConnectors(list) },
      (caught) => { if (live) { setError(message(caught)); setConnectors([]) } },
    )
    return () => {
      live = false
    }
  }, [canAdmin])

  const status: GroupStatus = !canAdmin ? 'restricted' : connectors === null ? 'off' : 'on'
  return (
    <Group
      title="Source control"
      icon={GitBranch01}
      info="Git hosts a server-initiated scan can clone a private repository from. The token is write-only."
      status={status}
      manage={canAdmin && connectors !== null ? { to: '/settings/connectors', label: 'Manage connectors' } : undefined}
    >
      {!canAdmin ? (
        <GroupMessage title="Administrator access required" hint="Only tenant administrators and integration administrators can see source-control connectors." />
      ) : connectors === undefined ? (
        <Spinner label="Loading connectors…" />
      ) : connectors === null ? (
        <GroupMessage title="Connectors are not enabled on this deployment" hint="The server was built or configured without the connector store." />
      ) : (
        <>
          {error && <ErrorState message={error} />}
          {connectors.length === 0 && !error ? (
            <GroupMessage title="No source-control connectors yet" hint="Add one from Manage connectors." />
          ) : (
            <CardGrid>
              {connectors.map((connector) => (
                <IntegrationCard
                  key={connector.id}
                  name={connector.name}
                  kind={SCM_LABEL[connector.provider] ?? connector.provider}
                  detail={`${connector.host} · ${connector.username}`}
                  health="unavailable"
                  lastSuccess="unavailable"
                  lastError="unavailable"
                  test={<p className="text-xs text-tertiary">No connection test for connectors yet. A failed clone shows on the scan.</p>}
                />
              ))}
            </CardGrid>
          )}
        </>
      )}
    </Group>
  )
}

function TicketingGroup({ canAdmin, capabilities, inventory }: { canAdmin: boolean; capabilities: CapabilityIndex; inventory?: ProviderInventory }) {
  const capability = capabilities?.get('ticketing')
  const available = capability?.enabled === true
  const off = inventory?.state === 'off'
  const readiness = capability?.readiness?.state
  const status: GroupStatus = capabilities === undefined ? 'unknown' : !available ? (capability?.planned || !capability ? 'planned' : 'off')
    : !canAdmin ? 'restricted' : off ? 'off' : inventory?.state !== 'ready' ? 'unknown'
      : readiness === 'unknown' || readiness === 'unavailable' ? readiness : 'on'

  return (
    <Group
      title="Ticketing"
      icon={CheckDone01}
      info="Create tickets from findings. Preview each ticket before sending it."
      status={status}
      manage={available && canAdmin && !off ? { to: '/settings/integrations/tickets', label: 'Manage tickets' } : undefined}
    >
      {canAdmin && available && capability?.readiness && !off && <Notice>{capabilityHint(capability)}</Notice>}
      {capabilities !== undefined && !available ? (
        <GroupMessage title={capability?.switch ? 'Ticketing is off' : 'Ticketing is not available in this build yet'} hint={capability?.switch ? capabilityHint(capability) : undefined} />
      ) : !canAdmin ? (
        <GroupMessage title="Administrator access required" hint="Only tenant administrators and integration administrators can view ticket connections." />
      ) : !inventory ? (
        <Spinner label="Loading ticket connections…" />
      ) : inventory.state === 'off' ? (
        <GroupMessage title="Ticket connections are not enabled on this deployment" />
      ) : inventory.state === 'error' ? (
        <ErrorState message={inventory.error} />
      ) : inventory.connections.tickets.length === 0 ? (
        <GroupMessage title="No ticket connections yet" hint="Connect a supported ticket provider to create finding tickets." />
      ) : (
        <CardGrid>
          {inventory.connections.tickets.map(({ integration, provider }) => (
            <IntegrationCard
              key={integration.id}
              name={integration.name}
              kind={provider?.name ?? integration.provider}
              detail={integration.endpoint}
              health={integration.enabled ? { label: 'Configured', tone: 'good' } : { label: 'Disabled', tone: 'neutral' }}
              lastSuccess="unavailable"
              lastError="unavailable"
              test={<p className="text-xs text-tertiary">Preview a finding before creating a ticket.</p>}
            />
          ))}
        </CardGrid>
      )}
    </Group>
  )
}

// ---- Messaging ----

/** Health from the channel's newest deliveries (newest first, as the API returns them). */
export function channelHealth(channel: NotificationChannel, deliveries: NotificationDelivery[]): Health {
  if (!channel.enabled) return { label: 'Disabled', tone: 'neutral' }
  // The worker's own verdict wins over the delivery history: a paused channel sends nothing (#1464).
  if (channel.health?.state === 'paused') return { label: 'Paused', tone: 'danger' }
  const latest = deliveries.find((delivery) => delivery.state !== 'cancelled')
  if (!latest) return { label: 'No deliveries yet', tone: 'neutral' }
  if (latest.state === 'delivered') return { label: 'Healthy', tone: 'good' }
  if (latest.state === 'dead_letter') return { label: 'Failing', tone: 'danger' }
  if (latest.state === 'retrying') return { label: 'Retrying', tone: 'warning' }
  return { label: 'Pending', tone: 'neutral' }
}

function channelLastSuccess(deliveries: NotificationDelivery[]): CardFact {
  const delivery = deliveries.find((item) => item.state === 'delivered')
  return delivery ? { at: delivery.delivered_at ?? delivery.updated_at } : { at: null }
}

/**
 * The newer of the last delivery error and the channel's own health record. A paused channel's
 * failures can be older than the newest 50 deliveries, or their deliveries cancelled, so the
 * delivery page alone would show "None" for a channel that paused on http_404.
 */
export function channelLastError(channel: NotificationChannel, deliveries: NotificationDelivery[]): CardFact {
  const delivery = deliveries.find((item) => !!item.last_error)
  const fromDelivery: CardFact = delivery ? { at: delivery.updated_at, detail: delivery.last_error } : { at: null }
  const health = channel.health
  if (!health?.last_failure_code || !health.last_failure_at) return fromDelivery
  if (fromDelivery.at && new Date(fromDelivery.at) >= new Date(health.last_failure_at)) return fromDelivery
  return { at: health.last_failure_at, detail: health.last_failure_code }
}

interface ChannelItem {
  channel: NotificationChannel
  /** null when the delivery history could not be read. */
  deliveries: NotificationDelivery[] | null
}

function MessagingGroup({ canAdmin, capabilities }: { canAdmin: boolean; capabilities: CapabilityIndex }) {
  const off = disabledCapability(capabilities, 'notifications')
  // Navigation stays open while readiness is unconfirmed, but a test send makes the framework do
  // work. The Alerting page reads the same decision.
  const notifications = capabilities?.get('notifications')
  const testBlocked = capabilityActionBlocked(capabilities, 'notifications')
  const channelTypes = notificationChannelTypes(capabilities)
  const [items, setItems] = useState<ChannelItem[] | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const loadDeliveries = useCallback(
    (channelId: string) => api.notificationDeliveryPage({ channel_id: channelId }).then((page) => page.items ?? [], () => null),
    [],
  )

  useEffect(() => {
    if (off || !canAdmin) return
    let live = true
    ;(async () => {
      try {
        const channels = await api.listNotificationChannels()
        const deliveries = await Promise.all(channels.map((channel) => loadDeliveries(channel.id)))
        if (live) setItems(channels.map((channel, index) => ({ channel, deliveries: deliveries[index] })))
      } catch (caught) {
        if (!live) return
        setError(message(caught))
        setItems([])
      }
    })()
    return () => {
      live = false
    }
  }, [off, canAdmin, loadDeliveries])

  async function test(item: ChannelItem) {
    setNotice(null)
    setError(null)
    try {
      const result = await api.testNotificationChannel(item.channel.id)
      setNotice(`Test delivery queued for ${item.channel.name} (${result.delivery_id}).`)
      const deliveries = await loadDeliveries(item.channel.id)
      setItems((current) => current?.map((entry) => entry.channel.id === item.channel.id ? { ...entry, deliveries } : entry))
    } catch (caught) {
      setError(message(caught))
    }
  }

  const status: GroupStatus = off ? 'off' : !canAdmin ? 'restricted'
    : notifications?.readiness?.state === 'unavailable' ? 'unavailable' : testBlocked ? 'unknown' : 'on'
  return (
    <Group
      title="Messaging"
      icon={BellRinging01}
      info={`Notification channels that deliver alerts to people.${channelTypes?.length ? ` Supported channel types include ${channelTypes.join(', ')}.` : ''}`}
      status={status}
      manage={canAdmin && !off ? { to: '/settings/alerting', label: 'Manage channels' } : undefined}
      links={canAdmin && !off ? [{ to: '/settings/templates', label: 'Message templates' }] : undefined}
    >
      {notifications?.enabled && notifications.readiness && (!testBlocked || !items?.length) && <Notice>{capabilityHint(notifications)}</Notice>}
      {notice && <Notice tone="success">{notice}</Notice>}
      {off ? (
        <GroupMessage title="Notifications are off" hint={capabilityHint(off)} />
      ) : !canAdmin ? (
        <GroupMessage title="Administrator access required" hint="Only tenant administrators and integration administrators can see notification channels and their deliveries." />
      ) : items === undefined ? (
        <Spinner label="Loading notification channels…" />
      ) : (
        <>
          {error && <ErrorState message={error} />}
          {items.length === 0 && !error ? (
            <GroupMessage title="No notification channels yet" hint="Add one from Manage channels." />
          ) : (
            <CardGrid>
              {items.map((item) => {
                const offByOperator = disabledChannelTypeReason(item.channel.type, channelTypes)
                const health = item.deliveries && channelHealth(item.channel, item.deliveries)
                return (
                  <IntegrationCard
                    key={item.channel.id}
                    name={item.channel.name}
                    kind={item.channel.type}
                    detail={item.channel.destination}
                    health={offByOperator ? { label: 'Disabled by operator', tone: 'warning' }
                      : capabilities === undefined && health?.tone === 'good' ? { label: 'Unconfirmed', tone: 'neutral' }
                        : health ?? 'unavailable'}
                    lastSuccess={item.deliveries ? channelLastSuccess(item.deliveries) : 'unavailable'}
                    lastError={item.deliveries ? channelLastError(item.channel, item.deliveries) : 'unavailable'}
                    test={
                      <TestButton
                        name={item.channel.name}
                        canAdmin={canAdmin}
                        disabledReason={offByOperator ??
                          (!item.channel.enabled ? 'Enable the channel on the Alerting page before sending a test.'
                            : item.channel.health?.state === 'paused' ? 'Resume the channel on the Alerting page before sending a test.' : testBlocked ?? undefined)}
                        onTest={() => test(item)}
                      />
                    }
                  />
                )
              })}
            </CardGrid>
          )}
        </>
      )}
    </Group>
  )
}

// ---- SIEM ----

function SIEMGroup({ canAdmin }: { canAdmin: boolean }) {
  const [count, setCount] = useState<number | null | undefined>(undefined)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!canAdmin) return
    let live = true
    api.listSIEMSinks().then(
      (sinks) => { if (live) setCount(sinks?.length ?? null) },
      (caught) => { if (live) setError(message(caught)) },
    )
    return () => { live = false }
  }, [canAdmin])

  return (
    <Group
      title="SIEM"
      icon={ShieldTick}
      info="Export audit and incident events to Splunk HEC, Elasticsearch, or Microsoft Sentinel. Stream status and connection tests are on the SIEM settings page."
      status={!canAdmin ? 'restricted' : error || count === undefined ? 'unknown' : count === null ? 'off' : 'available'}
      manage={canAdmin && count !== null && count !== undefined ? { to: '/settings/siem', label: 'Manage SIEM streams' } : undefined}
    >
      {!canAdmin ? (
        <GroupMessage title="Administrator access required" hint="Only tenant administrators and integration administrators can see SIEM destinations and their status." />
      ) : error ? (
        <ErrorState message={error} />
      ) : count === undefined ? (
        <Spinner label="Loading SIEM streams…" />
      ) : count === null ? (
        <GroupMessage title="SIEM streams are not enabled" hint="This server has no SIEM sink API." />
      ) : (
        <GroupMessage title={count === 0 ? 'No SIEM destinations yet' : `${count} SIEM destination${count === 1 ? '' : 's'} configured`} hint="Manage destinations, stream status and connection tests on the SIEM settings page." />
      )}
    </Group>
  )
}

function formatDate(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date)
}

function message(error: unknown) {
  return error instanceof Error ? error.message : 'An unexpected error occurred.'
}

export default IntegrationsHub
