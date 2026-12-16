import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, type NotificationChannel, type NotificationDelivery } from '../../lib/api'
import { resetCapabilityCache } from '../../lib/capabilities'
import { Sidebar } from '../../components/layout/Sidebar'
import type { Capability, Integration, IntegrationOperation, IntegrationProviderDescriptor } from '../../lib/types'
import { ciHealth } from './integrationHealth'
import { channelLastError, IntegrationsHub } from './IntegrationsHub'
import { channelHealth } from './channelHealth'

vi.mock('../../auth/AuthContext', () => ({ useOptionalAuth: () => null }))

vi.mock('../../lib/api', async () => {
  const client = await vi.importActual<typeof import('../../lib/api/client')>('../../lib/api/client')
  return {
    ApiError: client.ApiError,
    api: {
      me: vi.fn(), listCapabilities: vi.fn(),
      listIntegrationProviders: vi.fn(), listIntegrations: vi.fn(), listIntegrationOperations: vi.fn(), startIntegrationOperation: vi.fn(),
      listConnectors: vi.fn(),
      listNotificationChannels: vi.fn(), notificationDeliveryPage: vi.fn(), testNotificationChannel: vi.fn(),
      listSIEMSinks: vi.fn(),
    },
  }
})

const provider: IntegrationProviderDescriptor = {
  provider: 'jenkins', name: 'Jenkins', description: '', capabilities: ['test_connection', 'discover_pipelines', 'read_runs'],
  configFields: [], secretFields: [{ name: 'token', label: 'Token', kind: 'password', required: true, description: '' }],
}

const integration: Integration = {
  id: 'integration-1', provider: 'jenkins', name: 'Production Jenkins', endpoint: 'https://jenkins.example.com',
  config: {}, allowPrivateNetwork: false, pollIntervalSeconds: 300, enabled: true, archived: false,
  version: 1, connectionRevision: 1, credentialRevision: 1, credentialConfigured: true,
  createdAt: '2026-08-30T10:00:00Z', updatedAt: '2026-08-30T10:00:00Z',
}

const operation = (over: Partial<IntegrationOperation>): IntegrationOperation => ({
  id: 'op', integrationId: integration.id, type: 'test', state: 'succeeded', checkpoint: '',
  counts: { pipelines: 0, runs: 0, linked: 0, unlinked: 0, errors: 0 }, errors: [], pipelines: [],
  jobId: '', actor: 'admin', startedAt: null, finishedAt: '2026-09-01T10:00:00Z',
  createdAt: '2026-09-01T10:00:00Z', updatedAt: '2026-09-01T10:00:00Z', ...over,
})

const channel: NotificationChannel = {
  id: 'channel-1', name: 'Security Slack', type: 'slack', enabled: true, destination: 'hooks.slack.com',
  revision: 1, secret_version: 1, created_at: '2026-09-01T00:00:00Z', updated_at: '2026-09-01T00:00:00Z',
}

const delivery = (over: Partial<NotificationDelivery>): NotificationDelivery => ({
  id: 'delivery', event_id: 'event', channel_id: channel.id, channel_type: 'slack', redrive_fence: 0, matched_rule_ids: [],
  state: 'delivered', attempts: 1, created_at: '2026-09-02T00:00:00Z', updated_at: '2026-09-02T00:00:00Z', ...over,
})

const capability = (over: Partial<Capability> & { key: string }): Capability => ({
  name: over.key, enabled: true, switch: '', requires: [], values: [], planned: false, ...over,
})

function renderHub() {
  return render(<MemoryRouter><IntegrationsHub /></MemoryRouter>)
}

const group = async (name: string) => within(await screen.findByRole('region', { name }))

describe('IntegrationsHub', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    resetCapabilityCache()
    vi.mocked(api.me).mockResolvedValue({ id: 'u', name: 'Admin', role: 'admin' })
    vi.mocked(api.listCapabilities).mockResolvedValue(null)
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([provider])
    vi.mocked(api.listIntegrations).mockResolvedValue([])
    vi.mocked(api.listIntegrationOperations).mockResolvedValue([])
    vi.mocked(api.listConnectors).mockResolvedValue([])
    vi.mocked(api.listNotificationChannels).mockResolvedValue([])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [] })
    vi.mocked(api.listSIEMSinks).mockResolvedValue([])
  })

  it('shows a loading state until permissions and capabilities arrive', () => {
    vi.mocked(api.me).mockReturnValue(new Promise(() => {}))
    renderHub()
    expect(screen.getByText('Loading integrations…')).toBeInTheDocument()
  })

  it('shows an error when permissions cannot be read', async () => {
    vi.mocked(api.me).mockRejectedValueOnce(new Error('session expired'))
    renderHub()
    expect(await screen.findByRole('alert')).toHaveTextContent('session expired')
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await (await group('CI/CD')).findByText('Not configured')).toBeInTheDocument()
  })

  it('reports configured, disabled and failing connections without inferring success from availability', async () => {
    vi.mocked(api.listIntegrations).mockResolvedValue([
      { ...integration, enabled: false }, { ...integration, id: 'backup', name: 'Secondary Jenkins' },
    ])
    vi.mocked(api.listIntegrationOperations).mockImplementation(async (id) =>
      id === 'backup' ? [operation({ state: 'failed', errors: ['Service unavailable'] })] : [])
    renderHub()
    const ci = await group('CI/CD')
    expect(await ci.findByText('2 configured · 1 needs attention · 1 disabled')).toBeInTheDocument()
    expect(ci.getByText('Disabled')).toBeInTheDocument()
    expect(ci.getByText('Service unavailable')).toBeInTheDocument()
    expect(ci.queryByText('Healthy')).not.toBeInTheDocument()
  })

  it('groups integrations by capability in a fixed order', async () => {
    renderHub()
    await screen.findByRole('region', { name: 'CI/CD' })
    const headings = screen.getAllByRole('heading', { level: 2 }).map((heading) => heading.textContent)
    expect(headings).toEqual(['CI/CD', 'Source control', 'Messaging', 'Ticketing', 'Documentation', 'SIEM'])
    expect(await (await group('CI/CD')).findByText('Not configured')).toBeInTheDocument()
    expect(await (await group('Source control')).findByText('Not configured')).toBeInTheDocument()
    expect(await (await group('Messaging')).findByText('Not configured')).toBeInTheDocument()
    // No capability catalog cannot establish that document routes exist, so the older API fallback
    // stays unavailable instead of guessing from the generic integration endpoints.
    expect((await group('Ticketing')).getByText('Ticketing is not available in this build yet')).toBeInTheDocument()
    expect((await group('Documentation')).getByText('Documentation is not available in this build yet')).toBeInTheDocument()
    const siem = await group('SIEM')
    expect(await siem.findByText('Not configured')).toBeInTheDocument()
    expect(screen.queryByText('On')).not.toBeInTheDocument()
    expect(siem.getByRole('button', { name: 'About SIEM' }).parentElement).toHaveTextContent('Syslog TLS')
    expect(screen.getByRole('link', { name: 'Manage CI/CD' })).toHaveAttribute('href', '/settings/integrations/ci?group=ci')
    expect(screen.getByRole('link', { name: 'Manage connectors' })).toHaveAttribute('href', '/settings/connectors')
    expect(screen.getByRole('link', { name: 'Manage channels' })).toHaveAttribute('href', '/settings/alerting')
    expect(screen.getByRole('link', { name: 'Message templates' })).toHaveAttribute('href', '/settings/templates')
    expect(screen.getByRole('link', { name: 'Manage SIEM streams' })).toHaveAttribute('href', '/settings/siem')
  })

  const confluenceProvider: IntegrationProviderDescriptor = {
    provider: 'confluence-cloud', name: 'Confluence Cloud', description: '', capabilities: ['test_connection', 'documents'], configFields: [], secretFields: [],
  }
  const confluence = { ...integration, id: 'confluence-1', name: 'Reports', provider: 'confluence-cloud', endpoint: 'https://example.atlassian.net/wiki' }

  it.each([
    [1, 2, 'Untested'],
    [2, 1, 'Untested'],
    [undefined, undefined, 'Test unconfirmed'],
    [2, 2, 'Healthy'],
  ] as const)('shows documentation health for test revisions %s and %s without hiding history', async (connectionRevision, credentialRevision, health) => {
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({ key: 'docpublish' })])
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([confluenceProvider])
    vi.mocked(api.listIntegrations).mockResolvedValue([{ ...confluence, connectionRevision: 2, credentialRevision: 2 }])
    vi.mocked(api.listIntegrationOperations).mockResolvedValue([operation({ integrationId: confluence.id, connectionRevision, credentialRevision })])
    renderHub()

    const card = within(await screen.findByRole('listitem', { name: 'Reports' }))
    expect(card.getByText('Connection test')).toBeVisible()
    expect(card.getByText(health)).toBeVisible()
  })

  it.each([
    [49, 'Healthy'],
    [50, 'Test unconfirmed'],
  ] as const)('checks the latest 50 operations after %i cancellations on the hub', async (cancelled, health) => {
    const success = operation({ integrationId: confluence.id, connectionRevision: 1, credentialRevision: 1 })
    const history = Array.from({ length: cancelled }, (_, i) => ({ ...success, id: String(i), state: 'cancelled' as const }))
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({ key: 'docpublish' })])
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([confluenceProvider])
    vi.mocked(api.listIntegrations).mockResolvedValue([confluence])
    vi.mocked(api.listIntegrationOperations).mockResolvedValue([...history, success].slice(0, 50))
    renderHub()

    const card = within(await screen.findByRole('listitem', { name: 'Reports' }))
    expect(card.getByText(health)).toBeVisible()
    expect(card.getByText(cancelled === 50 ? 'None in recent history' : 'Connection test')).toBeVisible()
  })

  it.each(['unknown', 'unavailable', 'available'] as const)('gates Test Reports on %s documentation readiness', async (state) => {
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({
      key: 'docpublish', name: 'Documentation publishing',
      readiness: { state, source: 'this_process', reason: 'Recorded observation.', observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 0 },
    })])
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([provider, confluenceProvider])
    vi.mocked(api.listIntegrations).mockResolvedValue([integration, confluence])
    renderHub()

    const test = await screen.findByRole('button', { name: 'Test Reports' })
    const docs = await group('Documentation')
    expect(docs.queryByText('Healthy')).not.toBeInTheDocument()
    expect(docs.getByText(/Recorded observation.*0 seconds/)).toBeVisible()
    expect(await screen.findByRole('button', { name: 'Test Production Jenkins' })).toBeEnabled()
    if (state === 'available') {
      expect(test).toBeEnabled()
    } else {
      expect(test).toBeDisabled()
      expect(test).toHaveAccessibleDescription(/Recorded observation/)
      fireEvent.click(test)
      expect(api.startIntegrationOperation).not.toHaveBeenCalled()
    }
  })

  const jiraProvider: IntegrationProviderDescriptor = {
    provider: 'jira-cloud', name: 'Jira Cloud', description: '', capabilities: ['test_connection', 'tickets'], configFields: [], secretFields: [],
  }
  const jira = { ...integration, id: 'jira-1', name: 'Tickets', provider: 'jira-cloud', endpoint: 'https://example.atlassian.net' }

  it.each([
    ['unknown', 'Unknown'], ['unavailable', 'Unavailable'], ['available', '1 configured'], ['legacy', '1 configured'],
  ] as const)('reports %s ticket readiness while preserving inventory and management', async (state, label) => {
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({
      key: 'ticketing', name: 'Ticketing',
      readiness: state === 'legacy' ? undefined : {
        state, source: 'this_process', reason: 'Ticket worker observation.', observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 7,
      },
    })])
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([jiraProvider])
    vi.mocked(api.listIntegrations).mockResolvedValue([jira])
    renderHub()
    const tickets = await group('Ticketing')
    expect(await tickets.findByRole('listitem', { name: 'Tickets' })).toBeVisible()
    expect(tickets.getByRole('link', { name: 'Manage tickets' })).toHaveAttribute('href', '/settings/integrations/tickets')
    expect(tickets.getByText(label)).toBeVisible()
    if (state !== 'legacy') expect(tickets.getByText(/Ticket worker observation.*7 seconds/)).toBeVisible()
    if (state === 'unknown' || state === 'unavailable') expect(tickets.queryByText('On')).not.toBeInTheDocument()
  })

  it('retains ticket inventory with Unknown status during a catalog failure', async () => {
    vi.mocked(api.listCapabilities).mockRejectedValueOnce(new Error('network down'))
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([jiraProvider])
    vi.mocked(api.listIntegrations).mockResolvedValue([jira])
    renderHub()
    const ticketing = await group('Ticketing')
    expect(ticketing.getByText('Unknown')).toBeVisible()
    expect(await ticketing.findByRole('listitem', { name: 'Tickets' })).toBeVisible()
    expect(ticketing.queryByText('Not available yet')).not.toBeInTheDocument()
    expect(ticketing.queryByRole('link', { name: 'Manage tickets' })).not.toBeInTheDocument()
  })

  it('keeps keyboard focus on Refresh during and after a delayed catalog request', async () => {
    const user = userEvent.setup()
    renderHub()
    const refresh = await screen.findByRole('button', { name: 'Refresh' })
    let finish!: (catalog: Capability[]) => void
    vi.mocked(api.listCapabilities).mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))

    refresh.focus()
    await user.keyboard('{Enter}')
    expect(screen.getByText('Loading integrations…')).toBeVisible()
    expect(refresh).toHaveFocus()
    expect(refresh).toHaveAttribute('aria-disabled', 'true')
    await user.keyboard('{Enter}')
    expect(api.listCapabilities).toHaveBeenCalledTimes(2)
    expect(api.listIntegrations).toHaveBeenCalledTimes(2)
    expect(api.listIntegrationProviders).toHaveBeenCalledTimes(2)
    expect(screen.queryByRole('region', { name: 'Documentation' })).not.toBeInTheDocument()

    finish([capability({ key: 'docpublish' })])
    expect(await screen.findByRole('link', { name: 'Manage documentation' })).toBeVisible()
    expect(refresh).toHaveFocus()
    expect(refresh).not.toHaveAttribute('aria-disabled', 'true')
    expect(api.listIntegrations).toHaveBeenCalledTimes(2)
    expect(api.listIntegrationProviders).toHaveBeenCalledTimes(2)
  })

  it('updates the mounted sidebar from the same catalog request on Refresh', async () => {
    const fleet = capability({ key: 'fleet', name: 'Fleet', enabled: false, switch: 'SYNAPSE_FLEET_ENABLED' })
    vi.mocked(api.listCapabilities).mockResolvedValueOnce([fleet]).mockResolvedValue([{ ...fleet, enabled: true }])
    render(<MemoryRouter><Sidebar /><IntegrationsHub /></MemoryRouter>)
    expect(await screen.findByRole('button', { name: /^Fleet\./ })).toHaveAttribute('aria-disabled', 'true')
    fireEvent.click(await screen.findByRole('button', { name: 'Refresh' }))
    expect(await screen.findByRole('link', { name: 'Fleet' })).toHaveAttribute('href', '/fleet')
    expect(api.listCapabilities).toHaveBeenCalledTimes(2)
  })

  it('groups connections by the provider catalog and reads the inventory once per refresh', async () => {
    const notion = { ...confluence, id: 'notion-1', provider: 'notion', name: 'Notion workspace' }
    const inbound = { ...integration, id: 'gitlab-1', provider: 'gitlab', name: 'GitLab webhook' }
    const orphan = { ...integration, id: 'orphan-1', provider: 'unregistered', name: 'Unregistered connection' }
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({ key: 'docpublish', name: 'Documentation publishing' }), capability({ key: 'ticketing', name: 'Ticketing' })])
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([
      provider, confluenceProvider, jiraProvider,
      { ...confluenceProvider, provider: 'notion', name: 'Notion' },
      { ...provider, provider: 'gitlab', capabilities: [] },
    ])
    vi.mocked(api.listIntegrations).mockResolvedValue([integration, confluence, notion, jira, inbound, orphan])
    renderHub()

    const documentation = await group('Documentation')
    const documentationCard = await documentation.findByRole('listitem', { name: 'Reports' })
    expect(documentationCard).toBeInTheDocument()
    expect(within(documentationCard).getByText('Untested')).toBeInTheDocument()
    expect(within(documentationCard).getByRole('button', { name: 'Test Reports' })).toBeEnabled()
    expect(documentation.getByRole('link', { name: 'Manage documentation' })).toHaveAttribute('href', '/settings/integrations/ci?group=documentation')
    const ci = await group('CI/CD')
    expect(await ci.findByRole('listitem', { name: 'Production Jenkins' })).toBeInTheDocument()
    expect(documentation.getByRole('listitem', { name: 'Notion workspace' })).toBeInTheDocument()
    expect(ci.getByRole('listitem', { name: 'GitLab webhook' })).toBeInTheDocument()
    expect(ci.getByRole('listitem', { name: 'Unregistered connection' })).toBeInTheDocument()
    expect(ci.queryByRole('listitem', { name: 'Reports' })).not.toBeInTheDocument()
    expect(ci.queryByRole('listitem', { name: 'Notion workspace' })).not.toBeInTheDocument()
    expect(ci.queryByRole('listitem', { name: 'Tickets' })).not.toBeInTheDocument()
    expect((await group('Ticketing')).getByRole('listitem', { name: 'Tickets' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Ticket connections' })).toHaveAttribute('href', '/settings/integrations/ci?group=ticketing')
    expect(api.listIntegrationProviders).toHaveBeenCalledTimes(1)
    expect(api.listIntegrations).toHaveBeenCalledTimes(1)

    vi.mocked(api.listIntegrations).mockResolvedValue([notion])
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await (await group('CI/CD')).findByText('Not configured')).toBeInTheDocument()
    expect(await (await group('Documentation')).findByRole('listitem', { name: 'Notion workspace' })).toBeInTheDocument()
    expect(api.listIntegrationProviders).toHaveBeenCalledTimes(2)
    expect(api.listIntegrations).toHaveBeenCalledTimes(2)
  })

  it('renders a CI/CD card from the integration and its operation history, and tests it', async () => {
    vi.mocked(api.listIntegrations).mockResolvedValue([integration, { ...integration, id: 'archived', name: 'Old Jenkins', archived: true }])
    vi.mocked(api.listIntegrationOperations).mockResolvedValue([
      operation({ id: 'poll-ok', type: 'poll', finishedAt: '2026-09-01T09:00:00Z', createdAt: '2026-09-01T09:00:00Z' }),
      operation({ id: 'test-failed', state: 'failed', errors: ['Jenkins answered 401'], finishedAt: '2026-09-02T09:00:00Z', createdAt: '2026-09-02T09:00:00Z' }),
    ])
    vi.mocked(api.startIntegrationOperation).mockResolvedValue(operation({ id: 'queued', state: 'queued' }))
    renderHub()

    const card = within(await screen.findByRole('listitem', { name: 'Production Jenkins' }))
    expect(screen.queryByRole('listitem', { name: 'Old Jenkins' })).not.toBeInTheDocument()
    expect(card.getByText('Jenkins')).toBeInTheDocument()
    expect(card.getByText('https://jenkins.example.com')).toBeInTheDocument()
    expect(card.getByText('Error')).toBeInTheDocument()
    expect(card.getByText('Poll')).toBeInTheDocument()
    expect(card.getByText('Jenkins answered 401')).toBeInTheDocument()

    fireEvent.click(card.getByRole('button', { name: 'Test Production Jenkins' }))
    await waitFor(() => expect(api.startIntegrationOperation).toHaveBeenCalledWith('integration-1', 'test'))
    expect(await screen.findByText('Connection test queued for Production Jenkins.')).toBeInTheDocument()
    expect(api.listIntegrationOperations).toHaveBeenCalledTimes(2)
  })

  it('keeps a CI/CD card when its history cannot be read, marking the fields unavailable', async () => {
    vi.mocked(api.listIntegrations).mockResolvedValue([{ ...integration, credentialConfigured: false }])
    vi.mocked(api.listIntegrationOperations).mockRejectedValue(new Error('boom'))
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: 'Production Jenkins' }))
    expect(card.getAllByText('Not reported by this integration')).toHaveLength(3)
    expect(card.getByRole('button', { name: 'Test Production Jenkins' })).toBeDisabled()
    expect(card.getByText('Add credentials before testing.')).toBeInTheDocument()
  })

  it('says CI/CD is off when the integrations routes are absent, and shows other load errors', async () => {
    vi.mocked(api.listIntegrations).mockRejectedValue(new ApiError(404, 'not found'))
    vi.mocked(api.listNotificationChannels).mockRejectedValue(new ApiError(500, 'channel store unavailable'))
    renderHub()
    expect(await (await group('CI/CD')).findByText('CI/CD integrations are not enabled on this deployment')).toBeInTheDocument()
    expect(await (await group('Messaging')).findByRole('alert')).toHaveTextContent('channel store unavailable')
    expect(screen.queryByRole('link', { name: 'Manage CI/CD' })).not.toBeInTheDocument()
  })

  it('renders source-control connectors with health, success and error unavailable', async () => {
    vi.mocked(api.listConnectors).mockResolvedValue([
      { id: 'c1', name: 'Prod GitHub', provider: 'github', host: 'github.com', username: 'x-access-token', authKind: 'token', apiBase: '', createdAt: '', updatedAt: '' },
    ])
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: 'Prod GitHub' }))
    expect(card.getByText('GitHub')).toBeInTheDocument()
    expect(card.getAllByText('Not reported by this integration')).toHaveLength(3)
    expect(card.queryByRole('button')).not.toBeInTheDocument()
  })

  it('says source control is off when the connector store is absent', async () => {
    vi.mocked(api.listConnectors).mockResolvedValue(null)
    renderHub()
    expect(await (await group('Source control')).findByText('Connectors are not enabled on this deployment')).toBeInTheDocument()
  })

  it('shows SIEM as off when the sink API is absent', async () => {
    vi.mocked(api.listSIEMSinks).mockResolvedValue(null)
    renderHub()
    expect(await (await group('SIEM')).findByText('SIEM streams are not enabled')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Manage SIEM streams' })).not.toBeInTheDocument()
  })

  it('renders a messaging card from channel deliveries and sends a test', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue([
      capability({ key: 'notifications', switch: 'SYNAPSE_NOTIFICATIONS_ENABLED' }),
      capability({ key: 'notifications.channel_types', values: ['webhook', 'slack', 'email'] }),
    ])
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({
      items: [
        delivery({ id: 'd2', state: 'delivered', delivered_at: '2026-09-03T00:00:00Z' }),
        delivery({ id: 'd1', state: 'dead_letter', last_error: 'slack answered 404', updated_at: '2026-09-02T00:00:00Z' }),
      ],
    })
    vi.mocked(api.testNotificationChannel).mockResolvedValue({ delivery_id: 'd3', state: 'pending' })
    renderHub()

    const card = within(await screen.findByRole('listitem', { name: 'Security Slack' }))
    expect(api.notificationDeliveryPage).toHaveBeenCalledWith({ channel_id: 'channel-1' })
    expect(card.getByText('Healthy')).toBeInTheDocument()
    expect(card.getByText('slack answered 404')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'About Messaging' }).parentElement).toHaveTextContent('Supported channel types include webhook, slack, email.')

    fireEvent.click(card.getByRole('button', { name: 'Test Security Slack' }))
    await waitFor(() => expect(api.testNotificationChannel).toHaveBeenCalledWith('channel-1'))
    expect(await screen.findByText('Test delivery queued for Security Slack (d3).')).toBeInTheDocument()
  })

  it('blocks Test on a switched-off channel while preserving its history', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{ ...channel, enabled: false }])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [delivery({ last_error: 'Past delivery failure' })] })
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: 'Security Slack' }))
    expect(card.getByText('Past delivery failure')).toBeVisible()
    const test = card.getByRole('button', { name: 'Test Security Slack' })
    expect(test).toBeDisabled()
    expect(test).toHaveAccessibleDescription(/enable the channel/i)
    fireEvent.click(test)
    expect(api.testNotificationChannel).not.toHaveBeenCalled()
  })

  it('shows a paused channel as Paused even when its last delivery succeeded', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({ key: 'notifications', switch: 'SYNAPSE_NOTIFICATIONS_ENABLED' })])
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{
      ...channel,
      health: { state: 'paused', paused_at: '2026-09-04T00:00:00Z', paused_reason: 'consecutive_permanent_failures', consecutive_failures: 5, last_failure_code: 'destination_blocked' },
    }])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [delivery({ state: 'delivered' })] })
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: 'Security Slack' }))
    expect(card.getByText('Paused · Not sending')).toBeInTheDocument()
    expect(card.queryByText('Healthy')).not.toBeInTheDocument()
  })

  it('retains the worker verdict when delivery history is unavailable', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{
      ...channel, health: { state: 'paused', consecutive_failures: 5, last_failure_at: '2026-09-03T00:00:00Z', last_failure_code: 'http_404' },
    }])
    vi.mocked(api.notificationDeliveryPage).mockRejectedValue(new Error('history unavailable'))
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: channel.name }))
    expect(card.getByText('Paused · Not sending')).toBeInTheDocument()
    expect(card.getByText('http_404')).toBeInTheDocument()
    expect(card.getByRole('button', { name: 'Test Security Slack' })).toBeDisabled()
  })

  it('honors the deployment channel list ahead of older successful deliveries', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({ key: 'notifications.channel_types', values: ['email'] })])
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [delivery({})] })
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: channel.name }))
    expect(card.getByText('Disabled by operator')).toBeInTheDocument()
    expect(card.queryByText('Healthy')).not.toBeInTheDocument()
    expect(card.getByRole('button', { name: 'Test Security Slack' })).toBeDisabled()
  })

  it.each([1, 2, 3, 7])('shows each of %i channels once with its masked destination and delivery status', async (count) => {
    const channels = Array.from({ length: count }, (_, index) => ({
      ...channel, id: String(index), name: 'Operations and incident response ' + index, destination: 'hooks.slack.com/…' + index,
    }))
    vi.mocked(api.listNotificationChannels).mockResolvedValue(channels)
    renderHub()
    const messaging = await group('Messaging')
    expect(await messaging.findAllByRole('listitem')).toHaveLength(count)
    for (const item of channels) {
      const row = within(messaging.getByRole('listitem', { name: item.name }))
      expect(row.getByText(item.destination)).toBeInTheDocument()
      expect(row.getByText('No deliveries yet')).toBeInTheDocument()
    }
    expect(messaging.queryByText('Not configured')).not.toBeInTheDocument()
  })

  describe('messaging test send gated on notifications readiness', () => {
    async function messagingCard(catalog: Capability[]) {
      vi.mocked(api.listCapabilities).mockResolvedValue(catalog)
      vi.mocked(api.listNotificationChannels).mockResolvedValue([channel])
      vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [delivery({ state: 'delivered' })] })
      renderHub()
      return within(await screen.findByRole('listitem', { name: 'Security Slack' }))
    }

    it('keeps the card but blocks Test while readiness is unknown', async () => {
      const card = await messagingCard([capability({
        key: 'notifications', name: 'Tenant notifications', switch: 'SYNAPSE_NOTIFICATIONS_ENABLED',
        readiness: {
          state: 'unknown', source: 'none', reason: 'Work runs on synapse-worker; this server records no worker readiness.',
          observedAt: '', observedAgeSeconds: null,
        },
      })])
      expect(card.getByText('Healthy')).toBeInTheDocument()
      const test = card.getByRole('button', { name: 'Test Security Slack' })
      expect(test).toBeDisabled()
      expect(card.getByText(/Notification delivery .*readiness is unconfirmed/)).toBeVisible()
      expect(test).toHaveAccessibleDescription(/readiness is unconfirmed/)
      fireEvent.click(test)
      expect(api.testNotificationChannel).not.toHaveBeenCalled()
    })

    it('shows an operator-disabled channel instead of Healthy and preserves the last success', async () => {
      const card = await messagingCard([
        capability({ key: 'notifications' }),
        capability({ key: 'notifications.channel_types', values: ['webhook'] }),
      ])
      expect(card.queryByText('Healthy')).not.toBeInTheDocument()
      expect(card.getByText('Disabled by operator')).toBeVisible()
      const lastSuccess = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(delivery({}).updated_at))
      expect(card.getByText(lastSuccess)).toBeVisible()
      const test = card.getByRole('button', { name: 'Test Security Slack' })
      expect(test).toBeDisabled()
      expect(test).toHaveAccessibleDescription(/operator disabled slack/i)
      fireEvent.click(test)
      expect(api.testNotificationChannel).not.toHaveBeenCalled()
    })

    it('does not infer Slack recovery from delivery history when Refresh loses the catalog', async () => {
      const enabled = capability({ key: 'notifications' })
      const slack = await messagingCard([enabled, capability({ key: 'notifications.channel_types', values: ['email'] })])
      expect(slack.getByText('Disabled by operator')).toBeVisible()

      vi.mocked(api.listCapabilities).mockRejectedValueOnce(new Error('Catalog failed'))
        .mockResolvedValue([enabled, capability({ key: 'notifications.channel_types', values: ['slack'] })])
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
      const unknown = within(await screen.findByRole('listitem', { name: 'Security Slack' }))
      expect(unknown.queryByText('Healthy')).not.toBeInTheDocument()
      expect(unknown.getByText('Unconfirmed')).toBeVisible()
      expect(unknown.getByRole('button', { name: 'Test Security Slack' })).toBeDisabled()
      expect(unknown.getByRole('button', { name: 'Test Security Slack' })).toHaveAccessibleDescription(/catalog is unavailable/i)

      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
      const recovered = within(await screen.findByRole('listitem', { name: 'Security Slack' }))
      expect(recovered.getByText('Healthy')).toBeVisible()
      expect(recovered.getByRole('button', { name: 'Test Security Slack' })).toBeEnabled()
      expect(api.testNotificationChannel).not.toHaveBeenCalled()
    })

    it('blocks Test when the catalog is present but does not list notifications', async () => {
      const card = await messagingCard([capability({ key: 'notifications.channel_types', values: ['slack'] })])
      const test = card.getByRole('button', { name: 'Test Security Slack' })
      expect(test).toBeDisabled()
      expect(card.getByText(/does not list notifications/)).toBeInTheDocument()
      fireEvent.click(test)
      expect(api.testNotificationChannel).not.toHaveBeenCalled()
    })

    it('keeps enabled messaging history visible when delivery is unavailable', async () => {
      const card = await messagingCard([capability({
        key: 'notifications', readiness: {
          state: 'unavailable', source: 'this_process', reason: 'Delivery is unavailable.',
          observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 25,
        },
      })])
      const messaging = await group('Messaging')
      expect(messaging.queryByText('Off')).not.toBeInTheDocument()
      expect(messaging.getByText('Unavailable')).toBeVisible()
      expect(card.getByRole('button', { name: 'Test Security Slack' })).toHaveAccessibleDescription(/Delivery is unavailable.*25 seconds/)
      expect(card.getByRole('button', { name: 'Test Security Slack' })).toBeDisabled()
    })

    it('retries a failed catalog with Refresh while keeping the other connections available', async () => {
      vi.mocked(api.listCapabilities).mockRejectedValueOnce(new Error('network down'))
      vi.mocked(api.listIntegrations).mockResolvedValue([integration])
      const card = await messagingCard([capability({ key: 'notifications' })])
      expect(card.getByRole('button', { name: 'Test Security Slack' })).toBeDisabled()
      expect(card.getByRole('button', { name: 'Test Security Slack' })).toHaveAccessibleDescription(/catalog is unavailable/i)
      expect(await screen.findByRole('button', { name: 'Test Production Jenkins' })).toBeEnabled()
      fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
      await waitFor(() => expect(screen.getByRole('button', { name: 'Test Security Slack' })).toBeEnabled())
    })

    it('offers Test when readiness is reported available', async () => {
      const card = await messagingCard([capability({
        key: 'notifications', switch: 'SYNAPSE_NOTIFICATIONS_ENABLED',
        readiness: {
          state: 'available', source: 'this_process', reason: 'Wired in this API process at startup.',
          observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 0,
        },
      })])
      expect(card.getByRole('button', { name: 'Test Security Slack' })).toBeEnabled()
    })

    it('offers Test when the server predates readiness', async () => {
      const card = await messagingCard([capability({ key: 'notifications', switch: 'SYNAPSE_NOTIFICATIONS_ENABLED' })])
      expect(card.getByRole('button', { name: 'Test Security Slack' })).toBeEnabled()
    })
  })

  it('shows a disabled capability as off with its switch and durable persistence as required for documentation', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue([
      capability({ key: 'notifications', name: 'Tenant notifications', enabled: false, switch: 'SYNAPSE_NOTIFICATIONS_ENABLED' }),
      capability({ key: 'ticketing', name: 'Ticketing', enabled: false, planned: true }),
      capability({ key: 'docpublish', name: 'Documentation publishing', enabled: false, planned: false }),
    ])
    renderHub()
    const messaging = await group('Messaging')
    expect(messaging.getByText('Notifications are off')).toBeInTheDocument()
    expect(messaging.getByText(/Set SYNAPSE_NOTIFICATIONS_ENABLED=true/)).toBeInTheDocument()
    expect(messaging.getByText('Off')).toBeInTheDocument()
    expect(api.listNotificationChannels).not.toHaveBeenCalled()

    const ticketing = await group('Ticketing')
    expect(ticketing.getByText('Ticketing is not available in this build yet')).toBeInTheDocument()
    expect(ticketing.getByText('Not available yet')).toBeInTheDocument()
    expect((await group('Documentation')).getByText('Documentation is off')).toBeInTheDocument()
    expect((await group('Documentation')).getByText('This deployment needs durable PostgreSQL persistence before documentation publishing is available.')).toBeInTheDocument()
  })

  // #1358: everything the hub reads or tests needs manage_integrations, which integration_admin holds.
  it('shows an integration_admin every group and lets them run a test', async () => {
    vi.mocked(api.me).mockResolvedValue({ id: 'u', name: 'Integrator', role: 'integration_admin' })
    vi.mocked(api.listCapabilities).mockResolvedValue([
      capability({ key: 'docpublish' }), capability({ key: 'ticketing' }), capability({ key: 'notifications' }),
    ])
    vi.mocked(api.listIntegrations).mockResolvedValue([integration])
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: 'Production Jenkins' }))
    expect(card.getByRole('button', { name: 'Test Production Jenkins' })).toBeEnabled()
    expect(screen.getByRole('link', { name: 'Manage CI/CD' })).toHaveAttribute('href', '/settings/integrations/ci?group=ci')
    expect(screen.getByRole('link', { name: 'Manage documentation' })).toHaveAttribute('href', '/settings/integrations/ci?group=documentation')
    expect(await (await group('Source control')).findByText('Not configured')).toBeInTheDocument()
    expect(await (await group('Messaging')).findByText('Not configured')).toBeInTheDocument()
    expect(await (await group('SIEM')).findByText('Not configured')).toBeInTheDocument()
    expect(screen.queryByText('Administrator access required')).not.toBeInTheDocument()
    expect(api.listConnectors).toHaveBeenCalled()
    expect(api.listNotificationChannels).toHaveBeenCalled()
    expect(api.listSIEMSinks).toHaveBeenCalled()
  })

  it.each(['member', 'readonly'] as const)('lets %s view CI/CD and documentation without calling admin-only APIs', async (role) => {
    vi.mocked(api.me).mockResolvedValue({ id: 'u', name: 'Viewer', role })
    vi.mocked(api.listCapabilities).mockResolvedValue([capability({ key: 'docpublish' }), capability({ key: 'ticketing' })])
    vi.mocked(api.listIntegrations).mockResolvedValue([integration])
    renderHub()
    const card = within(await screen.findByRole('listitem', { name: 'Production Jenkins' }))
    expect(screen.getByRole('link', { name: 'View CI/CD' })).toHaveAttribute('href', '/settings/integrations/ci?group=ci')
    expect(screen.getByRole('link', { name: 'View documentation' })).toHaveAttribute('href', '/settings/integrations/ci?group=documentation')
    expect(screen.queryByRole('link', { name: /^Manage / })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Ticket connections' })).not.toBeInTheDocument()
    expect(card.getByRole('button', { name: 'Test Production Jenkins' })).toBeDisabled()
    expect(card.getByText('Only tenant administrators and integration administrators can run a test.')).toBeInTheDocument()
    expect((await group('Source control')).getByText('Administrator access required')).toBeInTheDocument()
    expect((await group('Messaging')).getByText('Administrator access required')).toBeInTheDocument()
    const ticketing = await group('Ticketing')
    expect(ticketing.getByText('Administrator access required')).toBeInTheDocument()
    expect(ticketing.getByText(/manage ticket settings\. You can view ticket connections in Connections\./)).toBeInTheDocument()
    expect((await group('SIEM')).getByText('Administrator access required')).toBeInTheDocument()
    expect(api.listConnectors).not.toHaveBeenCalled()
    expect(api.listNotificationChannels).not.toHaveBeenCalled()
    expect(api.listSIEMSinks).not.toHaveBeenCalled()
  })
})

describe('health derivation', () => {
  const now = Date.parse('2026-09-01T10:05:00Z')

  it('matches the CI/CD detail page', () => {
    const poll = operation({ type: 'poll', finishedAt: '2026-09-01T10:00:00Z' })
    expect(ciHealth(integration, [poll], now).label).toBe('Healthy')
    expect(ciHealth(integration, [], now).label).toBe('Stale')
    expect(ciHealth(integration, [], now, false).label).toBe('Enabled')
    expect(ciHealth({ ...integration, enabled: false }, [], now, false).label).toBe('Disabled')
    expect(ciHealth(integration, [operation({ state: 'running' }), poll], now).label).toBe('Running')
    expect(ciHealth(integration, [operation({ state: 'partial' })], now).label).toBe('Stale')
    expect(ciHealth(integration, [operation({ state: 'partial' }), poll], now).label).toBe('Partial')
  })

  it('reads the newest non-cancelled delivery for a channel', () => {
    expect(channelHealth(channel, null, []).label).toBe('No deliveries yet')
    expect(channelHealth({ ...channel, enabled: false }, null, [delivery({})]).label).toBe('Disabled')
    expect(channelHealth(channel, null, [delivery({ state: 'cancelled' }), delivery({ state: 'dead_letter' })]).label).toBe('Failing')
    expect(channelHealth(channel, null, [delivery({ state: 'retrying' })]).label).toBe('Retrying')
  })

  it('distinguishes the configured state from a checked but empty history', () => {
    expect(channelHealth(channel, null)).toEqual({ label: 'Enabled', tone: 'neutral' })
    expect(channelHealth(channel, [], [delivery({})]).label).toBe('Disabled by operator')
    expect(channelHealth(channel, null, null).label).toBe('History unavailable')
    expect(channelHealth({ ...channel, health: { state: 'active', consecutive_failures: 0 } }, null, []).label).toBe('No deliveries yet')
  })

  it('reads the worker pause before the delivery history', () => {
    const paused = { ...channel, health: { state: 'paused' as const, consecutive_failures: 5 } }
    expect(channelHealth(paused, null, [delivery({ state: 'delivered' })])).toEqual({ label: 'Paused · Not sending', tone: 'danger' })
    expect(channelHealth({ ...paused, enabled: false }, null, []).label).toBe('Disabled')
    expect(channelHealth({ ...channel, health: { state: 'active', consecutive_failures: 2 } }, null, [delivery({})]).label).toBe('Healthy')
  })

  it('shows the failure that paused a channel when the delivery page has no newer error', () => {
    const paused = {
      ...channel,
      health: { state: 'paused' as const, consecutive_failures: 5, last_failure_code: 'http_404', last_failure_at: '2026-09-03T00:00:00Z' },
    }
    expect(channelLastError(paused, [])).toEqual({ at: '2026-09-03T00:00:00Z', detail: 'http_404' })
    // An older delivery error loses to the health record; a newer one wins.
    expect(channelLastError(paused, [delivery({ last_error: 'http_503', updated_at: '2026-09-02T00:00:00Z' })]).detail).toBe('http_404')
    expect(channelLastError(paused, [delivery({ last_error: 'http_503', updated_at: '2026-09-04T00:00:00Z' })]).detail).toBe('http_503')
    expect(channelLastError(channel, [])).toEqual({ at: null })
  })
})
