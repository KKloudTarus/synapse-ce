import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { NotificationChannel, NotificationEventSpec, NotificationRule, NotificationRuleFilter } from '../../lib/api'
import { loadCapabilities, useCapabilities } from '../../lib/capabilities'
import { renderAlerting } from './Alerting.testUtils'

// #1792: the deployment-wide legacy incident webhook is gone in 0.6.0, so an incident.created rule is the
// only incident alert path. The rule form saves it without any overlap acknowledgement, even when an
// older server still reports the retired legacy_alert_webhook capability.

vi.mock('../../lib/api', () => ({
  api: {
    me: vi.fn(),
    listNotificationEventTypes: vi.fn(),
    listNotificationChannels: vi.fn(),
    listNotificationRules: vi.fn(),
    updateNotificationRule: vi.fn(),
    // incident.created declares engagement_ids, so the rule form mounts the engagement picker.
    listEngagements: vi.fn(),
    notificationDeliveryPage: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
}))

// loadCapabilities decides whether notifications are on (#1350); useCapabilities returns a stale
// legacy_alert_webhook entry to prove the page ignores it. The pure helpers stay real.
vi.mock('../../lib/capabilities', async (original) => ({
  ...(await original<typeof import('../../lib/capabilities')>()),
  loadCapabilities: vi.fn(),
  useCapabilities: vi.fn(),
}))

function eventSpec(type: string, label: string, filters: NotificationRuleFilter[]): NotificationEventSpec {
  return {
    type, label, filters, operator_only: false,
    schema_version: 1, subject_kind: 'subject', max_data_class: 'summary', mandatory: false,
    has_engagement: filters.includes('engagement_ids'), has_severity: filters.includes('min_severity'),
    has_team: filters.includes('team_ids'), has_lead_time: filters.includes('lead_time_seconds'),
    variables: [],
  }
}
const catalog = [
  eventSpec('incident.created', 'Incident created', ['min_severity', 'engagement_ids']),
  eventSpec('scan.completed', 'Scan completed', ['engagement_ids']),
]

const channel: NotificationChannel = {
  id: 'ch-1',
  name: 'SOC webhook',
  type: 'webhook',
  enabled: true,
  destination: 'https://hooks.example.test',
  revision: 1,
  secret_version: 1,
  created_at: '2026-09-01T00:00:00Z',
  updated_at: '2026-09-01T00:00:00Z',
}

function rule(eventType: NotificationRule['event_type']): NotificationRule {
  return {
    id: 'rule-1',
    name: 'Incidents to SOC',
    enabled: true,
    event_type: eventType,
    channel_ids: [channel.id],
    min_severity: 'high',
    revision: 3,
  } as NotificationRule
}

function staleLegacyCapability() {
  vi.mocked(useCapabilities).mockReturnValue(
    new Map([
      [
        'legacy_alert_webhook',
        {
          key: 'legacy_alert_webhook',
          name: 'Legacy incident alert webhook (deprecated)',
          enabled: true,
          switch: 'SYNAPSE_ALERT_WEBHOOK_URL',
          requires: [],
          values: [],
          planned: false,
        },
      ],
    ]),
  )
}

async function editRule(eventType: NotificationRule['event_type']) {
  vi.mocked(api.listNotificationRules).mockResolvedValue([rule(eventType)])
  renderAlerting('rules')
  fireEvent.click(await screen.findByRole('button', { name: 'Edit rule' }))
  return screen.findByRole('button', { name: /Save rule/ })
}

describe('Alerting after the legacy incident webhook removal', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.me).mockResolvedValue({ role: 'admin' } as never)
    vi.mocked(loadCapabilities).mockResolvedValue(null)
    vi.mocked(api.listNotificationEventTypes).mockResolvedValue(catalog)
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [] } as never)
    vi.mocked(api.updateNotificationRule).mockResolvedValue(rule('incident.created'))
    vi.mocked(api.listEngagements).mockResolvedValue([])
    staleLegacyCapability()
  })

  it('shows no legacy webhook card or test alert action', async () => {
    await editRule('incident.created')
    expect(screen.queryByText('Legacy incident webhook')).toBeNull()
    expect(screen.queryByRole('button', { name: /Send test alert/ })).toBeNull()
    expect(screen.queryByText(/SYNAPSE_ALERT_WEBHOOK/)).toBeNull()
  })

  it('saves an incident.created rule without an overlap acknowledgement', async () => {
    const save = await editRule('incident.created')
    expect(screen.queryByText('The legacy incident webhook is also configured')).toBeNull()
    expect(screen.queryByRole('checkbox', { name: /delivered through both paths/ })).toBeNull()
    expect(save).toBeEnabled()
    fireEvent.click(save)
    await waitFor(() =>
      expect(api.updateNotificationRule).toHaveBeenCalledWith(
        'rule-1',
        expect.objectContaining({ event_type: 'incident.created', revision: 3 }),
      ),
    )
  })
})
