import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError } from '../../lib/api'
import type { NotificationEventSpec, NotificationRuleFilter } from '../../lib/api'
import { resetCapabilityCache } from '../../lib/capabilities'
import { openNewChannel, renderAlerting } from './Alerting.testUtils'

vi.mock('../../lib/api', async (original) => ({
  ...(await original<typeof import('../../lib/api')>()),
  api: {
    me: vi.fn(),
    listCapabilities: vi.fn(),
    listNotificationChannels: vi.fn(),
    listNotificationRules: vi.fn(),
    listNotificationEventTypes: vi.fn(),
    notificationDeliveryPage: vi.fn(),
    notificationSourceFailurePage: vi.fn(),
    getTenantSettings: vi.fn(),
    notificationUserChoices: vi.fn(),
    listBindableNotificationTemplates: vi.fn(),
    previewNotificationTemplateResolution: vi.fn(),
    listNotificationAttempts: vi.fn(),
    redriveNotificationDelivery: vi.fn(),
    createNotificationChannel: vi.fn(),
    updateNotificationChannel: vi.fn(),
    createNotificationRule: vi.fn(),
    updateNotificationRule: vi.fn(),
    testNotificationChannel: vi.fn(),
    listEngagements: vi.fn(),
    ownershipTeams: vi.fn(),
  },
}))
const channel = {
  id: 'c',
  name: 'Security hook',
  type: 'webhook' as const,
  enabled: true,
  destination: 'https://example.com/…',
  revision: 3,
  secret_version: 1,
  created_at: '',
  updated_at: '',
}
function eventSpec(
  type: string,
  label: string,
  filters: NotificationRuleFilter[],
  operator_only = false,
): NotificationEventSpec {
  return {
    type, label, filters, operator_only,
    schema_version: 1, subject_kind: 'subject', max_data_class: 'summary', mandatory: false,
    has_engagement: filters.includes('engagement_ids'), has_severity: filters.includes('min_severity'),
    has_team: filters.includes('team_ids'), has_lead_time: filters.includes('lead_time_seconds'),
    variables: [],
  }
}
// Mirrors the server catalog so the form is exercised the way GET /notifications/event-types drives it.
const catalog = [
  eventSpec('finding.ownership_changed', 'Finding ownership changed', ['engagement_ids', 'team_ids']),
  eventSpec('fleet.agent.offline', 'Fleet agent offline', []),
  eventSpec('incident.created', 'Incident created', ['min_severity', 'engagement_ids']),
  eventSpec('notification.test', 'Channel test', [], true),
  eventSpec('sla.approaching_deadline', 'SLA approaching deadline', ['engagement_ids', 'lead_time_seconds']),
  eventSpec('vulnerability_action.created', 'Vulnerability risk action', ['min_severity', 'action_types', 'engagement_ids']),
]

describe('notification settings', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    resetCapabilityCache()
    vi.mocked(api.listCapabilities).mockResolvedValue(null)
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', {
      configurable: true,
      value: vi.fn(),
    })
    vi.mocked(api.me).mockResolvedValue({ role: 'admin' } as never)
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel])
    vi.mocked(api.listNotificationRules).mockResolvedValue([])
    vi.mocked(api.listNotificationEventTypes).mockResolvedValue(catalog)
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [] })
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.notificationSourceFailurePage).mockResolvedValue({ items: [] })
    vi.mocked(api.notificationUserChoices).mockResolvedValue({ items: [] })
    vi.mocked(api.listBindableNotificationTemplates).mockResolvedValue([])
    vi.mocked(api.previewNotificationTemplateResolution).mockRejectedValue(new ApiError(404, 'Unavailable'))
    vi.mocked(api.ownershipTeams).mockResolvedValue({
      items: [
        { id: 'pay', slug: 'pay', name: 'Payments', archived: false, revision: 1, created_at: '', updated_at: '' },
        { id: 'ops', slug: 'ops', name: 'Operations', archived: false, revision: 1, created_at: '', updated_at: '' },
      ],
    })
  })
  it('keeps channel drafts and delivery filters when moving between tasks', async () => {
    renderAlerting()
    const add = await screen.findByRole('button', { name: 'Add channel' })
    expect(screen.queryByRole('combobox', { name: 'Type' })).toBeNull()
    const history = screen.getByRole('link', { name: /Delivery history/ })
    expect(history).toHaveAttribute('href', '/settings/alerting?section=history')
    fireEvent.click(add)
    const name = screen.getByLabelText('Name')
    expect(name).toHaveFocus()
    fireEvent.change(name, { target: { value: 'Draft' } })
    fireEvent.click(history)
    expect(name).not.toBeVisible()
    fireEvent.change(await screen.findByLabelText('Created from'), { target: { value: '2026-12-12T09:00' } })
    fireEvent.click(screen.getByRole('link', { name: /Quarantine/ }))
    expect(await screen.findByText('No quarantined sources match these filters.')).toBeVisible()
    fireEvent.click(history)
    expect(screen.getByLabelText('Created from')).toHaveValue('2026-12-12T09:00')
    fireEvent.click(screen.getByRole('link', { name: /Channels/ }))
    expect(name).toHaveValue('Draft')
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Add channel' })).toHaveFocus())
    expect(api.createNotificationChannel).not.toHaveBeenCalled()
  })

  it('links an unverified recipient to Profile without clearing the rejected addresses or sending a test', async () => {
    vi.mocked(api.createNotificationChannel).mockRejectedValue(new ApiError(403, 'Recipient not verified'))
    await openNewChannel()
    fireEvent.click(screen.getByRole('combobox', { name: 'Type' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Email (SMTP)' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Email alerts' } })
    const recipients = screen.getByLabelText('Recipients')
    fireEvent.change(recipients, { target: { value: 'ops@example.test' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add channel' }))
    expect(await screen.findByText('Recipient not verified')).toBeVisible()
    expect(recipients).toHaveValue('ops@example.test')
    expect(recipients).toHaveAccessibleDescription(/Profile.*approved domain/)
    expect(screen.getByRole('link', { name: /Profile/ })).toHaveAttribute('href', '/profile')
    expect(api.testNotificationChannel).not.toHaveBeenCalled()
  })

  it('previews the UTC digest window in the tenant zone without shifting the saved cadence', async () => {
    vi.useFakeTimers({ toFake: ['Date'] })
    vi.setSystemTime(new Date('2026-03-08T07:30:00Z'))
    try {
      vi.mocked(api.getTenantSettings).mockResolvedValue({ timeZone: 'America/New_York', revision: 1, defaultLocale: 'en', locales: ['en'] })
      renderAlerting('rules')
      fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
      fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Daily review' } })
      fireEvent.click(screen.getByRole('combobox', { name: 'Delivery cadence' }))
      fireEvent.click(await screen.findByRole('option', { name: 'Daily digest' }))
      expect(await screen.findByText(/00:00 UTC.*20:00.*America\/New_York/)).toBeVisible()
      fireEvent.click(screen.getByRole('button', { name: 'Add rule' }))
      await waitFor(() => expect(api.createNotificationRule).toHaveBeenCalledWith(expect.objectContaining({ cadence: 'daily' })))
    } finally {
      vi.useRealTimers()
    }
  })

  it('lets history recover from errors without showing failed requests as empty results', async () => {
    vi.mocked(api.notificationDeliveryPage).mockRejectedValueOnce(new Error('History unavailable'))
    renderAlerting('history')
    expect(await screen.findByText('History unavailable')).toBeVisible()
    expect(screen.queryByText('No deliveries match these filters.')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }))
    expect(await screen.findByText('No deliveries match these filters.')).toBeVisible()
  })

  it('creates a signed webhook with write-only fields', async () => {
    vi.mocked(api.createNotificationChannel).mockResolvedValue(channel)
    await openNewChannel()
    fireEvent.change(screen.getAllByLabelText('Name')[0], {
      target: { value: 'New hook' },
    })
    fireEvent.change(screen.getByLabelText('Webhook URL'), {
      target: { value: 'https://example.com/secret' },
    })
    fireEvent.change(screen.getByLabelText(/HMAC secret/), {
      target: { value: '1234567890abcdef' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Add channel' }))
    await waitFor(() =>
      expect(api.createNotificationChannel).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'webhook',
          name: 'New hook',
          url: 'https://example.com/secret',
          secret: '1234567890abcdef',
        }),
      ),
    )
    await waitFor(() =>
      expect(screen.queryByLabelText(/HMAC secret/)).not.toBeInTheDocument(),
    )
  })
  it('edits metadata without prefilling or replacing secrets', async () => {
    vi.mocked(api.updateNotificationChannel).mockResolvedValue(channel)
    renderAlerting()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit channel' }))
    expect(screen.getByLabelText('Webhook URL')).toHaveValue('')
    expect(screen.getByLabelText(/HMAC secret/)).toHaveValue('')
    fireEvent.change(screen.getAllByLabelText('Name')[0], {
      target: { value: 'Renamed' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Save channel' }))
    await waitFor(() =>
      expect(api.updateNotificationChannel).toHaveBeenCalledWith(
        'c',
        expect.objectContaining({
          name: 'Renamed',
          revision: 3,
          url: '',
          secret: '',
        }),
      ),
    )
  })
  it('shows pending tests and attempt history without claiming acknowledgement', async () => {
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({
      items: [
        {
          id: 'd',
          channel_id: 'c',
          channel_type: 'webhook',
          redrive_fence: 2,
          event_id: 'e',
          state: 'retrying',
          attempts: 1,
          created_at: '2026-09-10T00:00:00Z',
          updated_at: '',
          matched_rule_ids: [],
        },
      ],
    })
    vi.mocked(api.listNotificationAttempts).mockResolvedValue([
      {
        id: 'a',
        delivery_id: 'd',
        number: 1,
        started_at: '2026-09-10T00:00:00Z',
        outcome: 'retrying',
        response_code: 503,
        error_code: 'http_503',
      },
    ])
    renderAlerting('history')
    fireEvent.click(
      await screen.findByRole('button', { name: 'View 1 attempts' }),
    )
    expect(await screen.findByText(/http_503/)).toBeInTheDocument()
    expect(screen.queryByText('Acknowledged')).not.toBeInTheDocument()
  })
  it('lets an integration_admin inspect dead letters without offering redrive', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'integration_admin' } as never)
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [{
      id: 'dead-1', channel_id: 'c', channel_type: 'webhook',
      event_id: 'e', state: 'dead_letter', attempts: 3,
      redrive_fence: 9, created_at: '2026-09-10T00:00:00Z', updated_at: '',
      matched_rule_ids: [], last_error: 'http_503',
    }] })
    renderAlerting('history')
    expect(await screen.findByText(/http_503/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Redrive' })).not.toBeInTheDocument()
  })
  it('confirms a single redrive with a reason and the displayed queue fence', async () => {
    const dead = {
      id: 'dead-1', channel_id: 'c', channel_type: 'webhook' as const,
      event_id: 'e', state: 'dead_letter' as const, attempts: 3,
      redrive_fence: 9, created_at: '2026-09-10T00:00:00Z', updated_at: '',
      matched_rule_ids: [],
    }
    const pending = { ...dead, state: 'pending' as const, redrive_fence: 10 }
    vi.mocked(api.notificationDeliveryPage)
      .mockResolvedValueOnce({ items: [dead] })
      .mockResolvedValue({ items: [pending] })
    vi.mocked(api.redriveNotificationDelivery).mockResolvedValue(pending)
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'Redrive' }))
    expect(await screen.findByText(/may send a duplicate/i)).toBeInTheDocument()
    const reason = screen.getByLabelText('Reason for redrive')
    fireEvent.change(reason, { target: { value: 'Receiver fixed' } })
    fireEvent.click(screen.getByRole('button', { name: 'Queue redrive' }))
    await waitFor(() =>
      expect(api.redriveNotificationDelivery).toHaveBeenCalledWith(
        'dead-1', 'Receiver fixed', 9,
      ),
    )
    expect(await screen.findByText('Redrive queued. Delivery will run asynchronously.')).toBeInTheDocument()
  })
  it('keeps the confirmation and reason open when redrive conflicts', async () => {
    const dead = {
      id: 'dead-2', channel_id: 'c', channel_type: 'webhook' as const,
      event_id: 'e', state: 'dead_letter' as const, attempts: 3,
      redrive_fence: 4, created_at: '2026-09-10T00:00:00Z', updated_at: '',
      matched_rule_ids: [],
    }
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [dead] })
    vi.mocked(api.redriveNotificationDelivery).mockRejectedValue(new ApiError(409, 'Delivery changed'))
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'Redrive' }))
    fireEvent.change(screen.getByLabelText('Reason for redrive'), { target: { value: 'Recheck destination' } })
    fireEvent.click(screen.getByRole('button', { name: 'Queue redrive' }))
    expect(await screen.findByText('Delivery changed')).toBeInTheDocument()
    expect(screen.getByLabelText('Reason for redrive')).toHaveValue('Recheck destination')
    expect(screen.getByRole('dialog', { name: 'Redrive notification delivery?' })).toBeInTheDocument()
  })
  it('requires a reason and allows cancellation without submitting', async () => {
    const dead = {
      id: 'dead-3', channel_id: 'c', channel_type: 'webhook' as const,
      event_id: 'e', state: 'dead_letter' as const, attempts: 1,
      redrive_fence: 1, created_at: '2026-09-10T00:00:00Z', updated_at: '',
      matched_rule_ids: [],
    }
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [dead] })
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'Redrive' }))
    fireEvent.click(screen.getByRole('button', { name: 'Queue redrive' }))
    expect(await screen.findByText('Enter a reason of 1 to 500 characters.')).toBeInTheDocument()
    expect(api.redriveNotificationDelivery).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    await waitFor(() =>
      expect(screen.queryByRole('dialog', { name: 'Redrive notification delivery?' })).not.toBeInTheDocument(),
    )
  })
  it('does not replace a newer attempt selection when redrive refresh finishes', async () => {
    const dead = {
      id: 'dead-selected', channel_id: 'c', channel_type: 'webhook' as const,
      event_id: 'e', state: 'dead_letter' as const, attempts: 1,
      redrive_fence: 1, created_at: '2026-09-10T00:00:00Z', updated_at: '', matched_rule_ids: [],
    }
    const other = { ...dead, id: 'other-selected', attempts: 2 }
    const page = { items: [dead, other] }
    let finishRefresh!: (value: typeof page) => void
    const refresh = new Promise<typeof page>((resolve) => { finishRefresh = resolve })
    vi.mocked(api.notificationDeliveryPage).mockResolvedValueOnce(page).mockReturnValueOnce(refresh)
    vi.mocked(api.listNotificationAttempts).mockResolvedValue([])
    vi.mocked(api.redriveNotificationDelivery).mockResolvedValue({ ...dead, state: 'pending', redrive_fence: 2 })
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'View 1 attempts' }))
    expect(await screen.findByText('Attempts for dead-selected')).toBeInTheDocument()
    fireEvent.click(screen.getAllByRole('button', { name: 'Redrive' })[0])
    fireEvent.change(screen.getByLabelText('Reason for redrive'), { target: { value: 'Receiver fixed' } })
    fireEvent.click(screen.getByRole('button', { name: 'Queue redrive' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: 'View 2 attempts' }))
    expect(await screen.findByText('Attempts for other-selected')).toBeInTheDocument()
    await act(async () => { finishRefresh(page); await refresh })
    expect(screen.getByText('Attempts for other-selected')).toBeInTheDocument()
    expect(api.listNotificationAttempts).toHaveBeenCalledTimes(2)
  })
  it('counts reason Unicode code points like the API and submits only once', async () => {
    const dead = {
      id: 'unicode', channel_id: 'c', channel_type: 'webhook' as const,
      event_id: 'e', state: 'dead_letter' as const, attempts: 1,
      redrive_fence: 1, created_at: '2026-09-10T00:00:00Z', updated_at: '', matched_rule_ids: [],
    }
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [dead] })
    vi.mocked(api.redriveNotificationDelivery).mockResolvedValue({ ...dead, state: 'pending' })
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'Redrive' }))
    const reason = '🔧'.repeat(300)
    fireEvent.change(screen.getByLabelText('Reason for redrive'), { target: { value: reason } })
    expect(screen.getByText('300/500 characters')).toBeInTheDocument()
    const submit = screen.getByRole('button', { name: 'Queue redrive' })
    fireEvent.click(submit)
    fireEvent.click(submit)
    await waitFor(() => expect(api.redriveNotificationDelivery).toHaveBeenCalledWith('unicode', reason, 1))
    expect(api.redriveNotificationDelivery).toHaveBeenCalledTimes(1)
  })
  it('offers only the channel types the server advertises', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue([
      {
        key: 'notifications', name: 'Tenant notifications', enabled: true,
        switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', requires: [], values: [], planned: false,
      },
      {
        key: 'notifications.channel_types', name: 'Notification channel types', enabled: true,
        switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', requires: ['notifications'], values: ['slack', 'email'], planned: false,
      },
    ])
    vi.mocked(api.listNotificationChannels).mockResolvedValue([])
    await openNewChannel()
    fireEvent.click(await screen.findByRole('combobox', { name: 'Type' }))
    expect(await screen.findByRole('option', { name: 'Slack incoming webhook' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'Email (SMTP)' })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'Signed webhook' })).not.toBeInTheDocument()
  })
  it('does not call administrator APIs for a member', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'member' } as never)
    renderAlerting()
    expect(
      await screen.findByText('Administrator access required'),
    ).toBeInTheDocument()
    expect(api.listNotificationChannels).not.toHaveBeenCalled()
    expect(api.notificationDeliveryPage).not.toHaveBeenCalled()
  })
  // #1358: manage_integrations runs channels and rules; adding a channel and changing where one
  // delivers stay with administrators, so the form never offers or sends a new destination.
  it('lets an integration_admin rename a channel but not add one or change its destination', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'integration_admin' } as never)
    vi.mocked(api.updateNotificationChannel).mockResolvedValue(channel)
    renderAlerting()
    expect(
      await screen.findByText(/Only tenant administrators can add a channel/),
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add channel' })).not.toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Routing rules/ })).toBeInTheDocument()

    fireEvent.click(await screen.findByRole('button', { name: 'Edit channel' }))
    expect(await screen.findByLabelText('Webhook URL')).toBeDisabled()
    expect(screen.getByLabelText(/HMAC secret/)).toBeDisabled()
    fireEvent.change(screen.getAllByLabelText('Name')[0], { target: { value: 'Renamed' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save channel' }))
    await waitFor(() => expect(api.updateNotificationChannel).toHaveBeenCalled())
    const [, input] = vi.mocked(api.updateNotificationChannel).mock.calls[0]
    expect(input).toMatchObject({ name: 'Renamed', revision: 3 })
    expect(input.url).toBeUndefined()
    expect(input.secret).toBeUndefined()
  })
  it('requires explicit scope before subscribing to ownership changes', async () => {
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
    fireEvent.click(await screen.findByRole('combobox', { name: 'Event' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Finding ownership changed' }))
    fireEvent.change(screen.getByLabelText('Name'), {
      target: { value: 'Ownership alerts' },
    })
    expect(screen.getByLabelText('All teams in this tenant')).not.toBeChecked()
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }))
    expect(await screen.findByText('Choose at least one team or select all teams.')).toBeInTheDocument()
    expect(api.createNotificationRule).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByRole('option', { name: 'Payments' }))
    fireEvent.click(screen.getByRole('option', { name: 'Operations' }))
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }))
    await waitFor(() => expect(api.createNotificationRule).toHaveBeenCalledWith(
      expect.objectContaining({ event_type: 'finding.ownership_changed', team_ids: ['pay', 'ops'], all_teams: false }),
    ))
  })
  it('clears the team filter when an administrator explicitly chooses all teams', async () => {
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
    fireEvent.click(await screen.findByRole('combobox', { name: 'Event' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Finding ownership changed' }))
    fireEvent.change(screen.getByLabelText('Name'), {
      target: { value: 'Tenant ownership alerts' },
    })
    fireEvent.click(await screen.findByRole('option', { name: 'Payments' }))
    fireEvent.click(screen.getByLabelText('All teams in this tenant'))
    expect(screen.getByRole('searchbox', { name: 'Team IDs' })).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }))
    await waitFor(() => expect(api.createNotificationRule).toHaveBeenCalledWith(
      expect.objectContaining({ event_type: 'finding.ownership_changed', all_teams: true, team_ids: undefined }),
    ))
  })
  it('preserves team scope and revision when editing an ownership rule', async () => {
    vi.mocked(api.listNotificationRules).mockResolvedValue([{
      id: 'rule', name: 'Scoped ownership', enabled: true,
      event_type: 'finding.ownership_changed', channel_ids: ['c'],
      team_ids: ['pay', 'ops'], all_teams: false, revision: 4,
      created_at: '', updated_at: '',
    }])
    renderAlerting('rules')
    expect(await screen.findByText('Teams: pay, ops')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Edit rule' }))
    expect(await screen.findByRole('button', { name: 'Remove Payments (pay)' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Remove Operations (ops)' })).toBeInTheDocument()
    expect(screen.getByLabelText('All teams in this tenant')).not.toBeChecked()
    fireEvent.click(screen.getByRole('button', { name: 'Save rule' }))
    await waitFor(() => expect(api.updateNotificationRule).toHaveBeenCalledWith('rule',
      expect.objectContaining({ revision: 4, team_ids: ['pay', 'ops'], all_teams: false }),
    ))
  })
  it('offers rule events from the catalog and hides operator-only types', async () => {
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
    fireEvent.click(await screen.findByRole('combobox', { name: 'Event' }))
    const options = (await screen.findAllByRole('option')).map((o) => o.textContent)
    expect(options).toEqual([
      'Finding ownership changed',
      'Fleet agent offline',
      'Incident created',
      'SLA approaching deadline',
      'Vulnerability risk action',
    ])
  })
  it('renders only the filters the selected event type declares', async () => {
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
    // The default event accepts severity, action type and engagement filters.
    expect(await screen.findByLabelText('Action types (optional)')).toBeInTheDocument()
    expect(screen.getByRole('combobox', { name: 'Minimum severity' })).toBeInTheDocument()
    expect(screen.getByRole('searchbox', { name: 'Engagements (optional)' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('combobox', { name: 'Event' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Fleet agent offline' }))
    expect(screen.queryByLabelText('Action types (optional)')).not.toBeInTheDocument()
    expect(screen.queryByRole('combobox', { name: 'Minimum severity' })).not.toBeInTheDocument()
    expect(screen.queryByRole('searchbox', { name: 'Engagements (optional)' })).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Lead time (hours)')).not.toBeInTheDocument()

    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Agents down' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }))
    await waitFor(() => expect(api.createNotificationRule).toHaveBeenCalledWith(
      expect.objectContaining({
        event_type: 'fleet.agent.offline',
        engagement_ids: [],
        min_severity: undefined,
        action_types: undefined,
        lead_time_seconds: undefined,
      }),
    ))
  })
  it('shows the lead time only for an event that declares it', async () => {
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
    fireEvent.click(await screen.findByRole('combobox', { name: 'Event' }))
    fireEvent.click(await screen.findByRole('option', { name: 'SLA approaching deadline' }))
    expect(screen.getByLabelText('Lead time (hours)')).toHaveValue(24)
    expect(screen.queryByRole('combobox', { name: 'Minimum severity' })).not.toBeInTheDocument()
  })
  it('labels rules and history filters from the catalog', async () => {
    vi.mocked(api.listNotificationRules).mockResolvedValue([{
      id: 'rule', name: 'Incidents', enabled: true, event_type: 'incident.created',
      channel_ids: ['c'], revision: 1, created_at: '', updated_at: '',
    }])
    renderAlerting('rules')
    expect(await screen.findByText(/Incident created →/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('link', { name: /Delivery history/ }))
    fireEvent.click(screen.getByRole('combobox', { name: 'Event filter' }))
    expect(await screen.findByRole('option', { name: 'Channel test' })).toBeInTheDocument()
  })
  it('keeps channels usable and retries when the catalog cannot load', async () => {
    vi.mocked(api.listNotificationEventTypes).mockRejectedValueOnce(new Error('event catalog unavailable'))
    renderAlerting('rules')
    expect(await screen.findByText('event catalog unavailable')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add rule' })).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('link', { name: /Channels/ }))
    expect(screen.getByRole('button', { name: 'Edit channel' })).toBeEnabled()
    fireEvent.click(screen.getByRole('link', { name: /Routing rules/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByRole('button', { name: 'Add rule' })).toBeInTheDocument()
    expect(screen.queryByText('event catalog unavailable')).not.toBeInTheDocument()
  })
  it('explains an empty catalog instead of rendering an unusable form', async () => {
    vi.mocked(api.listNotificationEventTypes).mockResolvedValue([catalog[3]])
    renderAlerting('rules')
    expect(await screen.findByText('No routable event types')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add rule' })).not.toBeInTheDocument()
  })
})
