import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError } from '../../lib/api'
import type { NotificationChannel, NotificationEventSpec, NotificationRuleFilter } from '../../lib/api'
import { resetCapabilityCache } from '../../lib/capabilities'
import { openNewChannel, refreshHistory, renderAlerting, selectAlertingTask } from './Alerting.testUtils'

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
    await refreshHistory()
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
  const failedDelivery = {
    id: 'failed', channel_id: 'c', channel_type: 'webhook' as const, event_id: 'e',
    state: 'dead_letter' as const, attempts: 3, redrive_fence: 9,
    created_at: '2026-09-10T00:00:00Z', updated_at: '', matched_rule_ids: [],
  }
  function notifications(state: 'available' | 'unknown' | 'unavailable') {
    return [{
      key: 'notifications', name: 'Notifications', enabled: true, switch: '', planned: false, requires: [], values: [],
      readiness: { state, source: 'this_process' as const, reason: 'Delivery observation.', observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 8 },
    }]
  }

  it.each(['unknown', 'unavailable'] as const)('preserves history but blocks redrive for %s delivery readiness', async (state) => {
    vi.mocked(api.listCapabilities).mockResolvedValue(notifications(state))
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    renderAlerting('history')
    const redrive = await screen.findByRole('button', { name: 'Redrive' })
    expect(redrive).toBeDisabled()
    expect(redrive).toHaveAccessibleDescription(/Delivery observation.*8 seconds/)
    expect(screen.getByRole('button', { name: 'View 3 attempts' })).toBeEnabled()
    fireEvent.click(redrive)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(api.redriveNotificationDelivery).not.toHaveBeenCalled()
  })

  const ineligibleChannels: [string, NotificationChannel[], RegExp][] = [
    ['paused', [{ ...channel, health: { state: 'paused', consecutive_failures: 5 } }], /resume the channel/i],
    ['disabled', [{ ...channel, enabled: false }], /enable the channel/i],
    ['missing', [], /original channel is missing/i],
    ['changed type', [{ ...channel, type: 'slack' }], /channel type has changed/i],
  ]

  it.each(ineligibleChannels)('keeps attempts accessible but blocks redrive for a %s channel', async (_, channels, reason) => {
    vi.mocked(api.listCapabilities).mockResolvedValue(notifications('available'))
    vi.mocked(api.listNotificationChannels).mockResolvedValue(channels)
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    vi.mocked(api.listNotificationAttempts).mockResolvedValue([])
    renderAlerting('history')
    const redrive = await screen.findByRole('button', { name: 'Redrive' })
    expect(redrive).toBeDisabled()
    expect(redrive).toHaveAccessibleDescription(reason)
    fireEvent.click(redrive)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'View 3 attempts' }))
    expect(await screen.findByText('Attempts for failed')).toBeVisible()
    expect(api.redriveNotificationDelivery).not.toHaveBeenCalled()
  })

  it.each(ineligibleChannels)('declines confirmation after the original channel becomes %s', async (_, channels, reason) => {
    vi.mocked(api.listCapabilities).mockResolvedValue(notifications('available'))
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([channel]).mockResolvedValue(channels)
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'Redrive' }))
    fireEvent.change(await screen.findByLabelText('Reason for redrive'), { target: { value: 'Retry' } })
    fireEvent.click(screen.getByRole('button', { name: 'Queue redrive' }))
    expect(await screen.findByText(/Redrive was not queued/)).toHaveTextContent(reason)
    expect(screen.getByRole('button', { name: 'Redrive' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'View 3 attempts' })).toBeEnabled()
    expect(api.redriveNotificationDelivery).not.toHaveBeenCalled()
  })

  it('keeps a channel draft blocked after a failed refresh and an empty retry until its revision returns', async () => {
    vi.mocked(api.listNotificationChannels)
      .mockResolvedValueOnce([channel])
      .mockRejectedValueOnce(new Error('Channel refresh failed'))
      .mockResolvedValueOnce([])
      .mockResolvedValue([channel])
    renderAlerting()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit channel' }))
    fireEvent.change(screen.getByDisplayValue(channel.name), { target: { value: 'Draft channel' } })
    const save = screen.getByRole('button', { name: 'Save channel' })
    await refreshHistory()
    expect(save).toBeDisabled()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Retry channels' })) })
    expect(screen.getByText(/This channel is no longer listed/)).toBeVisible()
    expect(screen.getByDisplayValue('Draft channel')).toBeVisible()
    expect(save).toBeDisabled()
    expect(save).toHaveAccessibleDescription(/no longer listed.*refresh/i)
    expect(screen.getByRole('button', { name: 'Cancel' })).toBeEnabled()
    fireEvent.submit(save.closest('form')!)
    expect(api.updateNotificationChannel).not.toHaveBeenCalled()
    await refreshHistory()
    expect(save).toBeEnabled()
    fireEvent.click(save)
    await waitFor(() => expect(api.updateNotificationChannel).toHaveBeenCalledWith(channel.id,
      expect.objectContaining({ name: 'Draft channel', revision: channel.revision })))
  })

  it('keeps a stale channel draft separate from the latest revision when reopening the editor', async () => {
    const changed = { ...channel, revision: 4, name: 'Updated channel', enabled: false }
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([channel]).mockResolvedValue([changed])
    renderAlerting()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit channel' }))
    fireEvent.change(screen.getByDisplayValue(channel.name), { target: { value: 'Draft channel' } })
    await refreshHistory()
    expect(screen.getByDisplayValue('Draft channel')).toBeVisible()
    const save = screen.getByRole('button', { name: 'Save channel' })
    expect(save).toBeDisabled()
    expect(save).toHaveAccessibleDescription(/changed.*edit latest version/i)
    fireEvent.submit(save.closest('form')!)
    expect(api.updateNotificationChannel).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Edit latest version' }))
    expect(screen.queryByDisplayValue('Draft channel')).not.toBeInTheDocument()
    fireEvent.change(screen.getByDisplayValue(changed.name), { target: { value: 'Reviewed channel' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save channel' }))
    await waitFor(() => expect(api.updateNotificationChannel).toHaveBeenCalledWith(channel.id,
      expect.objectContaining({ name: 'Reviewed channel', revision: 4, enabled: false })))
  })

  it('cancels a stale channel edit without saving or resetting delivery history', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([channel]).mockResolvedValue([])
    renderAlerting()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit channel' }))
    await refreshHistory()
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Cancel' })) })
    expect(screen.getByRole('button', { name: 'Add channel' })).toBeVisible()
    expect(api.updateNotificationChannel).not.toHaveBeenCalled()
    expect(api.notificationDeliveryPage).toHaveBeenCalledTimes(2)
  })

  it('cancels valid channel and rule drafts without submitting either form', async () => {
    vi.mocked(api.listNotificationRules).mockResolvedValue([{
      id: 'rule', name: 'Saved rule', enabled: true, event_type: 'vulnerability_action.created',
      channel_ids: [channel.id], revision: 4, created_at: '', updated_at: '',
    }])
    renderAlerting()
    for (const [kind, name] of [['channel', channel.name], ['rule', 'Saved rule']]) {
      if (kind === 'rule') selectAlertingTask(/Routing rules/)
      fireEvent.click(await screen.findByRole('button', { name: 'Edit ' + kind }))
      fireEvent.change(screen.getByDisplayValue(name), { target: { value: 'Draft ' + kind } })
      expect(screen.getByRole('button', { name: 'Save ' + kind })).toBeEnabled()
      await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Cancel' })) })
      expect(screen.queryByDisplayValue('Draft ' + kind)).not.toBeInTheDocument()
    }
    expect(api.updateNotificationChannel).not.toHaveBeenCalled()
    expect(api.updateNotificationRule).not.toHaveBeenCalled()
    expect(api.notificationDeliveryPage).toHaveBeenCalledTimes(1)
  })

  it('requires removing a missing channel from a saved rule before sending its replacement', async () => {
    const backup = { ...channel, id: 'backup', name: 'Backup hook' }
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([channel, backup]).mockResolvedValue([backup])
    vi.mocked(api.listNotificationRules).mockResolvedValue([{
      id: 'rule', name: 'Saved rule', enabled: true, event_type: 'vulnerability_action.created',
      channel_ids: [channel.id], revision: 4, created_at: '', updated_at: '',
    }])
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Edit rule' }))
    fireEvent.change(screen.getByDisplayValue('Saved rule'), { target: { value: 'Renamed rule' } })
    await refreshHistory()
    await waitFor(() => expect(screen.queryByRole('checkbox', { name: channel.name })).not.toBeInTheDocument())
    const save = screen.getByRole('button', { name: 'Save rule' })
    expect(save).toHaveAccessibleDescription(/remove missing channels or refresh delivery history/i)
    expect(save).toBeDisabled()
    fireEvent.submit(save.closest('form')!)
    expect(api.updateNotificationRule).not.toHaveBeenCalled()
    const replacement = screen.getByRole('checkbox', { name: backup.name })
    fireEvent.click(replacement)
    expect(save).toBeDisabled()
    fireEvent.click(replacement)
    fireEvent.click(screen.getByRole('button', { name: 'Remove missing channel c' }))
    expect(save).toBeDisabled()
    fireEvent.submit(save.closest('form')!)
    expect(api.updateNotificationRule).not.toHaveBeenCalled()
    fireEvent.click(replacement)
    fireEvent.click(save)
    await waitFor(() => expect(api.updateNotificationRule).toHaveBeenCalledWith('rule', expect.objectContaining({
      name: 'Renamed rule', channel_ids: [backup.id], revision: 4,
    })))
  })

  it('preserves a new rule draft when the last channel disappears and returns', async () => {
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
    const add = screen.getByRole('button', { name: 'Add rule' })
    fireEvent.change(screen.getByPlaceholderText('High risk to security team'), { target: { value: 'New rule' } })
    fireEvent.change(screen.getByLabelText('Action types (optional)'), { target: { value: 'withdrawal' } })
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([])
    await refreshHistory()
    expect(await screen.findByText(/Remove missing channels or refresh/)).toBeVisible()
    expect(screen.getByDisplayValue('New rule')).toBeVisible()
    expect(screen.getByRole('button', { name: 'Remove missing channel c' })).toBeEnabled()
    expect(add).toBeDisabled()
    fireEvent.submit(add.closest('form')!)
    expect(api.createNotificationRule).not.toHaveBeenCalled()
    await refreshHistory()
    expect(await screen.findByRole('checkbox', { name: channel.name })).toBeChecked()
    expect(screen.queryByRole('button', { name: 'Remove missing channel c' })).not.toBeInTheDocument()
    expect(add).toBeEnabled()
    fireEvent.click(add)
    await waitFor(() => expect(api.createNotificationRule).toHaveBeenCalledWith(expect.objectContaining({
      name: 'New rule', action_types: ['withdrawal'], channel_ids: [channel.id],
    })))
  })

  it('opens a rule only on request and hides the editor on explicit shutdown', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([])
    renderAlerting('rules')
    expect(await screen.findByText(/You can notify people directly/)).toBeVisible()
    expect(screen.queryByLabelText('Name')).not.toBeInTheDocument()
    await refreshHistory()
    fireEvent.click(screen.getByRole('button', { name: 'Add rule' }))
    expect(await screen.findByRole('checkbox', { name: channel.name })).toBeChecked()
    vi.mocked(api.listCapabilities).mockResolvedValue([{ ...notifications('available')[0], enabled: false }])
    await refreshHistory()
    expect(await screen.findByText('Notification framework is not enabled')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Add rule' })).not.toBeInTheDocument()
    expect(api.listNotificationChannels).toHaveBeenCalledTimes(2)
  })

  it('preserves an edited rule and its filters across a failed history refresh and retry', async () => {
    vi.mocked(api.listNotificationRules).mockResolvedValue([{
      id: 'rule', name: 'Original rule', enabled: true, event_type: 'vulnerability_action.created',
      channel_ids: [channel.id], action_types: ['escalation'], revision: 4, created_at: '', updated_at: '',
    }])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    renderAlerting('rules')
    fireEvent.click(await screen.findByRole('button', { name: 'Edit rule' }))
    const filters = await screen.findByLabelText('Action types (optional)')
    fireEvent.change(filters, { target: { value: 'new_exposure, withdrawal' } })
    fireEvent.change(screen.getByDisplayValue('Original rule'), { target: { value: 'Unsaved rule' } })
    vi.mocked(api.listNotificationChannels).mockRejectedValueOnce(new Error('Channel refresh failed'))
    await refreshHistory()
    expect(await screen.findByText(/Channel refresh failed/)).toBeVisible()
    expect(screen.getByLabelText('Action types (optional)')).toHaveValue('new_exposure, withdrawal')
    expect(screen.getByDisplayValue('Unsaved rule')).toBeVisible()
    const save = screen.getByRole('button', { name: 'Save rule' })
    expect(save).toBeDisabled()
    selectAlertingTask(/Delivery history/)
    expect(screen.getByRole('button', { name: 'Redrive' })).toBeDisabled()
    selectAlertingTask(/Channels/)
    expect(screen.getByRole('button', { name: 'Test' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Edit channel' })).toBeDisabled()
    selectAlertingTask(/Routing rules/)
    fireEvent.submit(save.closest('form')!)
    expect(api.updateNotificationRule).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Retry channels' }))
    await waitFor(() => expect(save).toBeEnabled())
    expect(screen.getByLabelText('Action types (optional)')).toHaveValue('new_exposure, withdrawal')
    fireEvent.click(save)
    await waitFor(() => expect(api.updateNotificationRule).toHaveBeenCalledWith('rule', expect.objectContaining({
      name: 'Unsaved rule', action_types: ['new_exposure', 'withdrawal'], revision: 4,
    })))
  })

  it.each(['success', 'failure'])('ignores a delayed history inventory %s after a newer channel update', async (outcome) => {
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    const disabled = { ...channel, enabled: false, revision: 4 }
    vi.mocked(api.updateNotificationChannel).mockResolvedValue(disabled)
    renderAlerting('history')
    await screen.findByRole('button', { name: 'Redrive' })
    let finish!: () => void
    const delayed = new Promise<NotificationChannel[]>((resolve, reject) => {
      finish = () => outcome === 'success' ? resolve([channel]) : reject(new Error('Obsolete channel failure'))
    })
    vi.mocked(api.listNotificationChannels).mockReturnValueOnce(delayed).mockResolvedValue([disabled])
    fireEvent.click(screen.getByRole('button', { name: 'Refresh delivery history and readiness' }))
    await waitFor(() => expect(api.listNotificationChannels).toHaveBeenCalledTimes(2))
    selectAlertingTask(/Channels/)
    fireEvent.click(screen.getByRole('button', { name: 'Disable' }))
    expect(await screen.findByRole('button', { name: 'Enable' })).toBeEnabled()
    await act(async () => { finish(); await delayed.catch(() => undefined) })
    expect(screen.queryByText('Obsolete channel failure')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Enable' })).toBeEnabled()
    expect(screen.getByRole('button', { name: 'Test' })).toBeDisabled()
    selectAlertingTask(/Delivery history/)
    expect(await screen.findByRole('button', { name: 'Redrive' })).toHaveAccessibleDescription(/enable the channel/i)
  })

  it('distinguishes an unreadable channel list and recovers on history refresh', async () => {
    vi.mocked(api.listNotificationChannels).mockRejectedValueOnce(new Error('Channel inventory unavailable'))
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    renderAlerting('history')
    const redrive = await screen.findByRole('button', { name: 'Redrive' })
    expect(redrive).toBeDisabled()
    expect(redrive).toHaveAccessibleDescription(/could not verify the original channel/i)
    fireEvent.click(screen.getByRole('button', { name: 'Refresh delivery history and readiness' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Redrive' })).toBeEnabled())
    expect(screen.queryByText('Channel inventory unavailable')).not.toBeInTheDocument()
  })

  const email = { ...channel, id: 'email', type: 'email' as const, recipients: ['ops@example.test'] }

  it.each(['fails', 'returns no channels'])('keeps the active history channel visible and removable when refresh %s', async (result) => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([email])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [
      { ...failedDelivery, channel_id: email.id, channel_type: email.type, recipient: 'past@example.test' },
    ] })
    renderAlerting('history')
    const filter = await screen.findByRole('combobox', { name: 'Channel filter' })
    fireEvent.click(filter)
    const selected = await screen.findByRole('option', { name: email.name })
    await act(async () => { fireEvent.click(selected) })
    expect(filter).toHaveTextContent(email.name)
    const unavailable = () => {
      if (result === 'fails') vi.mocked(api.listNotificationChannels).mockRejectedValueOnce(new Error('Cannot load channels'))
      else vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([])
    }
    unavailable()
    await refreshHistory()
    await waitFor(() => expect(filter).toHaveTextContent(/^Unavailable channel$/))
    expect(api.notificationDeliveryPage).toHaveBeenLastCalledWith(expect.objectContaining({ channel_id: email.id }))
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([{ ...email, name: 'Renamed channel' }])
    if (result === 'fails') fireEvent.click(screen.getByRole('button', { name: 'Retry channels' }))
    else await refreshHistory()
    await waitFor(() => expect(filter).toHaveTextContent('Renamed channel'))
    expect(api.notificationDeliveryPage).toHaveBeenLastCalledWith(expect.objectContaining({ channel_id: email.id }))
    unavailable()
    await refreshHistory()
    await waitFor(() => expect(filter).toHaveTextContent(/^Unavailable channel$/))
    fireEvent.click(filter)
    expect(await screen.findByRole('option', { name: 'Unavailable channel', selected: true })).toBeVisible()
    await act(async () => { fireEvent.click(screen.getByRole('option', { name: 'All channels' })) })
    expect(api.notificationDeliveryPage).toHaveBeenLastCalledWith(expect.objectContaining({ channel_id: undefined }))
    expect(filter).toHaveTextContent('All channels')
  })

  it('closes the confirmation and allows retry when the channel lookup times out during redrive', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(notifications('available'))
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'Redrive' }))
    fireEvent.change(await screen.findByLabelText('Reason for redrive'), { target: { value: 'Retry' } })
    vi.mocked(api.listNotificationChannels).mockRejectedValueOnce(new Error('Notification channel list timed out'))
    fireEvent.click(screen.getByRole('button', { name: 'Queue redrive' }))
    expect(await screen.findByText(/Notification channel list timed out/)).toBeVisible()
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(screen.getByRole('button', { name: 'Redrive' })).toBeDisabled()
    expect(screen.getByText(/Redrive was not queued/)).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Retry channels' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Redrive' })).toBeEnabled())
    expect(api.redriveNotificationDelivery).not.toHaveBeenCalled()
  })

  it('blocks redrive for a removed email recipient without showing their address in the explanation', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([email])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [
      { ...failedDelivery, channel_id: email.id, channel_type: email.type, recipient: 'past@example.test' },
    ] })
    renderAlerting('history')
    const redrive = await screen.findByRole('button', { name: 'Redrive' })
    expect(redrive).toBeDisabled()
    expect(redrive).toHaveAccessibleDescription(/original recipient/i)
    expect(redrive).not.toHaveAccessibleDescription(/past@example.test/)
  })

  const onlyEmail = [
    ...notifications('available'),
    { key: 'notifications.channel_types', name: 'Types', enabled: true, switch: '', planned: false, requires: [], values: ['email'] },
  ]

  it('blocks redrive only for disabled channel types and still shows their attempts', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(onlyEmail)
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel, email])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [
      failedDelivery, { ...failedDelivery, id: 'email-failure', channel_id: email.id, channel_type: email.type, recipient: 'OPS@example.test', attempts: 1 },
    ] })
    renderAlerting('history')
    const [webhook, allowedEmail] = await screen.findAllByRole('button', { name: 'Redrive' })
    expect(webhook).toBeDisabled()
    expect(webhook).toHaveAccessibleDescription(/operator disabled webhook/i)
    expect(allowedEmail).toBeEnabled()
    expect(screen.getByRole('button', { name: 'View 3 attempts' })).toBeEnabled()
    fireEvent.click(webhook)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(api.redriveNotificationDelivery).not.toHaveBeenCalled()
  })

  it.each([
    ['the observation expired', notifications('unknown'), /readiness is unconfirmed/],
    ['the operator disabled the channel type', onlyEmail, /operator disabled webhook/],
  ] as const)('rechecks readiness on confirmation and declines a redrive if %s', async (_, next, reason) => {
    vi.mocked(api.listCapabilities).mockResolvedValueOnce(notifications('available')).mockResolvedValue(next)
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    renderAlerting('history')
    fireEvent.click(await screen.findByRole('button', { name: 'Redrive' }))
    fireEvent.change(await screen.findByLabelText('Reason for redrive'), { target: { value: 'Retry' } })
    fireEvent.click(screen.getByRole('button', { name: 'Queue redrive' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(screen.getByRole('button', { name: 'Redrive' })).toBeDisabled()
    const alert = screen.getByText(/Redrive was not queued/).closest('[role="alert"]')
    expect(alert).toHaveTextContent(reason)
    expect(api.redriveNotificationDelivery).not.toHaveBeenCalled()
  })

  it('retries readiness without a duplicate request or lost draft while delivery history is pending', async () => {
    vi.mocked(api.listCapabilities)
      .mockResolvedValueOnce(notifications('available'))
      .mockRejectedValueOnce(new Error('Catalog unavailable'))
      .mockResolvedValue(notifications('available'))
    const page = { items: [failedDelivery] }
    let finish!: (value: typeof page) => void
    const pending = new Promise<typeof page>((resolve) => { finish = resolve })
    vi.mocked(api.notificationDeliveryPage).mockResolvedValueOnce(page).mockReturnValueOnce(pending)
    renderAlerting('history')
    const redrive = await screen.findByRole('button', { name: 'Redrive' })
    selectAlertingTask(/Routing rules/)
    fireEvent.click(await screen.findByRole('button', { name: 'Add rule' }))
    fireEvent.change(screen.getByPlaceholderText('High risk to security team'), { target: { value: 'Draft rule' } })
    selectAlertingTask(/Delivery history/)
    await refreshHistory()
    expect(redrive).toHaveAccessibleDescription(/catalog is unavailable/i)
    expect(redrive).toBeDisabled()
    selectAlertingTask(/Channels/)
    expect(screen.getByRole('button', { name: 'Test' })).toBeDisabled()
    selectAlertingTask(/Delivery history/)
    const retry = screen.getByRole('button', { name: 'Refresh delivery history and readiness' })
    expect(retry).toBeEnabled()
    await act(async () => { fireEvent.click(retry) })
    expect(redrive).toBeEnabled()
    selectAlertingTask(/Channels/)
    expect(screen.getByRole('button', { name: 'Test' })).toBeEnabled()
    expect(api.notificationDeliveryPage).toHaveBeenCalledTimes(2)
    selectAlertingTask(/Routing rules/)
    expect(screen.getByDisplayValue('Draft rule')).toBeVisible()
    await act(async () => { finish(page); await pending })
    selectAlertingTask(/Delivery history/)
    expect(screen.getByRole('button', { name: 'Redrive' })).toBeEnabled()
    selectAlertingTask(/Routing rules/)
    expect(screen.getByDisplayValue('Draft rule')).toBeVisible()
  })

  it('retries a failed catalog from delivery history without losing active channels', async () => {
    vi.mocked(api.listCapabilities).mockRejectedValueOnce(new Error('network down')).mockResolvedValue(notifications('available'))
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [failedDelivery] })
    renderAlerting('history')
    expect(await screen.findByRole('button', { name: 'Redrive' })).toHaveAccessibleDescription(/catalog is unavailable/i)
    selectAlertingTask(/Channels/)
    expect(screen.getByRole('button', { name: 'Test' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Edit channel' })).toBeEnabled()
    selectAlertingTask(/Delivery history/)
    await refreshHistory()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Redrive' })).toBeEnabled())
    selectAlertingTask(/Channels/)
    expect(screen.getByRole('button', { name: 'Test' })).toBeEnabled()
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
