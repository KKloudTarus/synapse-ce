import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { NotificationChannel } from '../../lib/api'
import { resetCapabilityCache } from '../../lib/capabilities'
import type { Capability } from '../../lib/types'
import { openNewChannel, refreshHistory, renderAlerting } from './Alerting.testUtils'

vi.mock('../../lib/api', async (original) => ({
  ...(await original<typeof import('../../lib/api')>()),
  api: {
    me: vi.fn(),
    listCapabilities: vi.fn(),
    listNotificationChannels: vi.fn(),
    listNotificationRules: vi.fn(),
    listNotificationEventTypes: vi.fn(),
    notificationDeliveryPage: vi.fn(),
    listNotificationAttempts: vi.fn(),
    createNotificationChannel: vi.fn(),
    updateNotificationChannel: vi.fn(),
    testNotificationChannel: vi.fn(),
    listEngagements: vi.fn(),
    ownershipTeams: vi.fn(),
  },
}))

function channel(id: string, name: string, type: NotificationChannel['type'], enabled = true): NotificationChannel {
  return {
    id, name, type, enabled,
    destination: type === 'email' ? 'ops@example.com' : 'https://example.com/…',
    revision: 1, secret_version: 1, created_at: '', updated_at: '',
  }
}

// The catalog the server answers with SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED set: the disabled
// types are simply absent from notifications.channel_types.
function capabilities(channelTypes: string[]): Capability[] {
  return [
    {
      key: 'notifications', name: 'Tenant notifications', enabled: true,
      switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', requires: [], values: [], planned: false,
    },
    {
      key: 'notifications.channel_types', name: 'Notification channel types', enabled: true,
      switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', requires: ['notifications'], values: channelTypes, planned: false,
    },
  ]
}

function row(name: string): HTMLElement {
  const item = screen.getByText(name).closest('li')
  if (!item) throw new Error(`no channel row for ${name}`)
  return item
}

describe('operator kill switch in notification settings', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    resetCapabilityCache()
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: vi.fn() })
    vi.mocked(api.me).mockResolvedValue({ role: 'admin' } as never)
    vi.mocked(api.listNotificationRules).mockResolvedValue([])
    vi.mocked(api.listNotificationEventTypes).mockResolvedValue([])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [] })
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.ownershipTeams).mockResolvedValue({ items: [] })
  })

  it('does not offer a disabled type when creating a channel', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(capabilities(['webhook', 'email']))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([])
    await openNewChannel()
    fireEvent.click(await screen.findByRole('combobox', { name: 'Type' }))
    expect(await screen.findByRole('option', { name: 'Signed webhook' })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: 'Email (SMTP)' })).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'Slack incoming webhook' })).not.toBeInTheDocument()
  })

  it.each(['admin', 'integration_admin'])('offers empty-state creation guidance only when %s can add a channel', async (role) => {
    vi.mocked(api.me).mockResolvedValue({ role } as never)
    vi.mocked(api.listCapabilities).mockResolvedValue(capabilities(['email']))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([])
    renderAlerting()
    expect(await screen.findByText('No notification channels')).toBeVisible()
    const guidance = screen.queryByText(/^Add a /)
    const add = screen.queryByRole('button', { name: 'Add channel' })
    if (role === 'admin') {
      expect(guidance).toBeVisible()
      expect(add).toBeEnabled()
    } else {
      expect(screen.getByText(/Only tenant administrators can add a channel/)).toBeVisible()
      expect(guidance).not.toBeInTheDocument()
      expect(add).not.toBeInTheDocument()
    }
  })

  it.each(['admin', 'integration_admin'])('explains disabled channel types to %s without suggesting creation', async (role) => {
    vi.mocked(api.me).mockResolvedValue({ role } as never)
    vi.mocked(api.listCapabilities).mockResolvedValue(capabilities([]))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([])
    renderAlerting()
    expect(await screen.findByText('No notification channels')).toBeVisible()
    expect(screen.queryByText(/^Add a /)).not.toBeInTheDocument()
    expect(await screen.findByText(/disabled every notification channel type/)).toBeInTheDocument()
    expect(screen.getByText('SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED')).toBeInTheDocument()
    expect(screen.queryByRole('combobox', { name: 'Type' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add channel' })).not.toBeInTheDocument()
  })

  it('keeps the draft but blocks a removed type after refreshing channel settings', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValueOnce(capabilities(['slack', 'email'])).mockResolvedValue(capabilities(['email']))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([])
    await openNewChannel()
    fireEvent.click(screen.getByRole('combobox', { name: 'Type' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Slack incoming webhook' }))
    fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Planned Slack' } })
    fireEvent.change(screen.getByLabelText('Slack webhook URL'), { target: { value: 'https://example.test/draft' } })
    const add = screen.getByRole('button', { name: 'Add channel' })
    expect(add).toBeEnabled()

    await refreshHistory()
    await waitFor(() => expect(add).toBeDisabled())
    expect(add).toHaveAccessibleDescription(/Slack.*disabled/i)
    expect(screen.getByLabelText('Name')).toHaveValue('Planned Slack')
    expect(screen.getByLabelText('Slack webhook URL')).toHaveValue('https://example.test/draft')
    fireEvent.submit(add.closest('form')!)
    expect(api.createNotificationChannel).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('combobox', { name: 'Type' }))
    expect(screen.queryByRole('option', { name: 'Slack incoming webhook' })).not.toBeInTheDocument()
    fireEvent.click(await screen.findByRole('option', { name: 'Email (SMTP)' }))
    expect(screen.getByLabelText('Name')).toHaveValue('Planned Slack')
    expect(screen.queryByLabelText('Slack webhook URL')).not.toBeInTheDocument()
    expect(add).not.toHaveAccessibleDescription(/Slack.*disabled/i)
  })

  it('retains confirmed channel restrictions through a catalog failure until a new catalog arrives', async () => {
    vi.mocked(api.listCapabilities)
      .mockResolvedValueOnce(capabilities(['email']))
      .mockRejectedValueOnce(new Error('Catalog unavailable'))
      .mockResolvedValueOnce(capabilities(['slack']))
      .mockResolvedValue(null)
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      channel('s', 'Paused Slack', 'slack', false),
      channel('e', 'Team inbox', 'email'),
    ])
    renderAlerting()
    await screen.findByText('Paused Slack')
    const enable = within(row('Paused Slack')).getByRole('button', { name: 'Enable' })
    const test = within(row('Team inbox')).getByRole('button', { name: 'Test' })
    expect(enable).toBeDisabled()
    expect(test).toBeEnabled()

    await refreshHistory()
    expect(test).toBeDisabled()
    expect(test).toHaveAccessibleDescription(/catalog is unavailable/i)
    expect(enable).toBeDisabled()
    expect(enable).toHaveAccessibleDescription(/operator disabled slack/i)
    fireEvent.click(screen.getByRole('button', { name: 'Add channel' }))
    fireEvent.click(screen.getByRole('combobox', { name: 'Type' }))
    const email = await screen.findByRole('option', { name: 'Email (SMTP)' })
    expect(screen.queryByRole('option', { name: 'Slack incoming webhook' })).not.toBeInTheDocument()
    fireEvent.click(email)

    await refreshHistory()
    expect(screen.getByRole('button', { name: 'Add channel' })).toHaveAccessibleDescription(/email.*disabled/i)
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    const latestEnable = within(row('Paused Slack')).getByRole('button', { name: 'Enable' })
    const latestTest = within(row('Team inbox')).getByRole('button', { name: 'Test' })
    expect(latestEnable).toBeEnabled()
    expect(latestTest).toHaveAccessibleDescription(/operator disabled email/i)

    await refreshHistory()
    expect(latestTest).toBeEnabled()
    expect(latestEnable).toBeEnabled()
    expect(screen.queryByText('Disabled by operator')).not.toBeInTheDocument()
  })

  it('blocks Test on a switched-off channel and keeps Enable available', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(capabilities(['webhook']))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel('w', 'Ops hook', 'webhook', false)])
    renderAlerting()
    await screen.findByText('Ops hook')
    const hook = within(row('Ops hook'))
    const test = hook.getByRole('button', { name: 'Test' })
    expect(test).toBeDisabled()
    expect(test).toHaveAccessibleDescription(/enable the channel/i)
    expect(hook.getByRole('button', { name: 'Enable' })).toBeEnabled()
    fireEvent.click(test)
    expect(api.testNotificationChannel).not.toHaveBeenCalled()
  })

  it('marks an existing channel of a disabled type and blocks its test and enable actions', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(capabilities(['webhook', 'email']))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      channel('s', 'Ops Slack', 'slack'),
      channel('p', 'Paused Slack', 'slack', false),
      channel('w', 'Security hook', 'webhook'),
    ])
    renderAlerting()
    await screen.findByText('Ops Slack')

    const slack = within(row('Ops Slack'))
    expect(slack.getByText('Disabled by operator')).toBeInTheDocument()
    expect(slack.getByText(/SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED/)).toBeInTheDocument()
    expect(slack.getByRole('button', { name: 'Test' })).toBeDisabled()
    expect(slack.getByRole('button', { name: 'Test' })).toHaveAccessibleDescription(/operator disabled slack/i)
    // Switching it off, editing and deleting stay available.
    expect(slack.getByRole('button', { name: 'Disable' })).toBeEnabled()
    expect(slack.getByRole('button', { name: 'Edit channel' })).toBeEnabled()
    expect(slack.getByRole('button', { name: 'Delete Ops Slack' })).toBeEnabled()

    // A switched-off channel of a disabled type cannot be switched back on.
    expect(within(row('Paused Slack')).getByRole('button', { name: 'Enable' })).toBeDisabled()

    const hook = within(row('Security hook'))
    expect(hook.queryByText('Disabled by operator')).not.toBeInTheDocument()
    expect(hook.getByRole('button', { name: 'Test' })).toBeEnabled()
  })

  it('explains the kill switch when editing a channel of a disabled type', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(capabilities(['webhook', 'email']))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel('s', 'Ops Slack', 'slack')])
    renderAlerting()
    await screen.findByText('Ops Slack')
    fireEvent.click(within(row('Ops Slack')).getByRole('button', { name: 'Edit channel' }))
    expect(await screen.findByText(/You can rename it or switch it\s+off/)).toBeInTheDocument()
  })

  describe('test send gated on notifications readiness', () => {
    function withReadiness(readiness: Capability['readiness']): Capability[] {
      const [notifications, types] = capabilities(['webhook'])
      return [{ ...notifications, readiness }, types]
    }

    it('keeps the channel list but blocks Test while readiness is unknown', async () => {
      vi.mocked(api.listCapabilities).mockResolvedValue(withReadiness({
        state: 'unknown', source: 'none', reason: 'Work runs on synapse-worker; this server records no worker readiness.',
        observedAt: '', observedAgeSeconds: null,
      }))
      vi.mocked(api.listNotificationChannels).mockResolvedValue([channel('w', 'Security hook', 'webhook')])
      renderAlerting()
      await screen.findByText('Security hook')

      // Navigation stays available: the framework is not reported off.
      expect(screen.queryByText('Notification framework is not enabled')).not.toBeInTheDocument()
      const hook = within(row('Security hook'))
      const test = hook.getByRole('button', { name: 'Test' })
      expect(test).toBeDisabled()
      expect(hook.getByText(/readiness is unconfirmed/)).toBeVisible()
      expect(test).toHaveAccessibleDescription(/readiness is unconfirmed/)
      // Settings that start no work stay available.
      expect(hook.getByRole('button', { name: 'Disable' })).toBeEnabled()
      expect(hook.getByRole('button', { name: 'Edit channel' })).toBeEnabled()
      fireEvent.click(test)
      expect(api.testNotificationChannel).not.toHaveBeenCalled()
    })

    it('shows one readiness explanation when every channel has its own restriction', async () => {
      vi.mocked(api.listCapabilities).mockResolvedValue(withReadiness({
        state: 'unknown', source: 'none', reason: 'No recent worker observation.',
        observedAt: '', observedAgeSeconds: null,
      }))
      const restricted: NotificationChannel[] = [
        channel('d', 'Disabled hook', 'webhook', false),
        { ...channel('p', 'Paused hook', 'webhook'), health: { state: 'paused', consecutive_failures: 5 } },
        channel('s', 'Blocked Slack', 'slack'),
      ]
      vi.mocked(api.listNotificationChannels).mockResolvedValueOnce(restricted)
        .mockResolvedValue([...restricted, channel('w', 'Active hook', 'webhook')])
      renderAlerting()
      await screen.findByText('Disabled hook')
      expect(screen.getByText(/No recent worker observation/)).toBeVisible()
      expect(within(row('Disabled hook')).getByRole('button', { name: 'Test' })).toHaveAccessibleDescription(/enable the channel/i)
      expect(within(row('Paused hook')).getByRole('button', { name: 'Test' })).toHaveAccessibleDescription(/resume the channel/i)
      expect(within(row('Blocked Slack')).getByRole('button', { name: 'Test' })).toHaveAccessibleDescription(/operator disabled slack/i)
      for (const test of screen.getAllByRole('button', { name: 'Test' })) expect(test).toBeDisabled()

      await refreshHistory()
      expect(screen.getByText(/No recent worker observation/)).toBeVisible()
      expect(within(row('Active hook')).getByRole('button', { name: 'Test' })).toHaveAccessibleDescription(/No recent worker observation/)
    })

    it('offers Test when readiness is reported available', async () => {
      vi.mocked(api.listCapabilities).mockResolvedValue(withReadiness({
        state: 'available', source: 'this_process', reason: 'Wired in this API process at startup.',
        observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 0,
      }))
      vi.mocked(api.listNotificationChannels).mockResolvedValue([channel('w', 'Security hook', 'webhook')])
      renderAlerting()
      await screen.findByText('Security hook')
      expect(within(row('Security hook')).getByRole('button', { name: 'Test' })).toBeEnabled()
    })

    it('blocks Test when the catalog is present but does not list notifications', async () => {
      const [, types] = capabilities(['webhook'])
      vi.mocked(api.listCapabilities).mockResolvedValue([types])
      vi.mocked(api.listNotificationChannels).mockResolvedValue([channel('w', 'Security hook', 'webhook')])
      renderAlerting()
      await screen.findByText('Security hook')
      const test = within(row('Security hook')).getByRole('button', { name: 'Test' })
      expect(test).toBeDisabled()
      expect(test).toHaveAccessibleDescription(/does not list notifications/)
      fireEvent.click(test)
      expect(api.testNotificationChannel).not.toHaveBeenCalled()
    })

    it('offers Test when the server predates readiness', async () => {
      vi.mocked(api.listCapabilities).mockResolvedValue(withReadiness(undefined))
      vi.mocked(api.listNotificationChannels).mockResolvedValue([channel('w', 'Security hook', 'webhook')])
      renderAlerting()
      await screen.findByText('Security hook')
      expect(within(row('Security hook')).getByRole('button', { name: 'Test' })).toBeEnabled()
    })
  })

  it('marks nothing when the server does not report channel types', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue(null)
    vi.mocked(api.listNotificationChannels).mockResolvedValue([channel('s', 'Ops Slack', 'slack')])
    renderAlerting()
    await screen.findByText('Ops Slack')
    expect(screen.queryByText('Disabled by operator')).not.toBeInTheDocument()
    expect(within(row('Ops Slack')).getByRole('button', { name: 'Test' })).toBeEnabled()
  })
})
