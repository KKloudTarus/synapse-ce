import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { NotificationChannel } from '../../lib/api'
import { resetCapabilityCache } from '../../lib/capabilities'
import type { Capability } from '../../lib/types'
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
    listNotificationAttempts: vi.fn(),
    createNotificationChannel: vi.fn(),
    updateNotificationChannel: vi.fn(),
    testNotificationChannel: vi.fn(),
    listEngagements: vi.fn(),
    ownershipTeams: vi.fn(),
  },
}))

const ALL_TYPES = ['webhook', 'slack', 'slack_bot', 'email', 'teams', 'telegram', 'google_chat', 'discord', 'mattermost', 'rocket_chat', 'pagerduty', 'jsm']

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

function channel(id: string, name: string, type: NotificationChannel['type'], destination: string): NotificationChannel {
  return { id, name, type, enabled: true, destination, revision: 3, secret_version: 1, created_at: '', updated_at: '' }
}

async function chooseType(label: string) {
  fireEvent.click(await screen.findByRole('combobox', { name: 'Type' }))
  fireEvent.click(await screen.findByRole('option', { name: label }))
}

function addForm() {
  const form = screen.getByRole('button', { name: 'Add channel' }).closest('form')
  if (!form) throw new Error('no channel form')
  return within(form)
}

describe('chat and pager notification channels', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    resetCapabilityCache()
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', { configurable: true, value: vi.fn() })
    vi.mocked(api.me).mockResolvedValue({ role: 'admin' } as never)
    vi.mocked(api.listCapabilities).mockResolvedValue(capabilities(ALL_TYPES))
    vi.mocked(api.listNotificationRules).mockResolvedValue([])
    vi.mocked(api.listNotificationEventTypes).mockResolvedValue([])
    vi.mocked(api.notificationDeliveryPage).mockResolvedValue({ items: [] })
    vi.mocked(api.listEngagements).mockResolvedValue([])
    vi.mocked(api.ownershipTeams).mockResolvedValue({ items: [] })
    vi.mocked(api.listNotificationChannels).mockResolvedValue([])
    vi.mocked(api.createNotificationChannel).mockResolvedValue(channel('n', 'new', 'teams', 'https://x/…'))
    vi.mocked(api.updateNotificationChannel).mockResolvedValue(channel('n', 'new', 'teams', 'https://x/…'))
  })

  it('offers every advertised chat type', async () => {
    await openNewChannel()
    fireEvent.click(await screen.findByRole('combobox', { name: 'Type' }))
    for (const label of ['Slack app (bot token)', 'Microsoft Teams (Workflows)', 'Telegram bot', 'Google Chat incoming webhook', 'Discord webhook', 'Mattermost', 'Rocket.Chat', 'PagerDuty', 'Jira Service Management']) {
      expect(await screen.findByRole('option', { name: label })).toBeInTheDocument()
    }
  })

  it.each([
    ['Slack app (bot token)', 'Bot token', 'PagerDuty', 'Routing key', 'https://events.pagerduty.com/v2/enqueue'],
    ['Slack app (bot token)', 'Bot token', 'Jira Service Management', 'Integration API key', 'https://api.atlassian.com/jsm/ops/integration/v2/alerts'],
    ['Telegram bot', 'Bot token', 'PagerDuty', 'Routing key', 'https://events.pagerduty.com/v2/enqueue'],
    ['PagerDuty', 'Routing key', 'Jira Service Management', 'Integration API key', 'https://api.atlassian.com/jsm/ops/integration/v2/alerts'],
    ['Jira Service Management', 'Integration API key', 'PagerDuty', 'Routing key', 'https://events.pagerduty.com/v2/enqueue'],
  ])('requires a fresh credential when switching %s credentials (%s) to %s', async (source, sourceKey, target, targetKey, endpoint) => {
    await openNewChannel()
    await chooseType(source)
    const form = addForm()
    fireEvent.change(form.getByLabelText('Name'), { target: { value: 'Synthetic channel' } })
    fireEvent.change(form.getByLabelText(sourceKey), { target: { value: 'xoxb-synthetic-previous-token' } })
    if (source === 'Slack app (bot token)') {
      fireEvent.change(form.getByLabelText('Conversation ID'), { target: { value: 'C0123456789' } })
      fireEvent.click(form.getByRole('checkbox', { name: /Allow Slack Connect/ }))
    } else if (source === 'Telegram bot') {
      fireEvent.change(form.getByLabelText('Chat ID'), { target: { value: '-1001234567890' } })
      fireEvent.change(form.getByLabelText('Topic ID (optional)'), { target: { value: '12' } })
    } else {
      fireEvent.change(form.getByLabelText(/Events API endpoint/), { target: { value: 'https://provider.example.test/synthetic' } })
    }

    await chooseType(target)
    expect(form.getByLabelText('Name')).toHaveValue('Synthetic channel')
    expect(form.getByLabelText(/Events API endpoint/)).toHaveValue('')
    expect(form.getByLabelText(targetKey)).toHaveValue('')
    fireEvent.change(form.getByLabelText(/Events API endpoint/), { target: { value: endpoint } })
    expect(form.getByRole('button', { name: 'Add channel' })).toBeDisabled()

    await chooseType(source)
    expect(form.getByLabelText(sourceKey)).toHaveValue('')
    if (source === 'Slack app (bot token)') {
      expect(form.getByLabelText('Conversation ID')).toHaveValue('')
      expect(form.getByRole('checkbox', { name: /Allow Slack Connect/ })).not.toBeChecked()
    } else if (source === 'Telegram bot') {
      expect(form.getByLabelText('Chat ID')).toHaveValue('')
      expect(form.getByLabelText('Topic ID (optional)')).toHaveValue('')
    }
    await chooseType(target)
    fireEvent.change(form.getByLabelText(/Events API endpoint/), { target: { value: endpoint } })
    fireEvent.change(form.getByLabelText(targetKey), { target: { value: 'synthetic-fresh-provider-key' } })
    fireEvent.click(form.getByRole('button', { name: 'Add channel' }))
    await waitFor(() => expect(api.createNotificationChannel).toHaveBeenCalled())
    expect(vi.mocked(api.createNotificationChannel).mock.calls[0][0]).toMatchObject({
      secret: 'synthetic-fresh-provider-key', conversation_id: undefined, chat_id: undefined,
    })
  })

  it.each([
    ['Microsoft Teams (Workflows)', 'teams', 'Teams Workflows webhook URL', 'https://prod-1.westus.logic.azure.com/workflows/a?sig=s'],
    ['Google Chat incoming webhook', 'google_chat', 'Google Chat webhook URL', 'https://chat.googleapis.com/v1/spaces/A/messages?key=k&token=t'],
    ['Discord webhook', 'discord', 'Discord webhook URL', 'https://discord.com/api/webhooks/1/tok'],
    ['Mattermost', 'mattermost', 'Mattermost webhook URL', 'https://mattermost.example/hooks/test-token'],
    ['Rocket.Chat', 'rocket_chat', 'Rocket.Chat webhook URL', 'https://rocket.example/hooks/test-token'],
  ])('creates a %s channel from its full URL', async (label, type, urlLabel, url) => {
    await openNewChannel()
    await chooseType(label)
    const form = addForm()
    const input = form.getByLabelText(urlLabel)
    // The URL is the credential, so it is never shown in clear text.
    expect(input).toHaveAttribute('type', 'password')
    expect(form.queryByLabelText('HMAC secret')).not.toBeInTheDocument()
    fireEvent.change(form.getByLabelText('Name'), { target: { value: 'Security chat' } })
    fireEvent.change(input, { target: { value: url } })
    fireEvent.click(form.getByRole('button', { name: 'Add channel' }))
    await waitFor(() => expect(api.createNotificationChannel).toHaveBeenCalled())
    const sent = vi.mocked(api.createNotificationChannel).mock.calls[0][0]
    expect(sent).toMatchObject({ name: 'Security chat', type, url })
    expect(sent.secret).toBeUndefined()
    expect(sent.chat_id).toBeUndefined()
  })

  it.each([
    ['PagerDuty', 'pagerduty', 'Events API endpoint', 'Routing key', 'https://events.pagerduty.com/v2/enqueue'],
    ['Jira Service Management', 'jsm', 'Integration Events API endpoint', 'Integration API key', 'https://api.atlassian.com/jsm/ops/integration/v2/alerts'],
  ])('requires a write-only credential for %s', async (label, type, endpointLabel, keyLabel, url) => {
    await openNewChannel()
    await chooseType(label)
    const form = addForm()
    fireEvent.change(form.getByLabelText('Name'), { target: { value: 'Test on-call' } })
    fireEvent.change(form.getByLabelText(endpointLabel), { target: { value: url } })
    expect(form.getByRole('button', { name: 'Add channel' })).toBeDisabled()
    const key = form.getByLabelText(keyLabel)
    expect(key).toHaveAttribute('type', 'password')
    fireEvent.change(key, { target: { value: 'test-routing-credential' } })
    fireEvent.click(form.getByRole('button', { name: 'Add channel' }))
    await waitFor(() => expect(api.createNotificationChannel).toHaveBeenCalled())
    expect(vi.mocked(api.createNotificationChannel).mock.calls[0][0]).toMatchObject({ type, url, secret: 'test-routing-credential' })
    expect(key).not.toBeInTheDocument()
  })

  it('creates a Telegram channel from a bot token, chat and topic', async () => {
    await openNewChannel()
    await chooseType('Telegram bot')
    const form = addForm()
    expect(form.queryByLabelText(/webhook URL/i)).not.toBeInTheDocument()
    expect(form.getByLabelText('Bot token')).toHaveAttribute('type', 'password')
    fireEvent.change(form.getByLabelText('Name'), { target: { value: 'On-call' } })
    const add = form.getByRole('button', { name: 'Add channel' })
    fireEvent.change(form.getByLabelText('Bot token'), { target: { value: ' 123456789:AAH-token ' } })
    expect(add).toBeDisabled() // no chat yet
    fireEvent.change(form.getByLabelText('Chat ID'), { target: { value: 'not a chat' } })
    expect(add).toBeDisabled()
    fireEvent.change(form.getByLabelText('Chat ID'), { target: { value: '-1001234567890' } })
    fireEvent.change(form.getByLabelText('Topic ID (optional)'), { target: { value: '12x' } })
    expect(add).toBeDisabled()
    fireEvent.change(form.getByLabelText('Topic ID (optional)'), { target: { value: '12' } })
    expect(add).toBeEnabled()
    fireEvent.click(add)
    await waitFor(() => expect(api.createNotificationChannel).toHaveBeenCalled())
    expect(vi.mocked(api.createNotificationChannel).mock.calls[0][0]).toMatchObject({
      type: 'telegram', secret: '123456789:AAH-token', chat_id: '-1001234567890', thread_id: 12, url: undefined,
    })
  })

  it('lists chat channels by name with only the masked host', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      channel('t', 'Teams ops', 'teams', 'https://prod-1.westus.logic.azure.com/…'),
      channel('g', 'Telegram on-call', 'telegram', 'https://api.telegram.org/…'),
    ])
    renderAlerting()
    const teams = within((await screen.findByText('Teams ops')).closest('li') as HTMLElement)
    expect(teams.getByText('Microsoft Teams (Workflows)')).toBeInTheDocument()
    expect(teams.getByText('https://prod-1.westus.logic.azure.com/…')).toBeInTheDocument()
    const telegram = within(screen.getByText('Telegram on-call').closest('li') as HTMLElement)
    expect(telegram.getByText('Telegram bot')).toBeInTheDocument()
  })

  it('renames a Telegram channel without re-entering the token, and asks for it to change the chat', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      channel('g', 'Telegram on-call', 'telegram', 'https://api.telegram.org/…'),
    ])
    renderAlerting()
    const item = within((await screen.findByText('Telegram on-call')).closest('li') as HTMLElement)
    fireEvent.click(item.getByRole('button', { name: 'Edit channel' }))
    expect(await screen.findByText(/enter the bot token and chat ID again/)).toBeInTheDocument()
    const form = within(screen.getByRole('button', { name: 'Save channel' }).closest('form') as HTMLElement)
    expect(form.getByLabelText('Bot token')).toHaveValue('')
    const save = form.getByRole('button', { name: 'Save channel' })
    fireEvent.change(form.getByLabelText('Name'), { target: { value: 'Telegram SOC' } })
    expect(save).toBeEnabled()
    // A new chat alone is a partial destination; the token is required with it.
    fireEvent.change(form.getByLabelText('Chat ID'), { target: { value: '-100999' } })
    expect(save).toBeDisabled()
    fireEvent.change(form.getByLabelText('Chat ID'), { target: { value: '' } })
    fireEvent.click(save)
    await waitFor(() => expect(api.updateNotificationChannel).toHaveBeenCalled())
    const [id, sent] = vi.mocked(api.updateNotificationChannel).mock.calls[0]
    expect(id).toBe('g')
    expect(sent).toMatchObject({ name: 'Telegram SOC', revision: 3 })
    expect(sent.secret).toBe('')
    expect(sent.chat_id).toBeUndefined()
    expect(sent.thread_id).toBeUndefined()
  })

  it('tells an editor of a URL channel to paste the full URL to replace it', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      channel('d', 'Discord SOC', 'discord', 'https://discord.com/…'),
    ])
    renderAlerting()
    const item = within((await screen.findByText('Discord SOC')).closest('li') as HTMLElement)
    fireEvent.click(item.getByRole('button', { name: 'Edit channel' }))
    expect(await screen.findByText(/paste the full new URL/)).toBeInTheDocument()
    expect(screen.getByLabelText('Discord webhook URL')).toHaveValue('')
  })

  it('lets an integration administrator lower, but not raise, an existing data class', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'integration_admin' } as never)
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      { ...channel('d', 'Discord SOC', 'discord', 'https://discord.com/…'), data_class: 'detail' },
    ])
    renderAlerting()

    const item = within((await screen.findByText('Discord SOC')).closest('li') as HTMLElement)
    fireEvent.click(item.getByRole('button', { name: 'Edit channel' }))
    const form = within(screen.getByRole('button', { name: 'Save channel' }).closest('form') as HTMLElement)
    const dataClass = form.getByRole('combobox', { name: 'Data class' })
    expect(dataClass).toHaveAccessibleDescription('You can lower this destination’s data class. Raising it requires a tenant administrator.')
    fireEvent.click(dataClass)
    fireEvent.click(await screen.findByRole('option', { name: /Summary — signal/ }))
    fireEvent.click(form.getByRole('button', { name: 'Save channel' }))

    await waitFor(() =>
      expect(api.updateNotificationChannel).toHaveBeenCalledWith(
        'd',
        expect.objectContaining({ data_class: 'summary', revision: 3 }),
      ),
    )
  })

  it('requires an administrator’s explicit raw-event opt-in and uses detail class', async () => {
    await openNewChannel()
    await screen.findByRole('button', { name: 'Add channel' })
    const form = addForm()
    fireEvent.change(form.getByLabelText('Name'), { target: { value: 'Forensics hook' } })
    fireEvent.change(form.getByLabelText('Webhook URL'), { target: { value: 'https://hooks.example.test/in' } })
    fireEvent.change(form.getByLabelText('HMAC secret'), { target: { value: '0123456789abcdef' } })
    fireEvent.click(form.getByRole('checkbox', { name: /Send the raw event envelope/ }))
    expect(form.getByRole('checkbox', { name: /Send the template body/ })).toBeDisabled()
    fireEvent.click(form.getByRole('button', { name: 'Add channel' }))

    await waitFor(() =>
      expect(api.createNotificationChannel).toHaveBeenCalledWith(
        expect.objectContaining({ raw_event: true, data_class: 'detail' }),
      ),
    )
  })

  it('clears raw-event state when a new webhook changes type and changes back', async () => {
    await openNewChannel()
    await screen.findByRole('button', { name: 'Add channel' })
    const form = addForm()
    fireEvent.change(form.getByLabelText('Name'), { target: { value: 'Switched hook' } })
    fireEvent.change(form.getByLabelText('Webhook URL'), { target: { value: 'https://hooks.example.test/in' } })
    fireEvent.change(form.getByLabelText('HMAC secret'), { target: { value: '0123456789abcdef' } })
    fireEvent.click(form.getByRole('checkbox', { name: /Send the raw event envelope/ }))

    fireEvent.click(form.getByRole('combobox', { name: 'Type' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Email (SMTP)' }))
    fireEvent.click(form.getByRole('combobox', { name: 'Type' }))
    fireEvent.click(await screen.findByRole('option', { name: 'Signed webhook' }))

    expect(form.getByRole('checkbox', { name: /Send the raw event envelope/ })).not.toBeChecked()
    expect(form.getByRole('combobox', { name: 'Data class' })).toHaveTextContent(/Summary — signal/)
    expect(form.getByRole('combobox', { name: 'Data class' })).toBeEnabled()
    expect(form.getByLabelText('Webhook URL')).toHaveValue('')
    expect(form.getByLabelText('HMAC secret')).toHaveValue('')
    expect(form.getByRole('button', { name: 'Add channel' })).toBeDisabled()
    fireEvent.change(form.getByLabelText('Webhook URL'), { target: { value: 'https://hooks.example.test/in' } })
    fireEvent.change(form.getByLabelText('HMAC secret'), { target: { value: '0123456789abcdef' } })
    fireEvent.click(form.getByRole('button', { name: 'Add channel' }))
    await waitFor(() =>
      expect(api.createNotificationChannel).toHaveBeenCalledWith(
        expect.objectContaining({ raw_event: undefined, data_class: undefined }),
      ),
    )
  })
})
