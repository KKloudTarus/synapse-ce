import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api, type InboxPreference } from '../../lib/api'
import { InboxPage } from './InboxPage'

vi.mock('../../lib/api', () => ({
  api: {
    inboxPage: vi.fn(),
    inboxPreferences: vi.fn(),
    markInboxRead: vi.fn(),
    markInboxAllRead: vi.fn(),
    saveInboxPreference: vi.fn(),
  },
}))

const item = {
  id: 'n1', event_id: 'e1', event_type: 'finding.ownership_changed', title: 'Finding ownership changed',
  summary: 'A finding changed.', link_path: '/engagements/eng%2F1/findings#finding-f1', created_at: '2026-09-26T00:00:00Z',
}

const preference: InboxPreference = {
  event_type: 'finding.ownership_changed', channel: 'email', state: 'inherit', revision: 2,
  mandatory: false, available: true, default: true, reason: 'Add and verify an email address in My profile to receive these.',
}

describe('InboxPage', () => {
  beforeEach(() => { vi.resetAllMocks() })

  it('opens an internal finding link and refuses an external event url', async () => {
    vi.mocked(api.inboxPage).mockResolvedValue({ items: [item, { ...item, id: 'n2', title: 'External', link_path: 'https://evil.example/phish' }] })
    vi.mocked(api.inboxPreferences).mockResolvedValue({ items: [] })
    vi.mocked(api.markInboxRead).mockResolvedValue()
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    expect(await screen.findByRole('link', { name: 'Open' })).toHaveAttribute('href', item.link_path)
    expect(screen.getByText('No linked page')).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('link', { name: 'Open' }))
    expect(api.markInboxRead).toHaveBeenCalledWith('n1')
  })

  it('reloads after mark all instead of guessing the new count', async () => {
    vi.mocked(api.inboxPage).mockResolvedValueOnce({ items: [item] }).mockResolvedValueOnce({ items: [{ ...item, read_at: '2026-09-26T01:00:00Z' }] })
    vi.mocked(api.inboxPreferences).mockResolvedValue({ items: [] })
    vi.mocked(api.markInboxAllRead).mockResolvedValue()
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    await screen.findByText(item.title)
    fireEvent.click(screen.getByRole('button', { name: 'Mark all read' }))
    expect(await screen.findByText('Finding ownership changed')).toBeInTheDocument()
    expect(api.markInboxAllRead).toHaveBeenCalledTimes(1)
    expect(api.inboxPage).toHaveBeenCalledTimes(2)
  })

  it('keeps a mandatory channel locked and saves an explicit mute', async () => {
    vi.mocked(api.inboxPage).mockResolvedValue({ items: [] })
    vi.mocked(api.inboxPreferences).mockResolvedValue({ items: [
      { event_type: 'notification.destination_changed', channel: 'in_app', state: 'inherit', revision: 0, mandatory: true, available: true },
      preference,
      { event_type: 'finding.ownership_changed', channel: 'slack', state: 'disabled', revision: 0, mandatory: false, available: false, reason: 'Slack direct messages are not available yet.' },
    ] })
    vi.mocked(api.saveInboxPreference).mockResolvedValue({ event_type: 'finding.ownership_changed', channel: 'email', state: 'disabled', revision: 3, mandatory: false, available: true })
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    expect(await screen.findByText('In-app delivery is required.')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: /finding · ownership changed/i }))
    expect(screen.getByText('Slack direct messages are not available yet.')).toBeInTheDocument()
    const email = screen.getByRole('combobox', { name: /email/i })
    expect(email).toHaveAccessibleDescription(preference.reason)
    fireEvent.change(email, { target: { value: 'disabled' } })
    expect(await screen.findByText('Saved')).toBeInTheDocument()
    expect(await screen.findByDisplayValue('Disabled')).toBeInTheDocument()
    expect(api.saveInboxPreference).toHaveBeenCalledWith(expect.objectContaining({ channel: 'email', state: 'disabled', revision: 2 }))
  })

  it('keeps the listed default when a save reply carries other metadata', async () => {
    vi.mocked(api.inboxPage).mockResolvedValue({ items: [] })
    vi.mocked(api.inboxPreferences).mockResolvedValue({ items: [
      { event_type: 'finding.ownership_changed', channel: 'in_app', state: 'enabled', revision: 1, mandatory: false, default: true, available: true },
    ] })
    // A reply whose metadata could not be reloaded must not turn the default off.
    vi.mocked(api.saveInboxPreference).mockResolvedValue({ event_type: 'finding.ownership_changed', channel: 'in_app', state: 'inherit', revision: 2, mandatory: false, default: false, available: true })
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    const select = await screen.findByRole('combobox', { name: /in-app/i })
    fireEvent.change(select, { target: { value: 'inherit' } })
    await screen.findByText('Saved')
    expect(await screen.findByDisplayValue('Use the default (on)')).toBeInTheDocument()
    expect(screen.queryByText('Use the default (off)')).not.toBeInTheDocument()
  })

  it('opens events by keyboard and tabs through their channels without mounting the full catalogue', async () => {
    const user = userEvent.setup()
    // One row for every configurable event on every personal channel: 33 x 4 = 132 rows today.
    const prefs = Array.from({ length: 33 }, (_, event) => ['in_app', 'email', 'slack', 'teams'].map((channel) => ({
      event_type: `event_${event}.happened`, channel, state: 'inherit' as const, revision: 0, mandatory: false, available: true,
    }))).flat()
    vi.mocked(api.inboxPage).mockResolvedValue({ items: [] })
    vi.mocked(api.inboxPreferences).mockResolvedValue({ items: prefs })
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    const region = within(screen.getByRole('region', { name: 'Delivery preferences' }))
    const last = await region.findByRole('button', { name: /event 32 · happened/i, expanded: false })
    expect(region.getAllByRole('button')).toHaveLength(33)
    expect(region.getAllByRole('combobox', { hidden: true })).toHaveLength(4)
    last.focus()
    await user.keyboard('{Enter}')
    expect(last).toHaveAttribute('aria-expanded', 'true')
    for (const channel of ['In-app', 'Email', 'Slack DM', 'Microsoft Teams']) {
      await user.tab()
      expect(document.activeElement).toHaveAccessibleName(new RegExp(`${channel}.*event 32`, 'i'))
    }
  })

  it('loads and retries delivery preferences independently of messages', async () => {
    vi.mocked(api.inboxPage).mockResolvedValue({ items: [item] })
    vi.mocked(api.inboxPreferences).mockRejectedValueOnce(new Error('Preferences unavailable')).mockResolvedValue({ items: [] })
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    const region = within(screen.getByRole('region', { name: 'Delivery preferences' }))
    expect(region.getByRole('status')).toHaveTextContent('Loading')
    expect(await region.findByRole('alert')).toHaveTextContent('Preferences unavailable')
    expect(screen.getByText(item.title)).toBeInTheDocument()
    fireEvent.click(region.getByRole('button', { name: /retry/i }))
    expect(await region.findByText(/no delivery preferences/i)).toBeInTheDocument()
    expect(api.inboxPage).toHaveBeenCalledTimes(1)
  })

  it('keeps pending, conflict recovery and a subsequent save scoped to the same event and channel', async () => {
    const other = { ...preference, event_type: 'approval.decided' }
    vi.mocked(api.inboxPage).mockResolvedValue({ items: [item] })
    vi.mocked(api.inboxPreferences)
      .mockResolvedValueOnce({ items: [preference, other] })
      .mockResolvedValue({ items: [other, { ...preference, revision: 4, state: 'enabled' }] })
    let rejectSave!: (error: Error) => void
    vi.mocked(api.saveInboxPreference)
      .mockImplementationOnce(() => new Promise((_, reject) => { rejectSave = reject }))
      .mockResolvedValue({ ...preference, state: 'inherit', revision: 5 })
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    const email = await screen.findByRole('combobox', { name: /email.*finding/i })
    fireEvent.change(email, { target: { value: 'disabled' } })
    expect(email).toBeDisabled()
    expect(screen.getByRole('status')).toHaveTextContent('Saving')
    fireEvent.click(screen.getByRole('button', { name: /approval · decided/i }))
    const neighbor = screen.getByRole('combobox', { name: /email.*approval/i })
    expect(neighbor).toBeEnabled()
    fireEvent.click(screen.getByLabelText('Unread only'))
    await act(async () => { rejectSave(new Error('Preference revision is stale')) })
    expect(email).toHaveValue('inherit')
    expect(email).toHaveAccessibleDescription(/revision is stale/)
    expect(api.inboxPreferences).toHaveBeenCalledTimes(1)
    fireEvent.click(screen.getByRole('button', { name: 'Reload choice' }))
    await screen.findByDisplayValue('Enabled')
    expect(email).toHaveValue('enabled')
    expect(neighbor).toHaveValue('inherit')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    fireEvent.change(email, { target: { value: 'inherit' } })
    await screen.findByText('Saved')
    expect(api.saveInboxPreference).toHaveBeenLastCalledWith({
      event_type: preference.event_type, channel: 'email', state: 'inherit', revision: 4,
    })
    expect(api.inboxPage).toHaveBeenCalledTimes(2)
  })

  it('keeps the newest page when an older request finishes last', async () => {
    let resolveOlder: (value: { items: typeof item[] }) => void = () => {}
    vi.mocked(api.inboxPage)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveOlder = resolve }))
      .mockResolvedValueOnce({ items: [{ ...item, id: 'fresh', title: 'Fresh notice' }] })
    vi.mocked(api.inboxPreferences).mockResolvedValue({ items: [] })
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    fireEvent.click(screen.getByRole('checkbox', { name: 'Unread only' }))
    expect(await screen.findByText('Fresh notice')).toBeInTheDocument()
    await act(async () => { resolveOlder({ items: [item] }) })
    expect(screen.getByText('Fresh notice')).toBeInTheDocument()
    expect(screen.queryByText('Finding ownership changed')).not.toBeInTheDocument()
  })

  it('shows an error when mark all fails and keeps the loaded list', async () => {
    vi.mocked(api.inboxPage).mockResolvedValue({ items: [item] })
    vi.mocked(api.inboxPreferences).mockResolvedValue({ items: [] })
    vi.mocked(api.markInboxAllRead).mockRejectedValue(new Error('conflict'))
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    await screen.findByText(item.title)
    fireEvent.click(screen.getByRole('button', { name: 'Mark all read' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('conflict')
    expect(screen.getByText('Finding ownership changed')).toBeInTheDocument()
    expect(api.inboxPage).toHaveBeenCalledTimes(1)
  })
})
