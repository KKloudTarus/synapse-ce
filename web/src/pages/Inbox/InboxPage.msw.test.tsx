import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { http, HttpResponse } from 'msw'
import { setupServer } from 'msw/node'
import type { InboxPreference } from '../../lib/api'
import { NotificationBell } from '../../components/layout/NotificationBell'
import { InboxPage } from './InboxPage'

// The page is driven through the real API client here, so these tests pin the HTTP contract the
// console depends on: the paths, the query parameters and the request bodies, not a mocked module.
// #1417 asks for exactly that.

type Row = {
  id: string
  event_id: string
  event_type: string
  title: string
  summary: string
  link_path: string
  created_at: string
  read_at?: string
}

const notice: Row = {
  id: 'n1', event_id: 'e1', event_type: 'notification.destination_changed',
  title: 'Notification destination created', summary: 'operator created the webhook destination https://hooks.example.test.',
  link_path: '/settings/alerting', created_at: '2026-10-18T13:44:44Z',
}
const external: Row = {
  ...notice, id: 'n2', title: 'Finding assigned', summary: 'A finding was assigned to you.',
  link_path: 'https://evil.example/phish',
}

let rows: Row[] = []
const seen: { inbox: string[]; reads: string[]; markAll: number } = { inbox: [], reads: [], markAll: 0 }
let inboxStatus = 200

const server = setupServer(
  http.get('/api/v1/me/inbox/unread', () => HttpResponse.json({ unread: rows.filter(row => !row.read_at).length })),
  http.get('/api/v1/me/inbox', ({ request }) => {
    const url = new URL(request.url)
    seen.inbox.push(url.search)
    if (inboxStatus !== 200) return new HttpResponse('unavailable', { status: inboxStatus })
    const unread = url.searchParams.get('unread') === 'true'
    return HttpResponse.json({ items: unread ? rows.filter((row) => !row.read_at) : rows })
  }),
  http.get('/api/v1/me/notification-preferences', () => HttpResponse.json({ items: [] })),
  http.post('/api/v1/me/inbox/read', () => {
    seen.markAll += 1
    rows = rows.map((row) => ({ ...row, read_at: '2026-10-18T14:00:00Z' }))
    return new HttpResponse(null, { status: 204 })
  }),
  http.post('/api/v1/me/inbox/:id/read', ({ params }) => {
    seen.reads.push(String(params.id))
    rows = rows.map((row) => (row.id === params.id ? { ...row, read_at: '2026-10-18T14:00:00Z' } : row))
    return new HttpResponse(null, { status: 204 })
  }),
)

beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
beforeEach(() => {
  rows = [{ ...notice }, { ...external }]
  seen.inbox = []
  seen.reads = []
  seen.markAll = 0
  inboxStatus = 200
})
afterEach(() => server.resetHandlers())
afterAll(() => server.close())

describe('InboxPage over the real client', () => {
  it('reconciles a bell update once when a delayed unread page returns an old empty list', async () => {
    rows = []
    let release!: () => void
    const pending = new Promise<void>(resolve => { release = resolve })
    let unreadRequests = 0
    server.use(http.get('/api/v1/me/inbox', async ({ request }) => {
      const items = [...rows]
      if (new URL(request.url).searchParams.get('unread') === 'true' && ++unreadRequests === 1) await pending
      return HttpResponse.json({ items })
    }))
    render(<MemoryRouter><NotificationBell /><InboxPage /></MemoryRouter>)
    await screen.findByRole('link', { name: 'Notifications, 0 unread' })
    await screen.findByText('No notifications.')
    fireEvent.click(screen.getByLabelText('Unread only'))
    try {
      await waitFor(() => expect(unreadRequests).toBe(1))
      rows = [notice]
      document.dispatchEvent(new Event('visibilitychange'))
      await screen.findByRole('link', { name: 'Notifications, 1 unread' })
      expect(unreadRequests).toBe(1)
    } finally {
      release()
    }
    expect(await screen.findByText(notice.title)).toBeInTheDocument()
    expect(screen.queryByText('No unread notifications.')).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Mark all read' })).toBeEnabled()
    expect(unreadRequests).toBe(2)
  })

  it('uses the total beyond a read first page and retries the right page after refresh fails', async () => {
    const first = { ...notice, read_at: '2026-10-18T14:00:00Z' }
    rows = [first, external]
    let fail = false
    server.use(http.get('/api/v1/me/inbox', ({ request }) => {
      const cursor = new URL(request.url).searchParams.get('cursor')
      if (cursor) return HttpResponse.json({ items: [external] })
      if (fail) return new HttpResponse(null, { status: 503 })
      return HttpResponse.json({ items: [rows[0]], next: 'later' })
    }))
    render(<MemoryRouter><NotificationBell /><InboxPage /></MemoryRouter>)
    await screen.findByText(first.title)
    await screen.findByRole('link', { name: 'Notifications, 1 unread' })
    expect(screen.getByRole('button', { name: 'Mark all read' })).toBeEnabled()
    fail = true
    rows.unshift({ ...notice, id: 'new', title: 'A new notification' })
    document.dispatchEvent(new Event('visibilitychange'))
    expect(await screen.findByRole('alert')).toHaveTextContent('HTTP 503')
    expect(screen.getByText(first.title)).toBeInTheDocument()
    fail = false
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('A new notification')).toBeInTheDocument()
    expect(screen.queryByText(external.title)).not.toBeInTheDocument()
  })

  it('syncs the bell and unread filter on arrival and reading the last message', async () => {
    rows = []
    render(<MemoryRouter><NotificationBell /><InboxPage /></MemoryRouter>)
    await screen.findByRole('link', { name: 'Notifications, 0 unread' })
    const markAll = screen.getByRole('button', { name: 'Mark all read' })
    expect(markAll).toBeDisabled()
    fireEvent.click(screen.getByLabelText('Unread only'))
    await screen.findByRole('button', { name: 'Show all notifications' })
    rows = [notice]
    document.dispatchEvent(new Event('visibilitychange'))
    await screen.findByRole('link', { name: 'Notifications, 1 unread' })
    const read = await screen.findByRole('button', { name: 'Mark read' })
    expect(markAll).toBeEnabled()
    fireEvent.click(read)
    await screen.findByRole('link', { name: 'Notifications, 0 unread' })
    expect(markAll).toBeDisabled()
    expect(screen.queryByText(notice.title)).not.toBeInTheDocument()
    fireEvent.click(await screen.findByRole('button', { name: 'Show all notifications' }))
    expect(await screen.findByText(notice.title)).toBeInTheDocument()
    expect(screen.getByLabelText('Unread only')).not.toBeChecked()
  })

  it('restores the inherited choice with the saved revision after reopening the inbox', async () => {
    let current: InboxPreference = {
      event_type: 'approval.decided', channel: 'in_app', state: 'inherit', revision: 0,
      available: true, mandatory: false, default: true,
    }
    const changes: unknown[] = []
    server.use(
      http.get('/api/v1/me/notification-preferences', () => HttpResponse.json({ items: [current] })),
      http.put('/api/v1/me/notification-preferences', async ({ request }) => {
        const body = await request.json() as InboxPreference
        changes.push(body)
        current = { ...current, state: body.state, revision: current.revision + 1 }
        return HttpResponse.json(current)
      }),
    )
    const view = render(<MemoryRouter><InboxPage /></MemoryRouter>)
    fireEvent.change(await screen.findByDisplayValue('Use the default (on)'), { target: { value: 'disabled' } })
    await screen.findByText('Saved')
    view.unmount()
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    fireEvent.change(await screen.findByDisplayValue('Disabled'), { target: { value: 'inherit' } })
    await screen.findByText('Saved')
    expect(screen.getByDisplayValue('Use the default (on)')).toBeInTheDocument()
    expect(changes).toEqual([
      { event_type: 'approval.decided', channel: 'in_app', state: 'disabled', revision: 0 },
      { event_type: 'approval.decided', channel: 'in_app', state: 'inherit', revision: 1 },
    ])
  })

  it('lists what the API returned and asks for the documented page size', async () => {
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    expect(await screen.findByText('Notification destination created')).toBeInTheDocument()
    expect(screen.getByText('operator created the webhook destination https://hooks.example.test.')).toBeInTheDocument()
    expect(seen.inbox[0]).toContain('limit=25')
    expect(seen.inbox[0]).not.toContain('unread=true')
  })

  it('opens an internal link and refuses an external one, marking only the opened row read', async () => {
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    const open = await screen.findByRole('link', { name: 'Open' })
    expect(open).toHaveAttribute('href', '/settings/alerting')
    expect(screen.getByText('No linked page')).toBeInTheDocument()
    fireEvent.click(open)
    await waitFor(() => expect(seen.reads).toEqual(['n1']))
  })

  it('asks the server for unread rows rather than filtering what it already has', async () => {
    rows = [{ ...notice, read_at: '2026-10-18T13:50:00Z' }, { ...external }]
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    await screen.findByText('Finding assigned')
    fireEvent.click(screen.getByLabelText('Unread only'))
    await waitFor(() => expect(seen.inbox.some((search) => search.includes('unread=true'))).toBe(true))
    await waitFor(() => expect(screen.queryByText('Notification destination created')).not.toBeInTheDocument())
  })

  it('marks every row read and reloads from the server instead of guessing', async () => {
    render(<MemoryRouter><NotificationBell /><InboxPage /></MemoryRouter>)
    await screen.findByRole('link', { name: 'Notifications, 2 unread' })
    await screen.findByText('Notification destination created')
    fireEvent.click(screen.getByRole('button', { name: 'Mark all read' }))
    await waitFor(() => expect(seen.markAll).toBe(1))
    await waitFor(() => expect(seen.inbox.length).toBeGreaterThan(1))
    fireEvent.click(screen.getByLabelText('Unread only'))
    expect(await screen.findByText('No unread notifications.')).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: 'Notifications, 0 unread' })).toBeInTheDocument()
  })

  it('reports a failing API instead of showing an empty inbox as if it were quiet', async () => {
    inboxStatus = 503
    render(<MemoryRouter><InboxPage /></MemoryRouter>)
    // The page subtitle is permanent prose, so the assertion has to be the alert itself.
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent('HTTP 503')
    expect(screen.queryByText('No notifications.')).not.toBeInTheDocument()
    inboxStatus = 200
    fireEvent.click(screen.getByRole('button', { name: /Retry/i }))
    expect(await screen.findByText(notice.title)).toBeInTheDocument()
  })
})
