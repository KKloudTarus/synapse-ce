import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import logo from '../../../assets/logo.png'
import { api, ApiError, type NotificationChannel, type NotificationEventSpec, type NotificationTemplatePreview } from '../../../lib/api'
import { resetCapabilityCache } from '../../../lib/capabilities'
import type { Capability } from '../../../lib/types'
import { PREVIEW_DEBOUNCE_MS, PreviewPanel } from './PreviewPanel'

vi.mock('../../../lib/api', async (original) => ({
  ...(await original<typeof import('../../../lib/api')>()),
  api: {
    listCapabilities: vi.fn(),
    listNotificationChannels: vi.fn(),
    listNotificationTemplatePreviewEvents: vi.fn(),
    previewNotificationTemplate: vi.fn(),
    sendNotificationTemplatePreviewTest: vi.fn(),
  },
}))

const CHANNEL: NotificationChannel = {
  id: 'email-1', name: 'Security mail', type: 'email', enabled: true, destination: 'security@example.test', revision: 1, secret_version: 0,
  created_at: '2026-10-01T00:00:00Z', updated_at: '2026-10-01T00:00:00Z',
}
const WEBHOOK: NotificationChannel = { ...CHANNEL, id: 'hook-1', name: 'Operations webhook', type: 'webhook', destination: 'https://example.test/hooks' }
const CATALOG = [{ type: 'incident.created', label: 'Incident created', variables: [] }] as unknown as NotificationEventSpec[]

function notifications(state?: 'unknown' | 'unavailable' | 'available'): Capability {
  return {
    key: 'notifications', name: 'Notifications', enabled: true, switch: '', planned: false, requires: [], values: [],
    readiness: state && { state, source: 'this_process', reason: 'Worker observation.', observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 8 },
  }
}

function preview(overrides: Partial<NotificationTemplatePreview> = {}): NotificationTemplatePreview {
  return {
    rendered: true,
    channel: { id: 'email-1', name: 'Security mail', type: 'email', family: 'email' },
    sample: { source: 'fixture', event_type: 'incident.created' },
    message: { template_ref: 'draft:example', fields: { subject: 'Incident', body: 'Preview body' } },
    ...overrides,
  }
}

async function renderPreview(fields: Record<string, string> = { subject: 'Incident', body: 'Preview body' }) {
  const result = render(<PreviewPanel templateId="template-1" templateEventType="incident.created" family="email" locale="en" fields={fields} catalog={CATALOG} />)
  await act(async () => { await Promise.resolve() })
  await act(async () => { await Promise.resolve() })
  screen.getByRole('combobox', { name: 'Preview channel' })
  return result
}

async function settlePreview() {
  // Channel refresh resolves before the preview debounce starts.
  await act(async () => { await Promise.resolve() })
  await act(async () => {
    await vi.advanceTimersByTimeAsync(PREVIEW_DEBOUNCE_MS)
  })
}

beforeEach(() => {
  vi.useFakeTimers()
  resetCapabilityCache()
  vi.mocked(api.listCapabilities).mockResolvedValue(null)
  vi.mocked(api.listNotificationChannels).mockResolvedValue([CHANNEL])
  vi.mocked(api.listNotificationTemplatePreviewEvents).mockResolvedValue([])
  vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview())
  vi.mocked(api.sendNotificationTemplatePreviewTest).mockResolvedValue({ delivery_id: 'delivery-1', state: 'pending' } as never)
})
afterEach(() => {
  vi.useRealTimers()
  vi.resetAllMocks()
})

describe('PreviewPanel', () => {
  it('does not direct ticket template authors to set up an unsupported channel', async () => {
    render(<MemoryRouter><PreviewPanel templateEventType="incident.created" family="ticket" fields={{ summary: 'Ticket' }} catalog={CATALOG} /></MemoryRouter>)
    await act(async () => { await Promise.resolve() })
    expect(screen.getByText(/Live preview is unavailable for ticket templates/)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Manage channels' })).not.toBeInTheDocument()
    expect(api.previewNotificationTemplate).not.toHaveBeenCalled()
  })

  it('explains an invalid variable without repeating a wildcard validation event', async () => {
    vi.mocked(api.previewNotificationTemplate).mockRejectedValueOnce(new ApiError(400, 'unknown_variable at approval.decided', {
      field: 'subject', code: 'unknown_variable', event_type: 'approval.decided', error: 'unknown_variable at approval.decided',
    }))
    await renderPreview()
    await settlePreview()
    expect(screen.getByText(/Check the variables in Subject/)).toBeInTheDocument()
    expect(screen.queryByText(/approval.decided/)).not.toBeInTheDocument()
  })

  it('offers channel setup when no enabled channel is available and retries channel errors', async () => {
    vi.mocked(api.listNotificationChannels).mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce([])
    render(<MemoryRouter><PreviewPanel templateEventType="incident.created" family="email" fields={{ body: 'Draft' }} catalog={CATALOG} /></MemoryRouter>)
    await act(async () => { await Promise.resolve() })
    fireEvent.click(screen.getByRole('button', { name: 'Retry channels' }))
    await act(async () => { await Promise.resolve() })
    expect(screen.getByRole('link', { name: 'Manage channels' })).toHaveAttribute('href', '/settings/alerting?section=channels')
    expect(api.previewNotificationTemplate).not.toHaveBeenCalled()
  })

  it('expands long international email without losing the subject, channel or sandbox', async () => {
    const body = '<p>Thông báo 📣<br>Review now</p>'.repeat(60)
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({
      formatted: { content_type: 'text/html', body: '', html_body: body, subject: 'Tin nhắn mới 📬' },
    }))
    await renderPreview()
    await settlePreview()
    const expand = screen.getByRole('button', { name: 'Expand email' })
    expect(expand).toHaveAttribute('aria-expanded', 'false')
    fireEvent.click(expand)
    expect(screen.getByRole('button', { name: 'Collapse email' })).toHaveAttribute('aria-expanded', 'true')
    const region = screen.getByRole('region', { name: 'Email preview' })
    expect(region).toHaveTextContent('Security mail')
    expect(region).toHaveTextContent('Tin nhắn mới 📬')
    const frame = within(region).getByTitle('Email preview')
    expect(frame).toHaveAttribute('sandbox', '')
    expect(frame).toHaveAttribute('tabindex', '0')
    expect(frame.getAttribute('srcdoc')).toContain(body)
    expect(api.previewNotificationTemplate).toHaveBeenCalledTimes(1)
  })

  it('renders the current draft from the safe fixture by default', async () => {
    await renderPreview()
    await settlePreview()
    expect(api.previewNotificationTemplate).toHaveBeenCalledWith({
      channel_id: 'email-1', event_type: 'incident.created', event_id: undefined, template_id: 'template-1', fields: { subject: 'Incident', body: 'Preview body' },
    })
    expect(screen.getByText('Preview body')).toBeInTheDocument()
  })

  it('refreshes an unsaved draft when only its language changes and sends the selected language', async () => {
    const props = { templateEventType: 'incident.created', family: 'email' as const, fields: { body: 'Draft' }, catalog: CATALOG }
    const { rerender } = render(<PreviewPanel {...props} locale="*" />)
    await settlePreview()
    expect(api.previewNotificationTemplate).toHaveBeenCalledWith(expect.objectContaining({ locale: '*' }))
    rerender(<PreviewPanel {...props} locale="vi" />)
    await settlePreview()
    const draft = { channel_id: CHANNEL.id, event_type: 'incident.created', fields: props.fields, locale: 'vi' }
    expect(api.previewNotificationTemplate).toHaveBeenLastCalledWith(expect.objectContaining(draft))
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Send fixture test' })) })
    expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledWith(expect.objectContaining(draft))
  })

  it('announces shortened delivery in English and shows the full Vietnamese message and severity', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{ ...CHANNEL, id: 'chat-1', type: 'slack' }])
    const fields = { title: 'Cảnh báo', body: 'Toàn bộ nội dung' }
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({
      channel: { id: 'chat-1', name: 'SOC chat', type: 'slack', family: 'chat' },
      message: { template_ref: 'draft:example', fields, locale: 'vi', severity: 'critical' },
      formatted: { content_type: 'application/json', body: '{}', truncated: true },
    }))
    render(<PreviewPanel templateEventType="incident.created" family="chat" fields={fields} catalog={CATALOG} />)
    await settlePreview()
    expect(screen.getByRole('status')).toHaveTextContent(/channel will shorten.*preview shows the full text/i)
    expect(screen.getByText(fields.body)).toBeVisible()
    const badge = screen.getByRole('img', { name: 'Mức độ: Nghiêm trọng' })
    expect(badge).toHaveAttribute('lang', 'vi')
    expect(badge).toHaveTextContent('Nghiêm trọng')
  })

  it('preserves long multilingual chat, line breaks and data-class context', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{ ...CHANNEL, id: 'chat-1', type: 'slack' }])
    const long = 'Cảnh báo 🚨\nReview ' + 'a'.repeat(500)
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({
      channel: { id: 'chat-1', name: 'SOC chat', type: 'slack', family: 'chat' },
      message: { template_ref: 'draft:example', fields: { title: 'Kiểm tra', body: long } },
      class: 'signal',
    }))
    render(<PreviewPanel templateEventType="incident.created" family="chat" fields={{ body: long }} catalog={CATALOG} />)
    await act(async () => { await Promise.resolve() })
    await settlePreview()
    const message = screen.getByLabelText('Rendered message preview')
    expect(message).toHaveTextContent('Cảnh báo 🚨')
    expect(message).toHaveTextContent('a'.repeat(500))
    expect(message.querySelector('br')).toBeInTheDocument()
    expect(message).toHaveTextContent('Effective data class: signal')
    expect(screen.queryByText(/channel will shorten/i)).not.toBeInTheDocument()
  })

  it('does not inject hostile rendered text into the page', async () => {
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({
      channel: { id: 'chat-1', name: 'SOC chat', type: 'slack', family: 'chat' },
      message: { template_ref: 'draft:example', fields: { title: 'A title', body: '<script>window.pwned = true</script> **safe**' } },
    }))
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{ ...CHANNEL, id: 'chat-1', type: 'slack' }])
    render(<PreviewPanel templateEventType="incident.created" family="chat" fields={{ title: 'A', body: 'B' }} catalog={CATALOG} />)
    await act(async () => { await Promise.resolve() })
    await act(async () => { await Promise.resolve() })
    screen.getByRole('combobox', { name: 'Preview channel' })
    await settlePreview()
    expect(screen.getByText(/<script>window\.pwned/)).toBeInTheDocument()
    expect(document.querySelector('script')).toBeNull()
  })

  it('uses a CSP-restricted sandbox for formatted email HTML', async () => {
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({ formatted: { content_type: 'text/html', body: 'ignored', html_body: '<script>window.pwned = true</script><p>Mail</p>', subject: 'Email subject' } }))
    await renderPreview()
    await settlePreview()
    const frame = screen.getByTitle('Email preview')
    expect(frame).toHaveAttribute('sandbox', '')
    expect(frame.getAttribute('srcdoc')).toContain("default-src 'none'")
    expect(frame.getAttribute('srcdoc')).toContain('name="color-scheme" content="light"')
    expect(frame.getAttribute('srcdoc')).toContain('<script>window.pwned = true</script>')
  })

  it('adds preview policy inside the formatter document without nesting another body', async () => {
    const html = '<!doctype html><html lang="en"><head><meta charset="utf-8"></head><body><main><p>Mail</p></main></body></html>'
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({ formatted: { content_type: 'text/plain', body: 'Mail', html_body: html } }))
    await renderPreview()
    await settlePreview()

    const srcDoc = screen.getByTitle('Email preview').getAttribute('srcdoc')!
    expect(srcDoc.match(/<!doctype html>/gi)).toHaveLength(1)
    expect(srcDoc.match(/<body\b/gi)).toHaveLength(1)
    expect(srcDoc).toMatch(/<head>.*default-src 'none'.*<\/head><body>/s)
    expect(srcDoc).toContain('<main><p>Mail</p></main>')
  })

  it('keeps chat labels bold, escaped values literal and only console links interactive', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{ ...CHANNEL, id: 'chat-1', type: 'slack' }])
    const body = '**Status:** In progress\n**Project:** api\\_v2 \\*east\\*\n\n\\[Details\\]\\(https://example.test\\)'
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({
      channel: { id: 'chat-1', name: 'SOC chat', type: 'slack', family: 'chat' },
      message: { template_ref: 'draft:example', fields: { title: '**Incident** a\\_b', body }, severity: 'high', links: [
        { label: 'Open incident', url: 'https://console.example/fleet/incidents/example' },
        { label: 'Unsafe link', url: 'javascript:alert(1)' },
        { label: 'Credential link', url: 'https://user:secret@console.example/' },
      ] },
    }))
    render(<PreviewPanel templateEventType="incident.created" family="chat" fields={{ title: 'A', body: 'B' }} catalog={CATALOG} />)
    await act(async () => { await Promise.resolve() })
    await act(async () => { await Promise.resolve() })
    await settlePreview()
    expect(screen.getByLabelText('Severity: high')).toBeInTheDocument()
    expect(screen.getByText('Incident', { selector: 'strong' })).toBeInTheDocument()
    expect(screen.getByText(/a_b/)).toBeInTheDocument()
    const message = screen.getByLabelText('Rendered message preview')
    expect(within(message).getByText('Status:', { selector: 'strong' })).toBeVisible()
    expect(within(message).getByText('Project:', { selector: 'strong' })).toBeVisible()
    expect(message).toHaveTextContent('api_v2 *east*')
    expect(within(message).getByText('[Details](https://example.test)', { selector: 'p' })).toBeVisible()
    const link = within(message).getByRole('link')
    expect(link).toHaveAccessibleName('Open incident')
    expect(link).toHaveAttribute('href', 'https://console.example/fleet/incidents/example')
    expect(link).toHaveAttribute('rel', 'noopener noreferrer')
    expect(screen.queryByRole('link', { name: 'Unsafe link' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Credential link' })).not.toBeInTheDocument()
  })

  it('presents the Synapse sender, chat title and body in order regardless of JSON field order', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([{ ...CHANNEL, id: 'chat-1', type: 'slack' }])
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({
      channel: { id: 'chat-1', name: 'SOC chat', type: 'slack', family: 'chat' },
      message: { template_ref: 'draft:example', fields: { body: 'Review the incident', title: 'Incident opened' }, severity: 'high' },
    }))
    render(<PreviewPanel templateEventType="incident.created" family="chat" fields={{ title: 'A', body: 'B' }} catalog={CATALOG} />)
    await act(async () => { await Promise.resolve() })
    await act(async () => { await Promise.resolve() })
    await settlePreview()
    const message = screen.getByLabelText('Rendered message preview')
    const sender = within(message).getByText('Synapse')
    expect(within(message).getByAltText('')).toHaveAttribute('src', logo)
    const title = within(message).getByRole('heading', { level: 3, name: 'Incident opened' })
    const body = within(message).getByText('Review the incident')
    expect(sender.compareDocumentPosition(title) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(title.compareDocumentPosition(body) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(message).queryByText('title', { exact: true })).not.toBeInTheDocument()
    expect(within(message).queryByText('body', { exact: true })).not.toBeInTheDocument()
    expect(within(message).getByLabelText('Severity: high')).toHaveTextContent('High')
  })

  it('explains how to preview a template when only raw-event webhooks are enabled', async () => {
    vi.mocked(api.listNotificationChannels)
      .mockResolvedValueOnce([{ ...WEBHOOK, raw_event: true }, { ...WEBHOOK, id: 'hook-2', enabled: false }, CHANNEL])
      .mockResolvedValue([WEBHOOK])
    render(<MemoryRouter><PreviewPanel templateEventType="incident.created" family="webhook" fields={{ body: 'Draft' }} catalog={CATALOG} /></MemoryRouter>)
    await settlePreview()
    expect(screen.getByText(/raw event webhooks bypass templates/i)).toHaveTextContent(/raw event mode off/i)
    expect(screen.getByRole('link', { name: 'Manage channels' })).toHaveAttribute('href', '/settings/alerting?section=channels')
    expect(screen.queryByRole('combobox', { name: 'Preview channel' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Send fixture test' })).not.toBeInTheDocument()
    expect(api.previewNotificationTemplate).not.toHaveBeenCalled()
    expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Refresh preview' }))
    await settlePreview()
    expect(api.previewNotificationTemplate).toHaveBeenCalledWith(expect.objectContaining({ channel_id: WEBHOOK.id }))
    expect(screen.getByRole('button', { name: 'Send fixture test' })).toBeEnabled()
  })

  it('skips raw-event webhooks when choosing and listing preview channels', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      { ...WEBHOOK, id: 'raw', name: 'Raw feed', raw_event: true }, WEBHOOK,
    ])
    render(<PreviewPanel templateEventType="incident.created" family="webhook" fields={{ body: 'Draft' }} catalog={CATALOG} />)
    await settlePreview()
    expect(api.previewNotificationTemplate).toHaveBeenCalledOnce()
    expect(api.previewNotificationTemplate).toHaveBeenCalledWith(expect.objectContaining({ channel_id: WEBHOOK.id }))
    expect(screen.getByRole('button', { name: 'Send fixture test' })).toBeEnabled()
    fireEvent.click(screen.getByRole('combobox', { name: 'Preview channel' }))
    expect(screen.getByRole('option', { name: /Operations webhook/ })).toBeVisible()
    expect(screen.queryByRole('option', { name: /Raw feed/ })).not.toBeInTheDocument()
  })

  it('requires an explicit replacement when refresh switches the selected webhook to raw events', async () => {
    const backup = { ...WEBHOOK, id: 'hook-2', name: 'Backup webhook' }
    vi.mocked(api.listNotificationChannels)
      .mockResolvedValueOnce([WEBHOOK, backup])
      .mockResolvedValue([backup, { ...WEBHOOK, raw_event: true }])
    render(<PreviewPanel templateEventType="incident.created" family="webhook" fields={{ body: 'Draft' }} catalog={CATALOG} />)
    await settlePreview()
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    expect(send).toBeEnabled()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh preview' }))
    await settlePreview()
    const picker = screen.getByRole('combobox', { name: 'Preview channel' })
    expect(picker).toHaveTextContent(/Operations webhook.*unavailable/i)
    expect(send).toBeDisabled()
    expect(send).toHaveAccessibleDescription(/raw events.*select another webhook/i)
    fireEvent.click(send)
    expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()
    expect(api.previewNotificationTemplate).toHaveBeenCalledOnce()
    expect(screen.queryByText('Preview body')).not.toBeInTheDocument()

    fireEvent.click(picker)
    fireEvent.click(screen.getByRole('option', { name: /Backup webhook/ }))
    await settlePreview()
    expect(api.previewNotificationTemplate).toHaveBeenLastCalledWith(expect.objectContaining({ channel_id: backup.id }))
    expect(send).toBeEnabled()
    await act(async () => { fireEvent.click(send) })
    expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledWith(expect.objectContaining({ channel_id: backup.id }))
  })

  it('shows a webhook body as inert text', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValue([WEBHOOK])
    vi.mocked(api.previewNotificationTemplate).mockResolvedValue(preview({
      channel: { id: 'hook-1', name: 'Webhook', type: 'webhook', family: 'webhook' },
      message: undefined,
      webhook: { content_type: 'application/json', body: '{"body":"<script>window.pwned = true</script>"}', custom: true },
    }))
    render(<PreviewPanel templateEventType="incident.created" family="webhook" fields={{ body: 'x' }} catalog={CATALOG} />)
    await act(async () => { await Promise.resolve() })
    await act(async () => { await Promise.resolve() })
    await settlePreview()
    expect(screen.getByText(/<script>window\.pwned/)).toBeInTheDocument()
    expect(document.querySelector('script')).toBeNull()
  })

  it('ignores a stale response after draft text changes', async () => {
    let resolveFirst: (value: NotificationTemplatePreview) => void = () => undefined
    let resolveSecond: (value: NotificationTemplatePreview) => void = () => undefined
    vi.mocked(api.previewNotificationTemplate)
      .mockImplementationOnce(() => new Promise((resolve) => { resolveFirst = resolve }))
      .mockImplementationOnce(() => new Promise((resolve) => { resolveSecond = resolve }))
    const { rerender } = await renderPreview({ subject: 'A', body: 'First' })
    await settlePreview()
    rerender(<PreviewPanel templateId="template-1" templateEventType="incident.created" family="email" fields={{ subject: 'B', body: 'Second' }} catalog={CATALOG} />)
    await settlePreview()
    await act(async () => { resolveSecond(preview({ message: { template_ref: 'draft:2', fields: { subject: 'B', body: 'Second response' } } })) })
    expect(screen.getByText('Second response')).toBeInTheDocument()
    await act(async () => { resolveFirst(preview({ message: { template_ref: 'draft:1', fields: { subject: 'A', body: 'Stale response' } } })) })
    expect(screen.queryByText('Stale response')).not.toBeInTheDocument()
  })

  it('explains suppression without exposing preview input', async () => {
    vi.mocked(api.previewNotificationTemplate).mockResolvedValueOnce(preview({ suppressed: true, message: undefined }))
    await renderPreview()
    await settlePreview()
    expect(screen.getByText('Delivery is suppressed')).toBeInTheDocument()
  })

  it('shows the safe fallback content alongside its explanation', async () => {
    vi.mocked(api.previewNotificationTemplate).mockResolvedValueOnce(preview({
      fallback: true,
      message: { template_ref: 'fallback', fields: { subject: 'Fallback subject', body: 'Safe fallback body' } },
    }))
    await renderPreview()
    await settlePreview()
    expect(screen.getByText('Provider fallback would be used')).toBeInTheDocument()
    expect(screen.getByText('Safe fallback body')).toBeInTheDocument()
  })

  it('explains preview rate limits', async () => {
    vi.mocked(api.previewNotificationTemplate).mockRejectedValueOnce(new ApiError(429, 'slow down'))
    await renderPreview()
    await settlePreview()
    expect(screen.getByText(/temporarily rate limited/)).toBeInTheDocument()
  })

  it.each([
    ['unknown readiness', [notifications('unknown')], /readiness is unconfirmed/],
    ['unavailable worker', [notifications('unavailable')], /not available/],
    ['missing notifications', [], /does not list notifications/],
    ['disabled channel type', [notifications('available'), { ...notifications(), key: 'notifications.channel_types', values: ['slack'] }], /operator disabled email/i],
  ] satisfies [string, Capability[], RegExp][])('keeps previews usable but blocks fixture tests for %s', async (_, catalog, reason) => {
    vi.mocked(api.listCapabilities).mockResolvedValue(catalog)
    await renderPreview()
    await settlePreview()
    expect(screen.getByText('Preview body')).toBeVisible()
    expect(screen.getByRole('combobox', { name: 'Preview sample' })).toBeEnabled()
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    expect(send).toBeDisabled()
    expect(send).toHaveAccessibleDescription(reason)
    fireEvent.click(send)
    expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()
  })

  it('allows preview on a paused channel but only sends after switching to an active channel', async () => {
    vi.mocked(api.listCapabilities).mockResolvedValue([notifications('available')])
    vi.mocked(api.listNotificationChannels).mockResolvedValue([
      { ...CHANNEL, health: { state: 'paused', consecutive_failures: 3 } },
      { ...CHANNEL, id: 'email-2', name: 'Backup mail' },
    ])
    await renderPreview()
    await settlePreview()
    expect(screen.getByText('Preview body')).toBeVisible()
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    expect(send).toBeDisabled()
    expect(send).toHaveAccessibleDescription(/resume the channel/i)
    fireEvent.click(send)
    expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('combobox', { name: 'Preview channel' }))
    fireEvent.click(screen.getByRole('option', { name: /Backup mail/ }))
    await settlePreview()
    expect(send).toBeEnabled()
    await act(async () => { fireEvent.click(send) })
    expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledWith(expect.objectContaining({ channel_id: 'email-2' }))
  })

  it.each(['paused', 'active'] as const)('refreshes the selected channel when it becomes %s', async (state) => {
    const paused = { ...CHANNEL, health: { state: 'paused' as const, consecutive_failures: 3 } }
    const backup = { ...CHANNEL, id: 'email-2', name: 'Backup mail' }
    vi.mocked(api.listNotificationChannels)
      .mockResolvedValueOnce([state === 'paused' ? CHANNEL : paused, backup])
      .mockResolvedValue([backup, state === 'paused' ? paused : CHANNEL])
    await renderPreview()
    await settlePreview()
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    expect(send).toHaveProperty('disabled', state === 'active')
    fireEvent.click(screen.getByRole('button', { name: 'Refresh preview' }))
    await settlePreview()
    expect(screen.getByRole('combobox', { name: 'Preview channel' })).toHaveTextContent('Security mail')
    expect(send).toHaveProperty('disabled', state === 'paused')
    await act(async () => { fireEvent.click(send) })
    if (state === 'paused') {
      expect(send).toHaveAccessibleDescription(/resume the channel/i)
      expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()
    } else {
      expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledWith(expect.objectContaining({ channel_id: CHANNEL.id }))
    }
  })

  it.each(['removed', 'disabled'])('requires an explicit replacement when the selected channel is %s', async (change) => {
    const backup = { ...CHANNEL, id: 'email-2', name: 'Backup mail' }
    vi.mocked(api.listNotificationChannels)
      .mockResolvedValueOnce([CHANNEL, backup])
      .mockResolvedValue(change === 'removed' ? [backup] : [{ ...CHANNEL, enabled: false }, backup])
    const fields = { subject: 'Unsaved', body: 'Current draft' }
    await renderPreview(fields)
    await settlePreview()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh preview' }))
    await settlePreview()
    const picker = screen.getByRole('combobox', { name: 'Preview channel' })
    expect(picker).toHaveTextContent(/Security mail.*unavailable/i)
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    expect(send).toBeDisabled()
    expect(send).toHaveAccessibleDescription(/unavailable/i)
    fireEvent.click(send)
    expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()
    expect(api.previewNotificationTemplate).toHaveBeenCalledOnce()

    fireEvent.click(picker)
    fireEvent.click(screen.getByRole('option', { name: /Backup mail/ }))
    await settlePreview()
    expect(send).toBeEnabled()
    await act(async () => { fireEvent.click(send) })
    expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledWith(expect.objectContaining({ channel_id: backup.id, fields }))
  })

  it('retains the draft and restores the selected channel when it returns after an empty refresh', async () => {
    vi.mocked(api.listNotificationChannels).mockResolvedValueOnce([CHANNEL]).mockResolvedValueOnce([])
    const fields = { subject: 'Unsaved', body: 'Current draft' }
    await renderPreview(fields)
    await settlePreview()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh preview' }))
    await settlePreview()
    const refresh = screen.getByRole('button', { name: 'Refresh preview' })
    expect(screen.getByRole('combobox', { name: 'Preview channel' })).toHaveTextContent(/Security mail.*unavailable/i)
    expect(screen.getByRole('button', { name: 'Send fixture test' })).toBeDisabled()
    expect(api.previewNotificationTemplate).toHaveBeenCalledOnce()
    fireEvent.click(refresh)
    await settlePreview()
    expect(api.previewNotificationTemplate).toHaveBeenCalledTimes(2)
    expect(api.previewNotificationTemplate).toHaveBeenLastCalledWith(expect.objectContaining({ channel_id: CHANNEL.id, fields }))
    expect(screen.getByRole('button', { name: 'Send fixture test' })).toBeEnabled()
  })

  it('announces a failed refresh of an empty channel list and progress while retrying', async () => {
    let resolve!: (items: NotificationChannel[]) => void
    vi.mocked(api.listNotificationChannels)
      .mockResolvedValueOnce([])
      .mockRejectedValueOnce(new Error('offline'))
      .mockImplementationOnce(() => new Promise((done) => { resolve = done }))
    render(<MemoryRouter><PreviewPanel templateEventType="incident.created" family="email" fields={{ body: 'Draft' }} catalog={CATALOG} /></MemoryRouter>)
    await settlePreview()
    expect(screen.getByText('No enabled channel for this template')).toBeVisible()
    const refresh = screen.getByRole('button', { name: 'Refresh preview' })
    fireEvent.click(refresh)
    await settlePreview()
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load channels: offline')
    expect(screen.queryByText('No enabled channel for this template')).not.toBeInTheDocument()
    fireEvent.click(refresh)
    expect(screen.getByRole('status')).toHaveTextContent(/loading channels/i)
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    await act(async () => { resolve([CHANNEL]) })
    await settlePreview()
    expect(screen.getByRole('combobox', { name: 'Preview channel' })).toHaveTextContent('Security mail')
    expect(screen.getByRole('button', { name: 'Send fixture test' })).toBeEnabled()
  })

  it('blocks sends while channel status is pending or failed, then accepts only the latest refresh', async () => {
    await renderPreview()
    await settlePreview()
    let resolve!: (items: NotificationChannel[]) => void
    vi.mocked(api.listNotificationChannels)
      .mockImplementationOnce(() => new Promise((done) => { resolve = done }))
      .mockRejectedValueOnce(new Error('offline'))
    const refresh = screen.getByRole('button', { name: 'Refresh preview' })
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    fireEvent.click(refresh)
    await settlePreview()
    expect(send).toBeDisabled()
    fireEvent.click(send)
    fireEvent.click(refresh)
    await settlePreview()
    expect(send).toBeDisabled()
    expect(send).toHaveAccessibleDescription(/could not load channels/i)
    fireEvent.click(send)
    expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()
    fireEvent.click(refresh)
    await settlePreview()
    expect(send).toBeEnabled()
    await act(async () => { resolve([{ ...CHANNEL, health: { state: 'paused', consecutive_failures: 3 } }]) })
    expect(send).toBeEnabled()
  })

  it('blocks fixture tests during a failed catalog read and recovers on refresh', async () => {
    vi.mocked(api.listCapabilities).mockRejectedValueOnce(new Error('offline')).mockResolvedValue([notifications('available')])
    await renderPreview()
    await settlePreview()
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    expect(send).toBeDisabled()
    expect(send).toHaveAccessibleDescription(/catalog is unavailable/i)
    fireEvent.click(send)
    expect(api.sendNotificationTemplatePreviewTest).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh preview' }))
    await settlePreview()
    expect(send).toBeEnabled()
    await act(async () => { fireEvent.click(send) })
    expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledOnce()
  })

  it('waits for the catalog before accepting an enabled legacy notification capability', async () => {
    let resolve!: (items: Capability[]) => void
    vi.mocked(api.listCapabilities).mockImplementationOnce(() => new Promise((done) => { resolve = done }))
    await renderPreview()
    await settlePreview()
    const send = screen.getByRole('button', { name: 'Send fixture test' })
    expect(send).toBeDisabled()
    await act(async () => { resolve([notifications()]) })
    expect(send).toBeEnabled()
    await act(async () => { fireEvent.click(send) })
    expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledOnce()
  })

  it('sends a fixture test even when an operator has picked a recent-event preview', async () => {
    vi.mocked(api.listNotificationTemplatePreviewEvents).mockResolvedValue([{ id: 'recent-event', event_type: 'incident.created', occurred_at: '2026-10-16T00:00:00Z' }])
    await renderPreview()
    await act(async () => { await Promise.resolve() })
    fireEvent.click(screen.getByRole('combobox', { name: 'Preview sample' }))
    fireEvent.click(screen.getByRole('option', { name: /10\/16\/2026/ }))
    await settlePreview()
    fireEvent.click(screen.getByRole('button', { name: 'Send fixture test' }))
    await act(async () => { await Promise.resolve() })
    expect(api.sendNotificationTemplatePreviewTest).toHaveBeenCalledWith({
      channel_id: 'email-1', event_type: 'incident.created', template_id: 'template-1', fields: { subject: 'Incident', body: 'Preview body' },
    })
    expect(screen.getByText('Fixture test queued (delivery-1).')).toBeInTheDocument()
  })

  it('explains fixture test rate limits', async () => {
    vi.mocked(api.sendNotificationTemplatePreviewTest).mockRejectedValue(new ApiError(503, 'busy'))
    await renderPreview()
    await settlePreview()
    fireEvent.click(screen.getByRole('button', { name: 'Send fixture test' }))
    await act(async () => { await Promise.resolve() })
    expect(screen.getByText(/Test sends are temporarily rate limited/)).toBeInTheDocument()
  })
})
