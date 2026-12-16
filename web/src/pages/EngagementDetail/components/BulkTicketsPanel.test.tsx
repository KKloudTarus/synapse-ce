import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../../lib/api'
import { BulkTicketsPanel } from './BulkTicketsPanel'

vi.mock('../../../lib/api', () => ({ api: { findingTickets: vi.fn(), me: vi.fn(), listIntegrations: vi.fn(), listIntegrationProviders: vi.fn(), previewTicket: vi.fn(), bulkTickets: vi.fn() } }))
vi.mock('../../../lib/api/client', () => ({ newIdempotencyKey: () => 'request-key' }))

describe('BulkTicketsPanel', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.me).mockResolvedValue({ role: 'consultant' } as never)
    vi.mocked(api.findingTickets).mockResolvedValue({ links: [], intents: [], mappings: [{ id: 'mapping-1', integrationId: 'github', projectKey: 'SEC', issueType: 'Bug', locale: 'en' }] } as never)
    vi.mocked(api.listIntegrations).mockResolvedValue([{ id: 'github', name: 'GitHub sandbox', provider: 'github-issues', enabled: true, endpoint: 'https://github.example' }] as never)
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([{ provider: 'github-issues', name: 'GitHub Issues' }] as never)
    vi.mocked(api.previewTicket).mockImplementation(async (_engagement, finding) => ({ fields: { project: { key: 'SEC' } }, summary: `Ticket ${finding}`, description: `Description ${finding}`, dataClass: 'summary', digest: `digest-${finding}`, mappingVersion: 1, links: [{ label: `Finding ${finding}`, url: `https://console.example/${finding}` }], provider: 'github-issues', endpoint: 'https://github.example' }))
    vi.mocked(api.bulkTickets).mockResolvedValue([{ findingId: 'f-1', intent: { id: 'intent-1', state: 'queued', errorCode: '', version: 1, createdAt: '' } }, { findingId: 'f-2', intent: { id: 'intent-2', state: 'queued', errorCode: '', version: 1, createdAt: '' } }])
  })

  it('distinguishes loading errors from empty mappings and can recover in place', async () => {
    vi.mocked(api.findingTickets).mockRejectedValueOnce(new Error('Mapping lookup failed'))
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={vi.fn()} />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Mapping lookup failed')
    expect(screen.queryByText(/No ticket mapping/)).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh tickets' }))
    expect(await screen.findByRole('button', { name: 'Prepare previews' })).toBeEnabled()
  })

  it('previews disabled mappings but requires an enabled connection and fresh previews to submit the batch', async () => {
    vi.mocked(api.listIntegrations).mockResolvedValueOnce([{ id: 'github', name: 'GitHub sandbox', provider: 'github-issues', enabled: false, endpoint: 'https://github.example' }] as never)
    const onDone = vi.fn()
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={onDone} />)
    expect(await screen.findByRole('option', { name: /GitHub sandbox.*disabled/ })).toBeEnabled()
    expect(screen.getByRole('alert')).toHaveTextContent(/test and re-enable.*refresh tickets/i)
    fireEvent.click(screen.getByRole('button', { name: 'Prepare previews' }))
    const submit = await screen.findByRole('button', { name: 'Submit 2 tickets' })
    expect(api.previewTicket).toHaveBeenCalledTimes(2)
    expect(submit).toBeDisabled()
    fireEvent.click(submit)
    expect(api.bulkTickets).not.toHaveBeenCalled()
    expect(onDone).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'Refresh tickets' }))
    const prepare = await screen.findByRole('button', { name: 'Prepare previews' })
    expect(screen.queryByRole('button', { name: 'Submit 2 tickets' })).not.toBeInTheDocument()
    fireEvent.click(prepare)
    expect(await screen.findByRole('button', { name: 'Submit 2 tickets' })).toBeEnabled()
    expect(api.previewTicket).toHaveBeenCalledTimes(4)
  })

  it('blocks the whole batch if a preview lacks a confirmed destination', async () => {
    vi.mocked(api.previewTicket).mockResolvedValueOnce({ fields: {}, summary: 'Unknown destination', description: '', dataClass: 'summary', digest: 'digest', mappingVersion: 1 })
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Prepare previews' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('no confirmed destination')
    expect(screen.getByRole('button', { name: 'Submit 2 tickets' })).toBeDisabled()
    expect(api.bulkTickets).not.toHaveBeenCalled()
  })

  it('keeps submit locked when previews resolve to different destinations', async () => {
    vi.mocked(api.previewTicket).mockResolvedValueOnce({
      fields: {}, summary: 'Redirected preview', description: '', dataClass: 'summary', digest: 'digest', mappingVersion: 1,
      provider: 'github-issues', endpoint: 'https://other.example',
    })
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Prepare previews' }))
    expect(await screen.findByRole('button', { name: 'Submit 2 tickets' })).toBeDisabled()
    expect(screen.getByText(/Every preview must confirm the same destination/)).toBeInTheDocument()
    expect(api.bulkTickets).not.toHaveBeenCalled()
  })

  it('previews every selected finding before enabling one bulk submit', async () => {
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Prepare previews' }))
    await waitFor(() => expect(api.previewTicket).toHaveBeenCalledTimes(2))
    expect(await screen.findByText('Ticket f-1')).toBeInTheDocument()
    expect(screen.getByText('Ticket f-2')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Finding f-1' })).toHaveAttribute('href', 'https://console.example/f-1')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Submit 2 tickets' })).toBeEnabled())
    fireEvent.click(screen.getByRole('button', { name: 'Submit 2 tickets' }))
    await waitFor(() => expect(api.bulkTickets).toHaveBeenCalledWith('eng-1', 'mapping-1', [
      { findingId: 'f-1', previewDigest: 'digest-f-1', requestKey: 'request-key' },
      { findingId: 'f-2', previewDigest: 'digest-f-2', requestKey: 'request-key' },
    ]))
  })

  it('distinguishes colliding forge destinations before preparing bulk previews', async () => {
    vi.mocked(api.findingTickets).mockResolvedValue({ links: [], intents: [], mappings: [
      { id: 'github-map', integrationId: 'github', projectKey: 'owner/repo', issueType: 'issue', locale: 'en' },
      { id: 'gitlab-map', integrationId: 'gitlab', projectKey: 'owner/repo', issueType: 'issue', locale: 'en' },
    ] } as never)
    vi.mocked(api.listIntegrations).mockResolvedValue([
      { id: 'github', name: 'GitHub sandbox', provider: 'github-issues', enabled: true, endpoint: 'https://github.example' },
      { id: 'gitlab', name: 'GitLab sandbox', provider: 'gitlab-issues', enabled: true, endpoint: 'https://gitlab.example' },
    ] as never)
    vi.mocked(api.listIntegrationProviders).mockResolvedValue([
      { provider: 'github-issues', name: 'GitHub Issues' },
      { provider: 'gitlab-issues', name: 'GitLab Issues' },
    ] as never)
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={vi.fn()} />)
    expect(await screen.findByRole('option', { name: /GitHub Issues · GitHub sandbox · https:\/\/github\.example/ })).toBeInTheDocument()
    expect(screen.getByRole('option', { name: /GitLab Issues · GitLab sandbox · https:\/\/gitlab\.example/ })).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Bulk Ticket mapping'), { target: { value: 'gitlab-map' } })
    expect(screen.getByText(/Destination: GitLab Issues · GitLab sandbox · https:\/\/gitlab\.example/)).toBeInTheDocument()
  })

  it('keeps mappings visible and blocks preparation when destination discovery is denied', async () => {
    vi.mocked(api.listIntegrations).mockRejectedValue(new Error('Integration access denied'))
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={vi.fn()} />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Ticket destination details are unavailable')
    expect(screen.getByRole('button', { name: 'Prepare previews' })).toBeDisabled()
    expect(api.previewTicket).not.toHaveBeenCalled()
  })

  it('keeps the panel open and identifies rejected findings when Jira accepts only part of a batch', async () => {
    const onDone = vi.fn()
    vi.mocked(api.bulkTickets).mockResolvedValue([{ findingId: 'f-1', intent: { id: 'intent-1', state: 'queued', errorCode: '', version: 1, createdAt: '' } }, { findingId: 'f-2', errorCode: 'validation' }])
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={['f-1', 'f-2']} onDone={onDone} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Prepare previews' }))
    await waitFor(() => expect(api.previewTicket).toHaveBeenCalledTimes(2))
    fireEvent.click(screen.getByRole('button', { name: 'Submit 2 tickets' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Only 1 of 2 ticket requests were recorded')
    expect(screen.getByRole('alert')).toHaveTextContent('f-2 (validation)')
    expect(onDone).not.toHaveBeenCalled()
  })

  it('rejects a selection above the bounded preview limit before calling ticket APIs', async () => {
    render(<BulkTicketsPanel engagementId="eng-1" findingIds={Array.from({ length: 51 }, (_, index) => `f-${index}`)} onDone={vi.fn()} />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Select no more than 50 findings')
    expect(api.findingTickets).not.toHaveBeenCalled()
    expect(api.previewTicket).not.toHaveBeenCalled()
  })
})
