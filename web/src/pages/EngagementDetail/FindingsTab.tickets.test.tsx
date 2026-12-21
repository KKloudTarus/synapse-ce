import { fireEvent, render, screen } from '@testing-library/react'
import { Suspense } from 'react'
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { beforeEach, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { buildFinding } from '../../test/projectAnalysisFixtures'
import { TicketProviderSettings } from '../Settings/TicketProviderSettings'
import { FindingsTab } from './FindingsTab'

vi.mock('../../auth/AuthContext', () => ({ useOptionalAuth: () => ({ currentUser: { role: 'admin' } }) }))

vi.mock('../../lib/api', () => ({
  api: {
    listIntegrations: vi.fn().mockResolvedValue([]),
    listIntegrationProviders: vi.fn().mockResolvedValue([]),
    listProjects: vi.fn().mockResolvedValue([]),
    listEngagements: vi.fn().mockResolvedValue([{ id: 'other', name: 'Other' }, { id: 'eng', name: 'Current' }]),
    listTicketMappings: vi.fn().mockResolvedValue([]),
    findingTickets: vi.fn().mockResolvedValue({ links: [], intents: [], mappings: [] }),
    me: vi.fn().mockResolvedValue({ role: 'admin' }),
  },
}))

const findings = ['a', 'b'].map((id) => ({
  ...buildFinding(id, 'Finding ' + id, 'sca', 'high'),
  engagementId: 'eng',
  class: 'third_party',
}))

function Findings() {
  return <FindingsTab findings={findings} engagementId="eng" scan={null} filter="all" setFilter={vi.fn()} focusedFindingId="" onReload={vi.fn()} onUpdated={vi.fn()} />
}

function Settings() {
  const navigate = useNavigate()
  return <><button onClick={() => navigate(-1)}>Browser back</button><TicketProviderSettings /></>
}

beforeEach(() => vi.clearAllMocks())

it('keeps consecutive selections while the first history update is pending', async () => {
  const pending = new Promise<never>(() => {})
  function DelayFirstSelection() {
    if (useLocation().state?.ticketSelection?.findingIds.length === 1) throw pending
    return null
  }
  render(<MemoryRouter><Suspense fallback={null}><Findings /><DelayFirstSelection /></Suspense></MemoryRouter>)
  for (const finding of findings) fireEvent.click(screen.getByLabelText('Select ' + finding.title + ' for ticket'))
  expect(await screen.findByRole('button', { name: 'Create tickets (2)' })).toBeInTheDocument()
  for (const finding of findings) expect(screen.getByLabelText('Select ' + finding.title + ' for ticket')).toBeChecked()
})

it.each(['Back to selected findings', 'Browser back'])('restores the correct engagement and selected batch on %s', async (label) => {
  render(<MemoryRouter initialEntries={['/engagements/eng/findings']}>
    <Routes>
      <Route path="/engagements/eng/findings" element={<Findings />} />
      <Route path="/settings/integrations/tickets" element={<Settings />} />
    </Routes>
  </MemoryRouter>)
  for (const finding of findings) fireEvent.click(screen.getByLabelText('Select ' + finding.title + ' for ticket'))
  fireEvent.click(screen.getByRole('button', { name: 'Create tickets (2)' }))
  const link = await screen.findByRole('link', { name: 'Tickets' })
  expect(link).toHaveAttribute('href', '/settings/integrations/tickets?scope=engagement&scopeId=eng')
  fireEvent.click(link)
  expect(await screen.findByLabelText('Ticket scope target')).toHaveValue('eng')
  expect(api.listTicketMappings).toHaveBeenCalledWith('engagement', 'eng')
  fireEvent.click(screen.getByText(label))
  expect(await screen.findByRole('region', { name: 'Bulk tickets' })).toBeInTheDocument()
  for (const finding of findings) expect(screen.getByLabelText('Select ' + finding.title + ' for ticket')).toBeChecked()
  fireEvent.click(screen.getByLabelText('Select Finding a for ticket'))
  expect(screen.getByRole('button', { name: 'Create tickets (1)' })).toBeInTheDocument()
  expect(await screen.findByRole('link', { name: 'Tickets' })).toHaveAttribute('href', '/settings/integrations/tickets?scope=engagement&scopeId=eng')
})

it('ignores a selection belonging to another engagement', () => {
  render(<MemoryRouter initialEntries={[{ pathname: '/engagements/eng/findings', state: { ticketSelection: { engagementId: 'other', findingIds: ['a'], open: true } } }]}><Findings /></MemoryRouter>)
  expect(screen.getByLabelText('Select Finding a for ticket')).not.toBeChecked()
  expect(api.findingTickets).not.toHaveBeenCalled()
})
