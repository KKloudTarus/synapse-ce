import { fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { Audit } from './Audit'

vi.mock('../../lib/api', () => ({ api: { recentAudit: vi.fn(), verifyAudit: vi.fn() } }))
const identity = vi.hoisted(() => ({ role: 'admin' }))
vi.mock('../../auth/AuthContext', () => ({ useAuth: () => ({ currentUser: identity }) }))

it.each(['integration_admin', 'readonly'])('explains access to %s without checking the chain', async role => {
  identity.role = role
  render(<MemoryRouter><Audit /></MemoryRouter>)
  expect(await screen.findByText(/administrator or reviewer/i)).toBeVisible()
  expect(screen.queryByText(/Re-verify|Integrity check unavailable/)).toBeNull()
  expect(api.recentAudit).not.toHaveBeenCalled()
  expect(api.verifyAudit).not.toHaveBeenCalled()
  expect(screen.getByRole('link')).toHaveAttribute('href', role === 'integration_admin' ? '/settings/integrations' : '/profile')
})

it('allows a reviewer to retry unavailable history without hiding a broken chain', async () => {
  identity.role = 'reviewer'
  vi.mocked(api.recentAudit).mockRejectedValueOnce(new Error('History temporarily unavailable')).mockResolvedValue([])
  vi.mocked(api.verifyAudit).mockResolvedValue({ intact: false, verified: 1, unchained: 0, head: '' })
  render(<MemoryRouter><Audit /></MemoryRouter>)
  expect(await screen.findByText('Chain integrity broken')).toBeVisible()
  fireEvent.click(await screen.findByRole('button', { name: 'Retry audit history' }))
  expect(await screen.findByText('No audit entries yet')).toBeVisible()
  expect(screen.getByText('Chain integrity broken')).toBeVisible()
})

it('lets keyboard users reach the scrollable audit history', async () => {
  identity.role = 'admin'
  vi.mocked(api.recentAudit).mockResolvedValue([{ actor: 'Operator', action: 'settings.updated', target: 'Regional', at: null }])
  vi.mocked(api.verifyAudit).mockResolvedValue({ intact: true, verified: 1, unchained: 0, head: '' })
  render(<MemoryRouter><Audit /></MemoryRouter>)
  const table = await screen.findByRole('table', { name: 'Audit history' })
  expect(table.tabIndex).toBe(0)
  table.focus()
  expect(table).toHaveFocus()
})
