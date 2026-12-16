import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { Audit } from './Audit'

vi.mock('../../lib/api', () => ({ api: { recentAudit: vi.fn(), verifyAudit: vi.fn() } }))

it('lets keyboard users reach the scrollable audit history', async () => {
  vi.mocked(api.recentAudit).mockResolvedValue([{ actor: 'Operator', action: 'settings.updated', target: 'Regional', at: null }])
  vi.mocked(api.verifyAudit).mockResolvedValue({ intact: true, verified: 1, unchained: 0, head: '' })
  render(<MemoryRouter><Audit /></MemoryRouter>)
  const table = await screen.findByRole('table', { name: 'Audit history' })
  expect(table.tabIndex).toBe(0)
  table.focus()
  expect(table).toHaveFocus()
})
