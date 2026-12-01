import { render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import { resetCapabilityCache } from '../../lib/capabilities'
import { Alerting } from './Alerting'

vi.mock('../../lib/api', () => ({
  api: { me: vi.fn(), listCapabilities: vi.fn(), listNotificationChannels: vi.fn() },
}))

describe('Alerting', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    resetCapabilityCache()
    vi.mocked(api.listCapabilities).mockResolvedValue([
      {
        key: 'notifications', name: 'Tenant notifications', enabled: false,
        switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', requires: [], values: [], planned: false,
      },
    ])
  })

  it('reads the notifications capability instead of probing the channel route', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'admin' } as never)
    render(<Alerting />)
    expect(await screen.findByText('Notification framework is not enabled')).toBeInTheDocument()
    expect(screen.getByText(/Set SYNAPSE_NOTIFICATIONS_ENABLED=true/)).toBeInTheDocument()
    expect(api.listNotificationChannels).not.toHaveBeenCalled()
  })

  it('renders no legacy incident webhook test for a member either', async () => {
    vi.mocked(api.me).mockResolvedValue({ role: 'member' } as never)
    render(<Alerting />)
    expect(await screen.findByText('Administrator access required')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Send test alert/ })).toBeNull()
    expect(screen.queryByText('Legacy incident webhook')).toBeNull()
  })
})
