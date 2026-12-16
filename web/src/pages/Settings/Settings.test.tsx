import { fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { Settings } from './Settings'
import { SettingsConfig } from './SettingsConfig'

describe('Settings Layout', () => {
  it('renders Settings header and tab links', () => {
    render(
      <MemoryRouter initialEntries={['/settings']}>
        <Routes>
          <Route path="settings" element={<Settings />}>
            <Route index element={<div>Audit Log Content</div>} />
            <Route path="team" element={<div>Team Content</div>} />
            <Route path="config" element={<SettingsConfig />} />
          </Route>
        </Routes>
      </MemoryRouter>,
    )

    expect(screen.getByRole('heading', { name: 'Settings' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Audit' })).toHaveAttribute('href', '/settings')
    expect(screen.getByRole('link', { name: 'Team' })).toHaveAttribute('href', '/settings/team')
    expect(screen.getByRole('link', { name: 'Finding ownership' })).toHaveAttribute('href', '/settings/ownership')
    expect(screen.getByRole('link', { name: 'Integrations' })).toHaveAttribute('href', '/settings/integrations')

    expect(screen.getByRole('link', { name: 'Relationships' })).toHaveAttribute('href', '/settings/relationships')
    expect(screen.getByRole('link', { name: 'Config' })).toHaveAttribute('href', '/settings/config')
    expect(screen.getByText('Audit Log Content')).toBeInTheDocument()
  })

  it('renders team sub-tab when navigated to /settings/team', () => {
    render(
      <MemoryRouter initialEntries={['/settings/team']}>
        <Routes>
          <Route path="settings" element={<Settings />}>
            <Route index element={<div>Audit Log Content</div>} />
            <Route path="team" element={<div>Team Content</div>} />
            <Route path="config" element={<SettingsConfig />} />
          </Route>
        </Routes>
      </MemoryRouter>,
    )

    expect(screen.getByText('Team Content')).toBeInTheDocument()
  })

  it('renders config sub-tab with environment, theme selector, and disconnect action', () => {
    render(
      <MemoryRouter initialEntries={['/settings/config']}>
        <Routes>
          <Route path="settings" element={<Settings />}>
            <Route index element={<div>Audit Log Content</div>} />
            <Route path="team" element={<div>Team Content</div>} />
            <Route path="config" element={<SettingsConfig />} />
          </Route>
        </Routes>
      </MemoryRouter>,
    )

    expect(screen.getByText('Self-hosted · single-tenant · isolated storage')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Light theme' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Dark theme' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Disconnect' })).toBeInTheDocument()

    fireEvent.click(screen.getByRole('button', { name: 'Dark theme' }))
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(document.documentElement.classList.contains('dark-mode')).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Light theme' }))
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(document.documentElement.classList.contains('dark-mode')).toBe(false)
  })
})

describe('Settings navigation', () => {
  it('distinguishes service connections from repository access and groups notification tasks', () => {
    render(<MemoryRouter initialEntries={['/settings/integrations/ci?group=documentation']}><Settings /></MemoryRouter>)
    const services = within(screen.getByRole('group', { name: 'Services' }))
    expect(services.getByRole('link', { name: 'Connections', current: 'page' })).toHaveAttribute('href', '/settings/integrations/ci')
    expect(services.getByRole('link', { name: 'Repository access' })).toHaveAttribute('href', '/settings/connectors')
    const messages = within(screen.getByRole('group', { name: 'Notifications' }))
    expect(messages.getByRole('link', { name: 'Email delivery' })).toHaveAttribute('href', '/settings/email')
    expect(screen.getByRole('combobox', { name: 'Settings section' })).toHaveTextContent('Services · Connections')
  })
  it.each([
    ['/settings', 'Audit'],
    ['/settings/integrations', 'Integrations'],
    ['/settings/integrations/ci', 'Connections'],
    ['/settings/integrations/jira', 'Jira'],
    ['/settings/integrations/tickets', 'Tickets'],
    ['/settings/templates/email', 'Templates'],
  ])('marks exactly one section current at %s', (path, label) => {
    render(<MemoryRouter initialEntries={[path]}><Settings /></MemoryRouter>)
    const nav = within(screen.getByRole('navigation', { name: 'Settings sections' }))
    expect(nav.getAllByRole('link', { current: 'page' })).toEqual([nav.getByRole('link', { name: label })])
    expect(nav.getByRole('combobox', { name: 'Settings section' })).toHaveTextContent(label)
  })
})
