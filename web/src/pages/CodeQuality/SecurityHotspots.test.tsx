import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { Hotspot, HotspotPage } from '../../lib/types'
import { SecurityHotspotsPage } from './SecurityHotspots'

vi.mock('./CodeQualityProject', () => ({
  ProjectScopeNote: () => null,
  useProjectRouteContext: () => ({ projectKey: 'synapse', branch: 'main' }),
}))
vi.mock('../../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../../lib/api')>('../../lib/api')
  return { ...actual, api: { listProjectHotspots: vi.fn(), getProjectHotspot: vi.fn(), getProjectHotspotHistory: vi.fn(), transitionProjectHotspot: vi.fn(), me: vi.fn() } }
})

const hotspot = (id: string): Hotspot => ({
  id, ruleKey: 'go-subprocess-shell', ruleName: 'Shell', title: `Hotspot ${id}`, description: 'A shell runs the command.', severity: 'medium', kind: 'sast', cwe: 'CWE-78',
  location: 'src/main.go:12', status: 'to_review', version: 1, firstSeenAnalysisId: 'a1', lastSeenAnalysisId: 'a1', firstSeenAt: '2026-12-01T00:00:00Z', lastSeenAt: '2026-12-01T00:00:00Z',
})

function width(px: number) {
  vi.stubGlobal('matchMedia', (query: string) => ({ matches: px >= Number(/(\d+)px/.exec(query)?.[1]), addEventListener: () => {}, removeEventListener: () => {} }))
}

function Search() { return <output data-testid="search">{useLocation().search}</output> }

function open(path = '/hotspots') {
  return render(<MemoryRouter initialEntries={[path]}><SecurityHotspotsPage /><Search /></MemoryRouter>)
}

/** The nearest pane that the layout shows or hides. */
const pane = (element: HTMLElement) => element.closest<HTMLElement>('.shadow-xs.rounded-xl')!

describe('SecurityHotspotsPage', () => {
  beforeEach(() => {
    vi.resetAllMocks()
    vi.mocked(api.listProjectHotspots).mockResolvedValue({
      items: [hotspot('h1'), hotspot('h2')], next: null, facets: { statuses: {}, severities: {}, ruleKeys: {} },
      summary: { total: 2, reviewed: 0, reviewedPct: 0, grade: 'E' },
    } as unknown as HotspotPage)
    vi.mocked(api.getProjectHotspot).mockImplementation(async (_key, id) => hotspot(id))
    vi.mocked(api.getProjectHotspotHistory).mockResolvedValue([])
    vi.mocked(api.me).mockResolvedValue({ role: 'reviewer' } as never)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('starts with the list on a narrow screen and opens nothing by itself', async () => {
    width(390)
    open()
    const row = await screen.findByRole('button', { name: /Hotspot h1/ })
    expect(pane(row)).not.toHaveClass('hidden')
    expect(screen.getByTestId('search')).toBeEmptyDOMElement()
    expect(api.getProjectHotspot).not.toHaveBeenCalled()
  })

  it.each([['its close button', false], ['Escape', true]])('shows the inspector in place of the list, and %s returns to the same row', async (_name, escape) => {
    width(390)
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: /Hotspot h2/ }))

    const inspector = await screen.findByRole('region', { name: 'Hotspot inspector' })
    expect(pane(inspector)).not.toHaveClass('hidden')
    expect(pane(document.querySelector<HTMLElement>('[data-hotspot-id="h2"]')!)).toHaveClass('hidden', 'lg:flex')

    if (escape) await user.keyboard('{Escape}')
    else await user.click(screen.getByRole('button', { name: 'Close inspector' }))
    const row = await screen.findByRole('button', { name: /Hotspot h2/ })
    await waitFor(() => expect(row).toHaveFocus())
    expect(pane(row)).not.toHaveClass('hidden')
    expect(screen.getByTestId('search')).toBeEmptyDOMElement()
  })

  it('opens a linked hotspot on a narrow screen', async () => {
    width(390)
    open('/hotspots?id=h2')
    expect(pane(await screen.findByRole('region', { name: 'Hotspot inspector' }))).not.toHaveClass('hidden')
    expect(api.getProjectHotspot).toHaveBeenCalledWith('synapse', 'h2')
  })

  it('keeps both panes and selects the first hotspot on a wide screen', async () => {
    width(1440)
    open()
    const inspector = await screen.findByRole('region', { name: 'Hotspot inspector' })
    expect(pane(inspector)).toHaveClass('lg:flex')
    expect(pane(screen.getByRole('button', { name: /Hotspot h1/ }))).toHaveClass('lg:flex')
    expect(screen.getByTestId('search')).toHaveTextContent('?id=h1')
  })
})
