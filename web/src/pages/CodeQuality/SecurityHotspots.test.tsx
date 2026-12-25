import { act, render, screen, waitFor } from '@testing-library/react'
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
  return { ...actual, api: { listProjectHotspots: vi.fn(), getProjectHotspot: vi.fn(), getProjectHotspotHistory: vi.fn(), transitionProjectHotspot: vi.fn(), projectCodeFile: vi.fn(), me: vi.fn() } }
})

const hotspot = (id: string): Hotspot => ({
  id, ruleKey: 'go-subprocess-shell', ruleName: 'Shell', title: `Hotspot ${id}`, description: 'A shell runs the command.', severity: 'medium', kind: 'sast', cwe: 'CWE-78',
  location: 'src/main.go:12', status: 'to_review', version: 1, firstSeenAnalysisId: 'a1', lastSeenAnalysisId: 'a1', firstSeenAt: '2026-12-01T00:00:00Z', lastSeenAt: '2026-12-01T00:00:00Z',
})

let resize: (px: number) => void

function width(px: number) {
  let current = px
  const listeners = new Set<() => void>()
  vi.stubGlobal('matchMedia', (query: string) => {
    const least = Number(/(\d+)px/.exec(query)?.[1])
    const handlers = new Map<(event: { matches: boolean }) => void, () => void>()
    return {
      matches: current >= least,
      addEventListener: (_type: string, handler: (event: { matches: boolean }) => void) => {
        const notify = () => handler({ matches: current >= least })
        handlers.set(handler, notify)
        listeners.add(notify)
      },
      removeEventListener: (_type: string, handler: (event: { matches: boolean }) => void) => listeners.delete(handlers.get(handler)!),
    }
  })
  resize = (next) => act(() => { current = next; listeners.forEach((notify) => notify()) })
}

const settle = () => act(() => new Promise((resolve) => setTimeout(resolve, 100)))

function Search() { return <output data-testid="search">{useLocation().search}</output> }

function open(path = '/hotspots') {
  return render(<MemoryRouter initialEntries={[path]}><SecurityHotspotsPage /><Search /></MemoryRouter>)
}

/** The nearest pane that the layout shows or hides. */
const pane = (element: HTMLElement) => element.closest<HTMLElement>('.shadow-xs.rounded-xl')!

describe('SecurityHotspotsPage', () => {
  const scroll = vi.fn()
  beforeEach(() => {
    vi.resetAllMocks()
    Element.prototype.scrollIntoView = scroll
    vi.mocked(api.listProjectHotspots).mockResolvedValue({
      items: [hotspot('h1'), hotspot('h2')], next: null, facets: { statuses: {}, severities: {}, ruleKeys: {} },
      summary: { total: 2, reviewed: 0, reviewedPct: 0, grade: 'E' },
    } as unknown as HotspotPage)
    vi.mocked(api.getProjectHotspot).mockImplementation(async (_key, id) => hotspot(id))
    vi.mocked(api.getProjectHotspotHistory).mockResolvedValue([])
    vi.mocked(api.me).mockResolvedValue({ role: 'reviewer' } as never)
    vi.mocked(api.projectCodeFile).mockRejectedValue(new Error('source not retained'))
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    Reflect.deleteProperty(Element.prototype, 'scrollIntoView')
  })

  it('starts with the list on a narrow screen and opens nothing by itself', async () => {
    width(390)
    open()
    const row = await screen.findByRole('button', { name: /Hotspot h1/ })
    await settle()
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

  it('scrolls to the inspector when it opens', async () => {
    width(390)
    open('/hotspots?id=h2')
    expect(scroll.mock.contexts[0]).toBe(pane(await screen.findByRole('region', { name: 'Hotspot inspector' })))
  })

  it('offers a way back while the hotspot is loading', async () => {
    width(390)
    vi.mocked(api.getProjectHotspot).mockReturnValue(new Promise(() => {}))
    const user = userEvent.setup()
    open('/hotspots?id=h2')
    await user.click(await screen.findByRole('button', { name: 'Back to the list' }))
    expect(pane(await screen.findByRole('button', { name: /Hotspot h2/ }))).not.toHaveClass('hidden')
    expect(screen.getByTestId('search')).toBeEmptyDOMElement()
  })

  it('keeps the rows of "Load more" and returns to one of them', async () => {
    width(390)
    const first = await api.listProjectHotspots('synapse', 'overall', {})
    vi.mocked(api.listProjectHotspots).mockImplementation(async (_key, _lens, filter) => filter?.before_id
      ? { ...first, items: [hotspot('h3')] }
      : { ...first, next: { beforeLastSeenAt: '2026-12-01T00:00:00Z', beforeId: 'h2' } })
    const user = userEvent.setup()
    open()
    await user.click(await screen.findByRole('button', { name: 'Load more' }))
    await user.click(await screen.findByRole('button', { name: /Hotspot h3/ }))
    await screen.findByRole('region', { name: 'Hotspot inspector' })
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.getByRole('button', { name: /Hotspot h3/ })).toHaveFocus())
  })

  it('returns to the list itself when the hotspot has no row', async () => {
    width(390)
    const user = userEvent.setup()
    open('/hotspots?id=elsewhere')
    await screen.findByRole('region', { name: 'Hotspot inspector' })
    const row = await screen.findByRole('button', { name: /Hotspot h1/ })
    await user.keyboard('{Escape}')
    await waitFor(() => expect(pane(row)).toHaveFocus())
  })

  it('selects a hotspot when a narrow screen without one becomes wide', async () => {
    width(390)
    open()
    await screen.findByRole('button', { name: /Hotspot h1/ })
    resize(1440)
    expect(await screen.findByRole('region', { name: 'Hotspot inspector' })).toBeInTheDocument()
    expect(screen.getByTestId('search')).toHaveTextContent('?id=h1')
    resize(390)
    expect(pane(screen.getByRole('region', { name: 'Hotspot inspector' }))).not.toHaveClass('hidden')
  })

  it('keeps both panes and selects the first hotspot on a wide screen', async () => {
    width(1440)
    open()
    const inspector = await screen.findByRole('region', { name: 'Hotspot inspector' })
    expect(pane(inspector)).toHaveClass('lg:flex')
    expect(pane(screen.getByRole('button', { name: /Hotspot h1/ }))).toHaveClass('lg:flex')
    expect(screen.getByTestId('search')).toHaveTextContent('?id=h1')
    expect(scroll).not.toHaveBeenCalled()
  })
})
