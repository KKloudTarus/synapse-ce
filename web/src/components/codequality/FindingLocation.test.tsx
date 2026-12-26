import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { LocatedFinding } from '../../hooks/useFindingSourceLink'
import { codeQualityApi } from '../../lib/api/code-quality'
import { FindingLocation } from './FindingLocation'

const finding: LocatedFinding = {
  ruleKey: 'k8s-privileged', location: 'overlay/change.yaml:3',
  sourceLocation: { file: 'overlay/change.yaml', startLine: 3 }, lastSeenAnalysisId: 'analysis-4',
}

const file = (path: string, line: number, over: object = {}) => ({
  analysis_id: 'analysis-4', file: { path, source_available: true }, from_line: line, to_line: line, total_lines: 9,
  lines: [{ number: line, content: 'privileged: true', change: 'unchanged' }],
  findings: [
    { id: 'other', rule_key: 'k8s-image', location: { file: path, start_line: line, end_line: line } },
    { id: 'identity-1', rule_key: 'k8s-privileged', location: { file: path, start_line: line, end_line: line } },
  ],
  ...over,
})

function serve(status: number, body: unknown) {
  const fetch = vi.fn(async (_url: string) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }))
  vi.stubGlobal('fetch', fetch)
  return fetch
}

function Where() {
  const location = useLocation()
  return <output>{location.pathname + location.search}</output>
}

function show(item: LocatedFinding, branch: string | null = null) {
  return render(<MemoryRouter initialEntries={['/issues']}><FindingLocation projectKey="pay ments" finding={item} branch={branch} /><Where /></MemoryRouter>)
}

afterEach(() => vi.unstubAllGlobals())

describe('FindingLocation', () => {
  it('opens the line in the analysis that last saw the finding', async () => {
    const fetch = serve(200, file('overlay/change.yaml', 3))
    show(finding, 'dev')

    const link = await screen.findByRole('link', { name: 'overlay/change.yaml:3' })
    expect(link).toHaveAttribute('href', '/code-quality/projects/pay%20ments/code?analysis=analysis-4&path=overlay%2Fchange.yaml&line=3&finding=identity-1&branch=dev')
    // One line is enough to know that the source can be opened.
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(String(fetch.mock.calls[0][0])).toContain('/projects/pay%20ments/analyses/analysis-4/code/file?path=overlay%2Fchange.yaml&from_line=3&to_line=3')
  })

  it('is reached and followed with the keyboard', async () => {
    serve(200, file('overlay/change.yaml', 3))
    show(finding)
    const link = await screen.findByRole('link')
    const user = userEvent.setup()
    await user.tab()
    expect(link).toHaveFocus()
    await user.keyboard('{Enter}')
    expect(screen.getByRole('status')).toHaveTextContent('/code-quality/projects/pay%20ments/code?analysis=analysis-4')
  })

  it('names the line even when the analysis holds no matching marker', async () => {
    serve(200, file('overlay/change.yaml', 3, { findings: [] }))
    show({ ...finding, findingIdentity: 'identity-1' })
    const link = await screen.findByRole('link')
    expect(link.getAttribute('href')).toMatch(/&line=3$/)
  })

  it.each([
    ['a legacy finding without a matching marker', 200, file('overlay/change.yaml', 3, { findings: [] })],
    ['source that was not retained', 410, { error: 'source not retained' }],
    ['source that fails its integrity check', 409, { error: 'integrity' }],
    ['a storage failure', 503, { error: 'try again' }],
    ['a line past the end of the file', 200, file('overlay/change.yaml', 3, { lines: [], findings: [] })],
    ['an answer for another analysis', 200, file('overlay/change.yaml', 3, { analysis_id: 'analysis-5' })],
    ['an answer for another file', 200, file('base/change.yaml', 3)],
  ])('stays text for %s', async (_name, status, body) => {
    const fetch = serve(status, body)
    show(finding)
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.getByText('overlay/change.yaml:3')).toBeInTheDocument()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it.each(['', ':history:abc123'])('keeps a legacy secret as text even with a single marker (%s)', async (suffix) => {
    const marker = (id: string) => ({ id, rule_key: 'k8s-privileged', location: { file: 'overlay/change.yaml', start_line: 3, end_line: 3 } })
    const fetch = serve(200, file('overlay/change.yaml', 3, { findings: [marker('secret:k8s-privileged:overlay/change.yaml:3' + suffix)] }))
    show(finding)
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it.each([false, true])('stays text when current and history markers match in either order (%s)', async (historyFirst) => {
    const marker = (id: string) => ({ id, rule_key: 'k8s-privileged', location: { file: 'overlay/change.yaml', start_line: 3, end_line: 3 } })
    const markers = [marker('secret:k8s-privileged:overlay/change.yaml:3'), marker('secret:k8s-privileged:overlay/change.yaml:3:history:abc123')]
    if (historyFirst) markers.reverse()
    const fetch = serve(200, file('overlay/change.yaml', 3, { findings: markers }))
    show(finding)
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it.each([false, true])('links only the exact current finding with either marker order (%s)', async (historyFirst) => {
    const marker = (id: string) => ({ id, rule_key: 'k8s-privileged', location: { file: 'overlay/change.yaml', start_line: 3, end_line: 3 } })
    const current = 'secret:k8s-privileged:overlay/change.yaml:3'
    const markers = [marker(current), marker(current + ':history:abc123')]
    if (historyFirst) markers.reverse()
    serve(200, file('overlay/change.yaml', 3, { findings: markers }))
    show({ ...finding, findingIdentity: current })
    expect((await screen.findByRole('link')).getAttribute('href')).toContain('finding=' + encodeURIComponent(current))
  })

  it.each([false, true])('leaves history findings as text with either marker order (%s)', async (historyFirst) => {
    const marker = (id: string) => ({ id, rule_key: 'k8s-privileged', location: { file: 'overlay/change.yaml', start_line: 3, end_line: 3 } })
    const current = 'secret:k8s-privileged:overlay/change.yaml:3'
    const markers = [marker(current), marker(current + ':history:abc123')]
    if (historyFirst) markers.reverse()
    const fetch = serve(200, file('overlay/change.yaml', 3, { findings: markers }))
    show({ ...finding, findingIdentity: current + ':history:abc123' })
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it('leaves a known history finding as text even without a marker', async () => {
    const fetch = serve(200, file('overlay/change.yaml', 3, { findings: [] }))
    show({ ...finding, findingIdentity: 'secret:k8s-privileged:overlay/change.yaml:3:history:abc123' })
    await waitFor(() => expect(fetch).toHaveBeenCalled())
    await new Promise((resolve) => setTimeout(resolve, 20))
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it.each(['issue', 'hotspot'] as const)('maps the %s finding identity from the API', async (kind) => {
    serve(200, { finding_identity: 'identity-1' })
    const result = kind === 'issue'
      ? await codeQualityApi.getProjectIssue('p', 'id')
      : await codeQualityApi.getProjectHotspot('p', 'id')
    expect(result.findingIdentity).toBe('identity-1')
  })

  it('drops the link of the previous finding while the next one is being checked', async () => {
    serve(200, file('overlay/change.yaml', 3))
    const view = show(finding)
    await screen.findByRole('link')
    vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})))
    view.rerender(<MemoryRouter><FindingLocation projectKey="pay ments" finding={{ ...finding, location: 'a.go:9', sourceLocation: { file: 'a.go', startLine: 9 } }} branch={null} /></MemoryRouter>)
    expect(screen.getByText('a.go:9')).toBeInTheDocument()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it('stays text while the source is being checked', () => {
    vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})))
    show(finding)
    expect(screen.getByText('overlay/change.yaml:3')).toBeInTheDocument()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it.each([
    ['no line', { location: 'Dockerfile', sourceLocation: undefined }],
    ['line zero', { location: 'Dockerfile:0', sourceLocation: undefined }],
    ['no analysis', { lastSeenAnalysisId: '' }],
  ])('asks nothing for a finding with %s', (_name, over) => {
    const fetch = serve(200, file('Dockerfile', 1))
    show({ ...finding, ...over })
    expect(fetch).not.toHaveBeenCalled()
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
  })

  it('uses the text location of a finding stored before structured locations', async () => {
    serve(200, file('src/a:b.go', 12))
    show({ ...finding, location: 'src/a:b.go:12', sourceLocation: undefined })
    expect((await screen.findByRole('link')).getAttribute('href')).toContain('path=src%2Fa%3Ab.go&line=12')
  })

  // The server refuses these paths. The link must stay inside the console even if one were answered.
  it.each(['https://evil.example/x', '//evil.example/x', 'javascript:alert(1)', '../../etc/passwd', 'a?analysis=other&path=b#c'])('keeps the hostile path %s inside the Code page', async (path) => {
    serve(200, file(path, 1))
    show({ ...finding, location: `${path}:1`, sourceLocation: { file: path, startLine: 1 } })
    const link = await screen.findByRole<HTMLAnchorElement>('link')
    const url = new URL(link.href)
    expect(url.origin).toBe(window.location.origin)
    expect(url.pathname).toBe('/code-quality/projects/pay%20ments/code')
    expect(url.searchParams.getAll('analysis')).toEqual(['analysis-4'])
    expect(url.searchParams.getAll('path')).toEqual([path])
  })
})
