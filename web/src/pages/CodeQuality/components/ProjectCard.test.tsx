import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import type { Project, ProjectAnalysis } from '../../../lib/types'
import { buildLatestProjectAnalysis } from '../../../test/projectAnalysisFixtures'
import { ProjectCard } from './ProjectCard'

const baseline = buildLatestProjectAnalysis().analysis
const analysis: ProjectAnalysis = {
  ...baseline,
  id: 'analysis', createdAt: '2026-01-01T00:00:00Z',
  gate: { passed: false, incomplete: true, results: [] },
  gateInfo: { ...baseline.gateInfo, name: 'Default gate' },
  issues: { ...baseline.issues, total: 21, byKind: { sast: 2, sca: 3, reliability: 13, quality: 8 }, bySeverity: { high: 4, medium: 11, low: 6 } },
  qualityCounts: { security: 5, reliability: 13, maintainability: 8 },
  rating: { ...baseline.rating, security: 'A', reliability: '?', maintainability: 'B' },
  newCode: { ...baseline.newCode, counts: { ...baseline.newCode.counts, total: 0 } },
}
const project: Project = {
  id: 'project', key: 'fixture', name: 'Quality fixture',
  sourceBinding: { kind: 'git', value: 'https://example.com/repo', ref: 'main' },
  defaultProfileByLang: {}, latestAnalysis: analysis,
  gateId: '', decoratePullRequests: false, createdAt: null, latestJob: null,
}

function card(latestAnalysis = analysis) {
  render(<MemoryRouter><ProjectCard project={{ ...project, latestAnalysis }} /></MemoryRouter>)
}

describe('project card decision evidence', () => {
  it('shows the count of each graded axis even when severity counts disagree', () => {
    card()
    expect(within(screen.getByLabelText(/^Security rating A,/)).getByText('5')).toBeInTheDocument()
    expect(within(screen.getByLabelText(/^Reliability rating unavailable,/)).getByText('13')).toBeInTheDocument()
    expect(within(screen.getByLabelText(/^Maintainability rating B,/)).getByText('8')).toBeInTheDocument()
  })

  it('leaves a missing count unavailable rather than substituting severity', () => {
    card({ ...analysis, qualityCounts: null })
    expect(within(screen.getByLabelText('Security rating A, issue count unavailable')).getByText('—')).toBeInTheDocument()
  })

  it('identifies an incomplete gate and withholds its unsupported grade', () => {
    card()
    expect(screen.getByText('Gate incomplete')).toBeInTheDocument()
    expect(screen.queryByText('Gate failed')).not.toBeInTheDocument()
    expect(within(screen.getByLabelText(/^Reliability rating unavailable,/)).getByText('—')).toBeInTheDocument()
  })
})
