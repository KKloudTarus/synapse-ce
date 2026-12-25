import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { ScanJob, ScanResult } from '../../../lib/types'
import { ScanHealth } from './OverviewHealth'

const scan: ScanResult = {
  target: 'repo', scanMode: 'full', languages: [], components: [], dependencies: [], vulnerabilities: [], licenses: [], findings: [], toolVersions: {}, vulnDBSnapshot: '', debugEvents: [],
  completeness: { lockfiles: [], componentsTotal: 0, componentsResolved: 0, confident: true, warning: '' },
  licenseCoverage: { total: 0, detected: 0, unknown: 0, pct: 0 },
  manifest: { toolVersions: {}, vulnDBSnapshot: '', grypeDBVersion: '', correlationVersion: 0, sbomSha256: '', reproScore: 0, pinnedInputs: [], unpinnedInputs: [] },
  findingQuality: { rawFindings: 0, actionable: 0, background: 0, production: 0, development: 0, exampleTest: 0, thirdParty: 0, firstPartyHistorical: 0, versionCoveragePct: 0, pathCoveragePct: 0, confidence: '', byPriority: {} },
}

describe('ScanHealth', () => {
  it('distinguishes a finished worker from partial required-engine coverage', () => {
    const job: ScanJob = {
      id: 'job', engagementId: 'eng', target: 'repo', kind: 'repository', status: 'succeeded', stage: 'done', progress: 100, error: '', startedAt: null, finishedAt: null, debugEvents: [],
      engineCoverage: { status: 'partial', required: 3, completed: 2 },
    }
    render(<ScanHealth scan={{ ...scan, engineCoverage: { status: 'complete', required: 3, completed: 3 } }} job={job} />)
    expect(screen.getByText('Finished')).toBeInTheDocument()
    expect(screen.getByText('partial')).toBeInTheDocument()
    expect(screen.getByText('Dependencies')).toBeInTheDocument()
  })

  it('reports unknown coverage when historical metadata is absent', () => {
    render(<ScanHealth scan={scan} job={null} />)
    expect(screen.getByText('unknown')).toBeInTheDocument()
  })

  it('reads a job waiting for a retry as waiting', () => {
    const job: ScanJob = {
      id: 'job', engagementId: 'eng', target: 'repo', kind: 'repository', status: 'running', stage: 'deriving findings', queueState: 'retry', progress: 92, error: '', startedAt: '2026-12-15T10:00:00Z', finishedAt: null, debugEvents: [],
    }
    render(<ScanHealth scan={scan} job={job} />)
    expect(screen.getByText('Retry queued')).toBeInTheDocument()
    expect(screen.getByText('waiting')).toBeInTheDocument()
    expect(screen.queryByText('Running')).not.toBeInTheDocument()
  })

  it.each([
    { name: 'a job waiting for a worker', stage: 'queued', status: 'Queued', duration: 'not started', executing: false },
    { name: 'a running job without a recorded stage', stage: '', status: 'Submitted', duration: 'not reported', executing: false },
    { name: 'a job a worker is executing', stage: 'generating SBOM', status: 'Running', duration: 'in progress', executing: true },
  ])('reads $name beside a previous result from its recorded stage', ({ stage, status, duration, executing }) => {
    const job: ScanJob = {
      id: 'job', engagementId: 'eng', target: 'repo', kind: 'repository', status: 'running', stage, progress: 0, error: '', startedAt: '2026-12-15T10:00:00Z', finishedAt: null, debugEvents: [],
    }
    render(<ScanHealth scan={scan} job={job} />)
    expect(screen.getByText(status)).toBeInTheDocument()
    expect(screen.getByText(duration)).toBeInTheDocument()
    if (!executing) {
      expect(screen.queryByText('Running')).not.toBeInTheDocument()
      expect(screen.queryByText('in progress')).not.toBeInTheDocument()
    }
  })
})
