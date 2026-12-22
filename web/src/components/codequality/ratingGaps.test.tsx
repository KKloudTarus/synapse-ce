import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { mapRatingGaps } from '../../lib/ratingGaps'
import type { ProjectGateInfo, ProjectGateResult, RatingGap } from '../../lib/types'
import { GateEvidence, GateStatus, describeRatingGap, ratingGapFailed } from './qualityPresentation'

describe('mapRatingGaps', () => {
  it('keeps well-formed gaps and drops the rest', () => {
    expect(mapRatingGaps(undefined)).toEqual([])
    expect(mapRatingGaps('nope')).toEqual([])
    expect(
      mapRatingGaps([
        { dimension: 'reliability', missing: [{ check: 'bugs', status: 'failed', reason: 'analysis_failed' }] },
        { dimension: 'speed', missing: [{ check: 'bugs', status: 'failed' }] },
        { dimension: 'maintainability', missing: [] },
        { dimension: 'maintainability', missing: [{ check: '', status: 'failed' }, { check: 'structural', status: 'exploded' }] },
      ]),
    ).toEqual([
      { dimension: 'reliability', missing: [{ check: 'bugs', status: 'failed', reason: 'analysis_failed' }] },
      { dimension: 'maintainability', missing: [{ check: 'structural', status: 'unavailable', reason: '' }] },
    ])
  })
})

describe('rating gap presentation', () => {
  const failed: RatingGap = { dimension: 'reliability', missing: [{ check: 'bugs', status: 'failed', reason: 'analysis_failed' }] }
  const notRequested: RatingGap = { dimension: 'maintainability', missing: [{ check: 'structural', status: 'not_requested', reason: '' }] }

  it('names each missing check with its status and reason', () => {
    expect(describeRatingGap(failed)).toBe('This grade counts only the checks that ran. Missing: bug check failed (analysis failed).')
    expect(describeRatingGap(notRequested)).toBe('This grade counts only the checks that ran. Missing: structural check not requested.')
  })

  it('calls a check that covered part of its input incomplete', () => {
    const capped: RatingGap = { dimension: 'security', missing: [{ check: 'static_analysis', status: 'failed', reason: 'truncated' }] }
    expect(describeRatingGap(capped)).toBe('This grade counts only the checks that ran. Missing: static analysis incomplete.')
  })

  it('treats only unavailable and failed checks as an incomplete grade', () => {
    expect(ratingGapFailed(failed)).toBe(true)
    expect(ratingGapFailed({ dimension: 'reliability', missing: [{ check: 'bugs', status: 'unavailable', reason: 'x' }] })).toBe(true)
    expect(ratingGapFailed(notRequested)).toBe(false)
  })
})

describe('incomplete gate', () => {
  const info: ProjectGateInfo = { key: 'default', name: 'Synapse Way', source: 'managed' }
  const passingCondition = { condition: { metric: 'reliability_rating', op: '<=', threshold: 1 }, actual: 1, passed: true, unmeasured: false }

  it('reads as incomplete, not failed, when every condition passed but a required check did not run', () => {
    const gate: ProjectGateResult = { passed: false, incomplete: true, results: [passingCondition] }
    render(<GateEvidence gate={gate} info={info} />)
    expect(screen.getByText('Gate incomplete')).toBeInTheDocument()
    expect(screen.queryByText('Gate failed')).not.toBeInTheDocument()
    expect(screen.getByText(/a check that a graded condition relies on did not run/)).toBeInTheDocument()
  })

  it('still reads as failed when the gate failed on its own conditions', () => {
    render(<GateStatus passed={false} />)
    expect(screen.getByText('Gate failed')).toBeInTheDocument()
  })

  it('never shows incomplete on a passing gate', () => {
    render(<GateStatus passed incomplete />)
    expect(screen.getByText('Gate passed')).toBeInTheDocument()
  })
})
