import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { api } from '../../../lib/api'
import type { Judgment } from '../../../lib/types'
import { assetReachabilityText, currentJudgments } from '../../../lib/reachability'
import { ExplainJudgments, Reachability, RiskNarrative } from './FindingJudgments'

const judgment: Judgment = {
  id: 'judgment', engagementId: 'engagement', capability: 'risk_narrative',
  subjectKind: 'finding', subjectId: 'finding', state: 'proposed',
  evidenceScore: 0, proposedBy: 'analyst', version: 1, claim: {},
}

describe('Judgment state labels', () => {
  it.each(['confirmed', 'proposed'] as const)('shows the stored %s state and supplied reason without hover', (state) => {
    render(<RiskNarrative j={{ ...judgment, state, presentedState: 'unsupported', presentationReason: 'proof_inconsistent' }} />)

    expect(screen.getByText('unsupported')).toBeVisible()
    expect(screen.getByText(`Stored as ${state}`)).toBeVisible()
    expect(screen.getByText('proof_inconsistent')).toBeVisible()
  })

  it('shows the stored state without inventing a missing reason', () => {
    const { container } = render(<RiskNarrative j={{ ...judgment, presentedState: 'unsupported' }} />)

    expect(screen.getByText('unsupported')).toBeVisible()
    expect(screen.getByText('Stored as proposed')).toBeVisible()
    expect(container).not.toHaveTextContent(/confirmed|reason|proof/i)
  })

  it.each([undefined, '', '  ', 'refuted'])('shows a single stored label for display state %j', (presentedState) => {
    render(<RiskNarrative j={{ ...judgment, state: 'refuted', presentedState: presentedState as Judgment['presentedState'] }} />)

    expect(screen.getByText('refuted')).toBeVisible()
    expect(screen.queryByText(/stored as/i)).not.toBeInTheDocument()
  })
})

describe('Undecided reachability', () => {
  const reach = (id: string, claim: Record<string, unknown>, extra: Partial<Judgment> = {}): Judgment => ({
    ...judgment, id, capability: 'reachability', state: 'confirmed', evidenceScore: 75, proposedBy: 'system:cppsymbol-scan', claim, ...extra,
  })
  const undecided = (id: string, ...reasons: string[]) =>
    reach(id, { reachable: 'unknown', tier: 'tier-2', confidence: 0, path: [], blind_constructs: reasons.map((r) => `cpp:unresolved_reference:${r}`) })

  it('says why, and never reads as not reachable', () => {
    const { container } = render(<Reachability j={undecided('a', 'unqualified_call', 'chained_member', 'chained_member')} />)

    expect(screen.getByText('undecided')).toBeVisible()
    expect(screen.getByText('The source calls this name without naming its library.')).toBeVisible()
    expect(screen.getAllByText('The source calls a member of this name through another member.')).toHaveLength(1)
    expect(container).not.toHaveTextContent(/not.reachable|confidence|confirmed/i)
  })

  it('shows no text that is not a known reason', () => {
    const { container } = render(<Reachability j={undecided('a', '__proto__', 'int main()', 'chained_member')} />)

    expect(screen.getByText('undecided')).toBeVisible()
    expect(container).not.toHaveTextContent(/proto|int main/)
  })

  it('keeps an older unknown result as it was', () => {
    render(<Reachability j={reach('a', { reachable: 'unknown', tier: 'tier-1.5', confidence: 40 })} />)

    expect(screen.getByText('unknown')).toBeVisible()
    expect(screen.queryByText('undecided')).not.toBeInTheDocument()
  })

  it('shows only the latest result of an analysis, and none after a call was proven', () => {
    const first = undecided('first', 'chained_member')
    const second = undecided('second', 'unqualified_call')
    const other = { ...undecided('other', 'chained_member'), proposedBy: 'agent:s1' }
    const reached = reach('reached', { reachable: 'reachable', tier: 'tier-2' })
    const ids = (list: Judgment[]) => currentJudgments(list).map((j) => j.id)

    expect(ids([first, other, second])).toEqual(['other', 'second'])
    expect(ids([first, reached])).toEqual(['reached'])
    expect(ids([first, { ...reached, state: 'proposed' }])).toEqual(['first', 'reached'])
    expect(ids([judgment, first])).toEqual(['judgment', 'first'])
    expect(ids([first, undecided('gone')])).toEqual([])
    expect(ids([first, { ...undecided('gone'), state: 'proposed' }])).toEqual(['first', 'gone'])
    expect(ids([first, reach('no', { reachable: 'not_reachable', tier: 'tier-1' })])).toEqual(['no'])
    expect(ids([first, reach('no', { reachable: 'not_reachable', tier: 'tier-2', entrypoints_present: true })])).toEqual(['no'])
    expect(ids([first, reach('no', { reachable: 'not_reachable', tier: 'tier-2' })])).toEqual(['first', 'no'])
    expect(ids([first, reach('no', { reachable: 'not_reachable', tier: 'tier-1', blind_constructs: ['reflection'] })])).toEqual(['first', 'no'])
  })

  it('drops a negative that its own analysis has withdrawn', () => {
    const negative = (id: string, proposedBy = 'system:pyimport-scan') =>
      reach(id, { reachable: 'not_reachable', tier: 'tier-1' }, { proposedBy })
    const withdrawal = reach('withdrawal', { reachable: 'unknown', tier: 'tier-1', withdrawn_ids: ['old'] }, { proposedBy: 'system:pyimport-scan' })
    const ids = (list: Judgment[]) => currentJudgments(list).map((j) => j.id)

    expect(ids([negative('old'), withdrawal])).toEqual([])
    expect(ids([withdrawal, negative('old')])).toEqual([])
    expect(ids([negative('new'), withdrawal, negative('old')])).toEqual(['new'])
    expect(ids([negative('old'), { ...withdrawal, subjectId: 'another' }])).toEqual(['old'])
    expect(ids([negative('old'), { ...withdrawal, proposedBy: 'system:callgraph-scan' }])).toEqual(['old'])
    expect(ids([negative('old'), withdrawal, negative('new')])).toEqual(['new'])
    expect(ids([negative('other', 'system:callgraph-scan'), negative('old'), withdrawal])).toEqual(['other'])
    expect(ids([negative('old'), { ...withdrawal, state: 'proposed' }])).toEqual(['old', 'withdrawal'])
    expect(ids([reach('yes', { reachable: 'reachable', tier: 'tier-1' }, { proposedBy: 'system:pyimport-scan' }), withdrawal])).toEqual(['yes'])
    // What the withdrawn verdict had replaced counts again.
    expect(ids([undecided('call', 'chained_member'), negative('old'), withdrawal])).toEqual(['call'])
  })

  it('keeps proposed judgments available for review after a confirmed verdict or later result', () => {
    const proposed = { ...undecided('pending', 'chained_member'), state: 'proposed' as const }
    const verdict = reach('reached', { reachable: 'reachable', tier: 'tier-2' })
    const later = undecided('later', 'unqualified_call')
    expect(currentJudgments([proposed, verdict]).map((j) => j.id)).toEqual(['pending', 'reached'])
    expect(currentJudgments([proposed, later]).map((j) => j.id)).toEqual(['pending', 'later'])
  })

  it('leaves the replaced result out of the finding panel', async () => {
    vi.spyOn(api, 'judgments').mockResolvedValue([undecided('first', 'chained_member'), undecided('second', 'unqualified_call')])
    render(<ExplainJudgments engagementId="engagement" findingId="finding" />)

    expect(await screen.findByText('The source calls this name without naming its library.')).toBeVisible()
    expect(screen.queryByText('The source calls a member of this name through another member.')).not.toBeInTheDocument()
  })

  it('keeps a publishable reason when a later judgment is below the evidence threshold', () => {
    const first = undecided('first', 'chained_member')
    const reached = reach('reached', { reachable: 'reachable', tier: 'tier-2' }, { evidenceScore: 74 })
    const later = { ...undecided('later'), evidenceScore: 74 }
    expect(currentJudgments([first, reached]).map((j) => j.id)).toContain('first')
    expect(currentJudgments([first, later]).map((j) => j.id)).toContain('first')
    expect(currentJudgments([first, { ...reached, evidenceScore: 75 }]).map((j) => j.id)).not.toContain('first')
    expect(currentJudgments([first, { ...later, evidenceScore: 75 }]).map((j) => j.id)).not.toContain('first')
  })

  it('tells undecided from unknown on the asset page', () => {
    const base = { state: 'unknown' as const, tier: 'tier-2' as const, confidence: 0, path: [], status: 'confirmed', source: 'judgment', history: [] }
    expect(assetReachabilityText({ ...base, reasons: ['chained_member'] })).toBe('undecided (tier-2). The source calls a member of this name through another member.')
    expect(assetReachabilityText({ ...base, tier: 'tier-0', status: '' })).toBe('unknown (tier-0)')
  })
})
