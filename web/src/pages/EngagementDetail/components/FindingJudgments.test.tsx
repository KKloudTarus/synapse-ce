import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { Judgment } from '../../../lib/types'
import { RiskNarrative } from './FindingJudgments'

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
