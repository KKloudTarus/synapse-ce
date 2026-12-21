import { act, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router-dom'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '../../lib/api'
import type { Finding } from '../../lib/types'
import { FindingsTab } from './FindingsTab'

const auth = vi.hoisted(() => ({ currentUser: { role: 'reviewer' } }))
vi.mock('../../auth/AuthContext', () => ({ useOptionalAuth: () => auth }))

vi.mock('../../lib/api', () => ({
  ApiError: class ApiError extends Error {
    status = 500
  },
  api: {
    listIntegrations: vi.fn().mockResolvedValue([]),
    listIntegrationProviders: vi.fn().mockResolvedValue([]),
    findingTickets: vi.fn().mockResolvedValue({ links: [], intents: [], mappings: [] }),
    me: vi.fn(async () => auth.currentUser),
    ownershipCapability: vi.fn().mockResolvedValue({ enabled: false }),
    userChoices: vi.fn().mockResolvedValue({ items: [] }),
    ticketObservations: vi.fn().mockResolvedValue({ observations: [], proposals: [], comments: [] }),
    addFindingComment: vi.fn().mockResolvedValue(undefined),
    createFinding: vi.fn().mockResolvedValue(undefined),
    findingComments: vi.fn().mockResolvedValue([]),
    findingRetests: vi.fn().mockResolvedValue([]),
    judgments: vi.fn().mockResolvedValue([]),
    recordRetest: vi.fn().mockResolvedValue(undefined),
    setFindingAssignee: vi.fn().mockResolvedValue(undefined),
    updateFindingStatus: vi.fn().mockResolvedValue(undefined),
    verifyFinding: vi.fn().mockResolvedValue(undefined),
    writeups: vi.fn().mockResolvedValue([]),
  },
}))

function finding(id: string, overrides: Partial<Finding> = {}): Finding {
  return {
    id,
    engagementId: 'eng-1',
    title: `Finding ${id}`,
    description: '',
    severity: 'high',
    cvssVector: '',
    cwe: 'CWE-79',
    status: 'open',
    dedupKey: id,
    kev: false,
    riskScore: 10,
    class: 'third_party',
    scope: '',
    reachability: '',
    impact: '',
    priority: 1,
    assignee: '',
    version: 1,
    kind: 'sca',
    evidenceScore: 0,
    proposedBy: '',
    complianceControls: [],
    ...overrides,
  }
}

describe('FindingsTab', () => {
  // jsdom does not implement scrollIntoView, which the deep-link effect calls.
  beforeEach(() => {
    Element.prototype.scrollIntoView = vi.fn()
  })

  it('selects tickets from the full label and with Space without opening either row', async () => {
    const user = userEvent.setup()
    render(
      <MemoryRouter>
        <FindingsTab findings={[finding('a'), finding('b')]} scan={null} engagementId="eng-1"
          filter="all" setFilter={() => {}} focusedFindingId="" onUpdated={() => {}} onReload={() => {}} />
      </MemoryRouter>,
    )
    const first = screen.getByRole<HTMLInputElement>('checkbox', { name: 'Select Finding a for ticket' })
    const second = screen.getByRole('checkbox', { name: 'Select Finding b for ticket' })
    expect(first.labels).toHaveLength(1)
    await user.click(first.labels![0])
    second.focus()
    await user.keyboard(' ')
    expect(screen.getByRole('button', { name: 'Create tickets (2)' })).toBeEnabled()
    await user.click(first)
    expect(screen.getByRole('button', { name: 'Create tickets (1)' })).toBeEnabled()
    for (const button of screen.getAllByRole('button', { name: /Toggle details for Finding/ })) {
      expect(button).toHaveAttribute('aria-expanded', 'false')
    }
  })

  // Regression: the deep-link effect had the derived `rows` array in its deps and
  // unconditionally produced a new Set, so it re-rendered forever ("Maximum update
  // depth exceeded") whenever focusedFindingId was set.
  it('does not re-render forever when a finding is deep-linked', async () => {
    const findings = [finding('f-1'), finding('f-2'), finding('f-3')]
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})

    render(
      <MemoryRouter>
        <FindingsTab
          findings={findings}
          scan={null}
          engagementId="eng-1"
          filter="all"
          setFilter={() => {}}
          focusedFindingId="f-2"
          onUpdated={() => {}}
          onReload={() => {}}
        />
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(screen.getByText('Finding f-2')).toBeInTheDocument()
    })

    const depthError = errorSpy.mock.calls.find((call) =>
      call.some((arg) => typeof arg === 'string' && arg.includes('Maximum update depth')),
    )
    expect(depthError).toBeUndefined()
    errorSpy.mockRestore()
  })
})

describe('Finding permissions', () => {
  function open(role: string) {
    auth.currentUser = { role }
    return render(<MemoryRouter initialEntries={[{
      pathname: '/engagements/eng-1/findings',
      state: { ticketSelection: { engagementId: 'eng-1', findingIds: ['f-1'], open: true } },
    }]}>
      <FindingsTab findings={[finding('f-1', { kind: 'exploitation', assignee: 'Stored reviewer' })]}
        scan={null} engagementId="eng-1" filter="all" setFilter={vi.fn()} focusedFindingId="f-1" onUpdated={vi.fn()} onReload={vi.fn()} />
    </MemoryRouter>)
  }

  beforeEach(() => {
    vi.clearAllMocks()
    Element.prototype.scrollIntoView = vi.fn()
    vi.mocked(api.findingComments).mockResolvedValue([{ id: 'c-1', findingId: 'f-1', author: 'Reviewer', body: 'Recorded comment', createdAt: null }])
    vi.mocked(api.findingRetests).mockResolvedValue([{ id: 'r-1', engagementId: 'eng-1', findingId: 'f-1', tester: 'Reviewer', outcome: 'remediated', note: 'Recorded retest', at: null }])
  })

  it.each(['readonly', 'integration_admin'])('preserves the history without requesting user choices or offering writes to %s', async (role) => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      open(role)
      await act(async () => { await vi.advanceTimersByTimeAsync(300) })
      expect(api.userChoices).not.toHaveBeenCalled()
      expect(screen.getByText('Recorded comment')).toBeInTheDocument()
      expect(screen.getByText(/Recorded retest/)).toBeInTheDocument()
      expect(screen.getByText(/Stored reviewer/)).toBeInTheDocument()
      expect(screen.getByText('No linked tickets.')).toBeInTheDocument()
      expect(screen.getByText('Unproven (Not reportable)')).toBeInTheDocument()
      expect(screen.getByLabelText(/Triage status for Finding f-1/)).toBeDisabled()
      expect(screen.queryByRole('button', { name: /^(New finding|Verify finding|Record|Post|Create tickets.*)$/ })).not.toBeInTheDocument()
      expect(screen.queryByLabelText('New comment')).not.toBeInTheDocument()
      expect(screen.queryByLabelText('Search eligible users to mention')).not.toBeInTheDocument()
      expect(screen.queryByLabelText('Retest outcome')).not.toBeInTheDocument()
      expect(screen.queryByLabelText('Select Finding f-1 for ticket')).not.toBeInTheDocument()
      expect(screen.queryByRole('region', { name: 'Bulk tickets' })).not.toBeInTheDocument()
    } finally {
      vi.useRealTimers()
    }
  })

  it.each([
    ['admin', true, true],
    ['reviewer', false, true],
    ['consultant', true, false],
    ['member', true, false],
  ] as const)('keeps triage and the authorized creation and verification actions for %s', async (role, create, verify) => {
    open(role)
    await screen.findByText('Recorded comment')
    expect(screen.getByLabelText('New comment')).toBeEnabled()
    expect(screen.getByLabelText('Retest outcome')).toBeEnabled()
    expect(screen.getByRole('searchbox', { name: 'Assignee' })).toBeEnabled()
    expect(screen.getByLabelText('Select Finding f-1 for ticket')).toBeChecked()
    expect(!!screen.queryByRole('button', { name: 'New finding' })).toBe(create)
    expect(!!screen.queryByRole('button', { name: 'Verify finding' })).toBe(verify)
  })
})

describe('FindingsTab refresh failure', () => {
  // A refetch that fails used to replace the table with an error, throwing away what the operator
  // was reading over a transient outage. The table stays and the screen says it is not current.
  it('keeps the findings it has and says the refresh failed', async () => {
    render(
      <MemoryRouter>
        <FindingsTab
          findings={[finding('f-1')]}
          findingsError="findings service unavailable"
          scan={null}
          engagementId="eng-1"
          filter="all"
          setFilter={() => {}}
          focusedFindingId=""
          onUpdated={() => {}}
          onReload={() => {}}
        />
      </MemoryRouter>,
    )

    expect(await screen.findByText('Finding f-1')).toBeInTheDocument()
    expect(screen.getByText(/Could not refresh: findings service unavailable/)).toBeInTheDocument()
  })

  // With nothing to keep there is nothing to be stale about, and a security screen must not read
  // as "this engagement has no findings" when it could not load them.
  it('shows the failure alone when it has no findings to keep', () => {
    render(
      <MemoryRouter>
        <FindingsTab
          findings={null}
          findingsError="findings service unavailable"
          scan={null}
          engagementId="eng-1"
          filter="all"
          setFilter={() => {}}
          focusedFindingId=""
          onUpdated={() => {}}
          onReload={() => {}}
        />
      </MemoryRouter>,
    )

    expect(screen.getByText('findings service unavailable')).toBeInTheDocument()
    expect(screen.queryByText(/Could not refresh/)).not.toBeInTheDocument()
  })
})
