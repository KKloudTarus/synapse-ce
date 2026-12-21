import { describe, it, expect, vi, beforeEach } from 'vitest'
import { api } from './api'

describe('dashboardSecurityOperations', () => {
  let fetchSpy: any

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })

  function respond(body: unknown) {
    fetchSpy.mockResolvedValueOnce({ ok: true, status: 200, json: async () => body } as unknown as Response)
  }

  // The completeness flags decide whether the dashboard tells the operator that part of the picture is
  // missing. Their DEFAULTS therefore matter as much as their values: an older or partial server
  // response must not be read as "everything was included", because the charts would then present an
  // incomplete risk mix as the whole one.
  it('defaults completeness fields to the honest answer when the server omits them', async () => {
    respond({ range_days: 30 })

    const summary = await api.dashboardSecurityOperations()

    expect(summary.externalFindingsIncluded).toBe(false)
    expect(summary.findingsWithoutTimestamp).toBe(0)
  })

  it(`carries the server completeness answer through unchanged`, async () => {
    respond({ range_days: 7, findings_without_timestamp: 4, external_findings_included: true })

    const summary = await api.dashboardSecurityOperations(7)

    expect(summary.rangeDays).toBe(7)
    expect(summary.findingsWithoutTimestamp).toBe(4)
    expect(summary.externalFindingsIncluded).toBe(true)
  })

  it('requests the range the caller asked for', async () => {
    respond({})

    await api.dashboardSecurityOperations(90)

    expect(fetchSpy).toHaveBeenCalledWith('/api/v1/dashboard/security-operations?range=90d', expect.any(Object))
  })
})

describe('judgments mapping', () => {
  let fetchSpy: any

  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })

  // judgment.Judgment is untagged PascalCase EXCEPT ProposedBy, which carries `json:"proposed_by"`.
  // Reading r.ProposedBy silently blanked the attribution; this pins the snake_case read.
  it('reads the snake_case proposed_by attribution the backend actually emits', async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({ judgments: [{ ID: 'j1', Capability: 'reachability', State: 'proposed', proposed_by: 'agent:planner' }] }),
    } as unknown as Response)

    const [j] = await api.judgments('eng-1')

    expect(j.proposedBy).toBe('agent:planner')
    expect(j.capability).toBe('reachability')
  })

  // A stored confirmation whose sealed proof fails review keeps State "confirmed"; the server adds
  // presented_state "unsupported". The UI shows the presented state, never the stored one.
  it('shows the presented state of a confirmation the sealed proof no longer supports', async () => {
    fetchSpy.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        judgments: [
          { ID: 'j1', Capability: 'dast', State: 'confirmed', presented_state: 'unsupported', presentation_reason: 'proof_inconsistent' },
          { ID: 'j2', Capability: 'dast', State: 'confirmed', presented_state: 'confirmed' },
          { ID: 'j3', Capability: 'dast', State: 'confirmed' },
        ],
      }),
    } as unknown as Response)

    const [unsupported, supported, older] = await api.judgments('eng-1')

    expect(unsupported.state).toBe('confirmed')
    expect(unsupported.presentedState).toBe('unsupported')
    expect(unsupported.presentationReason).toBe('proof_inconsistent')
    expect(supported.presentedState).toBe('confirmed')
    expect(supported.presentationReason).toBe('')
    // A server without the presented field falls back to the stored state.
    expect(older.presentedState).toBe('confirmed')
  })
})
