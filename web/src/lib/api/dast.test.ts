import { scanCompletion } from '../dastStoredOutcome'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '.'

// The DAST scan and runtime-verification adapters. Requests carry json tags (snake_case); the
// Proposals have a lowercase envelope and PascalCase nested fields; older envelopes
// and runner results use PascalCase.
describe('dast adapters', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>
  beforeEach(() => {
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })
  function respond(body: unknown, status = 200) {
    fetchSpy.mockResolvedValueOnce({ ok: status < 400, status, json: async () => body } as unknown as Response)
  }
  const lastBody = () => JSON.parse(String((fetchSpy.mock.calls[0][1] as RequestInit).body))

  it('proposes a scan and maps the PascalCase proposal', async () => {
    respond({ Action: { ID: 'act-1', Tool: 'zap', Action: 'scan', Target: { Kind: 'url', Value: 'https://t' }, EgressPreview: 'GET https://t', Risk: 'medium', Rationale: 'crawl and probe' }, Decision: { State: 'pending' } }, 202)
    const p = await api.proposeDastScan('eng-1', { target: 'https://t', maxPages: 10 })
    expect(p).toMatchObject({ actionId: 'act-1', tool: 'zap', targetValue: 'https://t', risk: 'medium', decisionState: 'pending' })
    expect(lastBody()).toMatchObject({ target: 'https://t', crawler: { max_pages: 10 } })
  })

  it('preserves the runtime proposal ID from the server envelope for approval', async () => {
    respond({ action: { ID: 'probe-action', Tool: 'run_dast_verifier', Target: { Kind: 'url', Value: 'https://t/fixture' } }, decision: { State: 'pending' } }, 202)
    const p = await api.proposeRuntimeVerification('eng-1', 'jud-1', { url: 'https://t/fixture', method: 'GET', expectedStatus: 200, scoreIfConfirmed: 90, scoreIfRefuted: 10, version: 1 })
    expect(p).toMatchObject({ actionId: 'probe-action', targetValue: 'https://t/fixture', decisionState: 'pending' })
    respond({ ActionID: 'probe-action', State: 'approved' })
    await api.decideDastApproval('eng-1', p.actionId, true, 'fixture only')
    expect(String(fetchSpy.mock.calls[1][0])).toContain('/dast/approvals/probe-action/decide')
  })

  it('runs a scan and maps the result surface/coverage/proofs', async () => {
    respond({ config_sha256: 'abc123', incomplete: false, surface: { Requests: [{}, {}] }, coverage: { Entries: [{}] }, proofs: [{ check_id: 'xss.reflected', version: '1', normalized_endpoint: 'GET /q', hash: 'deadbeef' }] })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r).toMatchObject({ digest: 'abc123', incomplete: false, requestCount: 2, coverageCount: 1 })
    expect(r.proofs[0]).toMatchObject({ checkId: 'xss.reflected', normalizedEndpoint: 'GET /q', hash: 'deadbeef' })
  })

  it('marks a live active phase that sent no check request, as the stored card does', async () => {
    const accounting = { preparation_requests: 1, check_requests: 0, points_checked: 0, points_not_applicable: 1, points_already_confirmed: 0, points_not_reached: 0 }
    const phase_status = { passive: { state: 'complete' }, active: { state: 'complete' } }
    respond({ phase_status, active: { requests: 1, insertion_points: 1, accounting } })
    const { phases } = await api.runDastScan('eng-1', 'act-1', { target: 'https://fixture.invalid' })
    expect(phases.active).toEqual({ state: 'complete', reason: '', noCheckRequests: true })
    expect(scanCompletion(phases)).toBe('Scan complete. No check request was sent.')
    respond({ phase_status, active: { requests: 1, insertion_points: 1 } })
    expect((await api.runDastScan('eng-1', 'act-1', { target: 'https://fixture.invalid' })).phases.active).toEqual({ state: 'complete', reason: '' })
  })

  it('prefers recorded phase status to the aggregate and keeps missing legacy phases unknown', async () => {
    respond({ incomplete: true, reason: 'request_budget', phase_status: { passive: { state: 'complete' }, active: { state: 'incomplete', reason: 'request_budget' } } })
    const result = await api.runDastScan('eng-1', 'act-1', { target: 'https://fixture.invalid' })
    expect(result.phases).toEqual({ passive: { state: 'complete', reason: '' }, active: { state: 'incomplete', reason: 'request_budget' } })
    respond({ phase_status: { passive: { state: 'complete' }, active: { state: 'not_requested' } } })
    expect((await api.runDastScan('eng-1', 'act-1', { target: 'https://fixture.invalid' })).phases.active).toEqual({ state: 'not_requested', reason: '' })
    respond({ config_sha256: 'legacy' })
    const legacy = await api.runDastScan('eng-1', 'act-1', { target: 'https://fixture.invalid' })
    expect(legacy.phases.passive.state).toBe('unknown')
    expect(legacy.phases.active.state).toBe('unknown')
  })

  it('maps claim eligibility onto each proof by hash', async () => {
    respond({
      config_sha256: 'abc', incomplete: false, surface: {}, coverage: {},
      proofs: [
        { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/app.js.map', hash: 'h1' },
        { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/.well-known/security.txt', hash: 'h2' },
        { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/.well-known/x', hash: 'h3' },
        { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/.well-known/y', hash: 'h4' },
      ],
      claims: [
        { proof_hash: 'h1', support: 'supported', structural_evidence: 'source_map_document', confirmed: true },
        { proof_hash: 'h2', support: 'unverified', confirmed: false },
        { proof_hash: 'h3', support: 'something-new', confirmed: false },
      ],
    })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs.map((p) => [p.hash, p.support, p.confirmed])).toEqual([
      ['h1', 'supported', true],
      ['h2', 'unverified', false],
      ['h3', 'unknown', false],
      ['h4', 'unknown', false],
    ])
  })

  it('never confirms a proof without a nonempty hash', async () => {
    respond({
      config_sha256: 'abc',
      proofs: [
        { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/a.map' },
        { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/b.map', hash: '' },
      ],
      claims: [{ proof_hash: '', support: 'supported', confirmed: true }],
    })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs.map((p) => [p.hash, p.support, p.confirmed])).toEqual([
      ['', 'unknown', false],
      ['', 'unknown', false],
    ])
  })

  it.each([
    ['a single space', ' '],
    ['several spaces', '   '],
    ['a tab', '\t'],
  ])('never confirms a proof whose hash is %s', async (_name, key) => {
    respond({
      config_sha256: 'abc',
      proofs: [{ check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/a.map', hash: key }],
      claims: [{ proof_hash: key, support: 'supported', confirmed: true }],
    })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs[0]).toMatchObject({ hash: key, support: 'unknown', confirmed: false })
  })

  it.each([
    ['only a hash', { hash: 'h1' }],
    ['no check id', { version: 3, normalized_endpoint: 'https://t/app.js.map', hash: 'h1' }],
    ['no version', { check_id: 'sensitive-public-artifact', normalized_endpoint: 'https://t/app.js.map', hash: 'h1' }],
    ['a blank endpoint', { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: ' ', hash: 'h1' }],
  ])('never confirms a proof row with %s', async (_name, proof) => {
    respond({ config_sha256: 'abc', proofs: [proof], claims: [{ proof_hash: 'h1', support: 'supported', confirmed: true }] })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs[0]).toMatchObject({ hash: 'h1', support: 'unknown', confirmed: false })
  })

  it.each<[string, string[]]>([
    ['A first', ['A', 'B']],
    ['B first', ['B', 'A']],
  ])('leaves distinct proofs that share a hash unknown (%s)', async (_order, checks) => {
    respond({
      config_sha256: 'abc',
      proofs: checks.map((check) => ({ check_id: check, version: 3, normalized_endpoint: 'https://t/app.js.map', hash: 'h1' })),
      claims: [{ proof_hash: 'h1', support: 'supported', confirmed: true }],
    })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs.map((p) => [p.checkId, p.support, p.confirmed])).toEqual(checks.map((check) => [check, 'unknown', false]))
  })

  it('keeps a confirmation when one proof row repeats identically under its hash', async () => {
    const proof = { check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/app.js.map', hash: 'h1' }
    respond({ config_sha256: 'abc', proofs: [proof, { ...proof }], claims: [{ proof_hash: 'h1', support: 'supported', confirmed: true }] })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs.map((p) => [p.support, p.confirmed])).toEqual([
      ['supported', true],
      ['supported', true],
    ])
  })

  it.each([
    ['confirmed row last', [{ proof_hash: 'h1', support: 'unverified', confirmed: false }, { proof_hash: 'h1', support: 'supported', confirmed: true }]],
    ['confirmed row first', [{ proof_hash: 'h1', support: 'supported', confirmed: true }, { proof_hash: 'h1', support: 'unverified', confirmed: false }]],
  ])('leaves a proof unknown when its claims disagree (%s)', async (_order, claims) => {
    respond({ config_sha256: 'abc', proofs: [{ check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/app.js.map', hash: 'h1' }], claims })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs[0]).toMatchObject({ hash: 'h1', support: 'unknown', confirmed: false })
  })

  it.each([
    ['unverified support', { proof_hash: 'h1', support: 'unverified', confirmed: true }, 'unverified'],
    ['unknown support token', { proof_hash: 'h1', support: 'something-new', confirmed: true }, 'unknown'],
    ['missing support', { proof_hash: 'h1', confirmed: true }, 'unknown'],
  ])('keeps a single claim unconfirmed when its flag contradicts its %s', async (_name, claim, support) => {
    respond({ config_sha256: 'abc', proofs: [{ check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/app.js.map', hash: 'h1' }], claims: [claim] })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs[0]).toMatchObject({ hash: 'h1', support, confirmed: false })
  })

  it('keeps a confirmation repeated identically under one hash', async () => {
    const claim = { proof_hash: 'h1', support: 'supported', confirmed: true }
    respond({ config_sha256: 'abc', proofs: [{ check_id: 'sensitive-public-artifact', version: 3, normalized_endpoint: 'https://t/app.js.map', hash: 'h1' }], claims: [claim, { ...claim }] })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs[0]).toMatchObject({ support: 'supported', confirmed: true })
  })

  it.each([
    ['numeric version from the current server', 3, '3'],
    ['string version from an older fixture', '1', '1'],
    ['missing version', undefined, ''],
  ])('returns the proof version as a string (%s)', async (_name, version, want) => {
    respond({ config_sha256: 'abc', proofs: [{ check_id: 'security-headers', version, normalized_endpoint: 'https://t/', hash: 'h1' }] })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(typeof r.proofs[0].version).toBe('string')
    expect(r.proofs[0].version).toBe(want)
  })

  it('leaves claim support unset when the server reports no claims', async () => {
    respond({ config_sha256: 'abc', proofs: [{ check_id: 'security-headers', version: 2, normalized_endpoint: 'https://t/', hash: 'h1' }] })
    const r = await api.runDastScan('eng-1', 'act-1', { target: 'https://t' })
    expect(r.proofs[0].support).toBeUndefined()
    expect(r.proofs[0].confirmed).toBeUndefined()
  })

  it('maps the custody outcome of a durable run status', async () => {
    respond({ id: 'run-1', status: 'failed', error_code: 'interrupted', outcome: { state: 'unresolved', reason: 'consumed_without_result', receipt_id: 'run-1-approval-consumed' } })
    const run = await api.getDastRun('eng-1', 'run-1')
    expect(run).toMatchObject({ status: 'failed', errorCode: 'interrupted' })
    expect(run.outcome).toEqual({ state: 'unresolved', reason: 'consumed_without_result', receiptId: 'run-1-approval-consumed', resultEvidenceId: '' })
    respond({ id: 'run-2', status: 'queued' })
    expect((await api.getDastRun('eng-1', 'run-2')).outcome).toBeNull()
  })

  it('decides an approval and maps the PascalCase decision', async () => {
    respond({ ActionID: 'act-1', State: 'approved', DecidedBy: 'ana', Reason: 'scoped', DecidedAt: '2026-09-05T09:00:00Z' })
    const d = await api.decideDastApproval('eng-1', 'act-1', true, 'scoped')
    expect(d).toMatchObject({ actionId: 'act-1', state: 'approved', decidedBy: 'ana' })
    expect(lastBody()).toEqual({ approve: true, reason: 'scoped' })
  })

  it('runs a runtime verification in the durable shape (a run to poll)', async () => {
    respond({ id: 'run-1', status: 'queued', verdict: '', started_at: '2026-09-05T09:00:00Z' }, 202)
    const o = await api.runRuntimeVerification('eng-1', 'jud-1', 'act-1', { url: 'https://t', method: 'GET', expectedStatus: 200, scoreIfConfirmed: 90, scoreIfRefuted: 10, version: 3 })
    expect(o.durable).toBe(true)
    expect(o.run).toMatchObject({ id: 'run-1', status: 'queued' })
    expect(lastBody()).toMatchObject({ url: 'https://t', expected_status: 200, score_if_confirmed: 90, version: 3 })
  })

  it('runs a runtime verification in the in-memory shape (a PascalCase result)', async () => {
    respond({ Proof: 'runtime_confirmed', Status: 200, Evidence: 'ev-9' })
    const o = await api.runRuntimeVerification('eng-1', 'jud-1', 'act-1', { url: 'https://t', method: 'GET', expectedStatus: 200, scoreIfConfirmed: 90, scoreIfRefuted: 10, version: 3 })
    expect(o.durable).toBe(false)
    expect(o).toMatchObject({ proof: 'runtime_confirmed', status: 200, evidenceId: 'ev-9' })
  })
})
