import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from './api'
import { capabilityActionable, capabilityActionBlocked, capabilityHint, disabledCapability, loadCapabilities, resetCapabilityCache } from './capabilities'

/**
 * Wire shape: `capabilityView` in internal/adapter/httpapi/capability_handler.go.
 * The payload below is a verbatim slice of `GET /api/v1/capabilities` from a running synapse-api.
 */
const wire = {
  capabilities: [
    { key: 'fleet', name: 'Agent fleet transport', enabled: false, switch: 'SYNAPSE_FLEET_ENABLED' },
    { key: 'ai_triage', name: 'AI false-positive triage', enabled: false, switch: 'SYNAPSE_FP_TRIAGE_ENABLED' },
    { key: 'judgments', name: 'Judgment lifecycle', enabled: true, switch: 'SYNAPSE_JUDGMENTS_ENABLED' },
    {
      key: 'cspm', name: 'Cloud security posture management', enabled: false,
      switch: 'SYNAPSE_CSPM_ENABLED', requires: ['fleet_assets'],
    },
    {
      key: 'notifications.channel_types', name: 'Notification channel types', enabled: true,
      switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', requires: ['notifications'], values: ['webhook', 'slack', 'email'],
    },
    { key: 'ticketing', name: 'Ticketing', enabled: false, switch: '', planned: true },
  ],
}

describe('capabilities API', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    resetCapabilityCache()
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })

  it('maps the catalog and defaults absent requires, values and planned', async () => {
    fetchSpy.mockResolvedValueOnce({ ok: true, status: 200, json: async () => wire } as Response)
    const list = await api.listCapabilities()
    expect(fetchSpy).toHaveBeenCalledWith('/api/v1/capabilities', expect.any(Object))
    const plain = { values: [], planned: false }
    expect(list).toEqual([
      { key: 'fleet', name: 'Agent fleet transport', enabled: false, switch: 'SYNAPSE_FLEET_ENABLED', requires: [], ...plain },
      { key: 'ai_triage', name: 'AI false-positive triage', enabled: false, switch: 'SYNAPSE_FP_TRIAGE_ENABLED', requires: [], ...plain },
      { key: 'judgments', name: 'Judgment lifecycle', enabled: true, switch: 'SYNAPSE_JUDGMENTS_ENABLED', requires: [], ...plain },
      { key: 'cspm', name: 'Cloud security posture management', enabled: false, switch: 'SYNAPSE_CSPM_ENABLED', requires: ['fleet_assets'], ...plain },
      {
        key: 'notifications.channel_types', name: 'Notification channel types', enabled: true,
        switch: 'SYNAPSE_NOTIFICATIONS_ENABLED', requires: ['notifications'], values: ['webhook', 'slack', 'email'], planned: false,
      },
      { key: 'ticketing', name: 'Ticketing', enabled: false, switch: '', requires: [], values: [], planned: true },
    ])
  })

  it('reports null on a server that does not serve the route', async () => {
    fetchSpy.mockResolvedValueOnce({ ok: false, status: 404, json: async () => ({ error: 'not found' }) } as Response)
    const index = await loadCapabilities()
    expect(index).toBeNull()
    expect(capabilityActionable(index, 'notifications')).toBe(true)
  })

  it.each([null, {}, { capabilities: null }, { capabilities: 'bad' }, { capabilities: [] }])(
    'keeps navigation open but blocks actions for a successful catalog response of %j',
    async (body) => {
      fetchSpy.mockResolvedValueOnce({ ok: true, status: 200, json: async () => body } as Response)
      const index = await loadCapabilities()
      expect(disabledCapability(index, 'notifications')).toBeNull()
      expect(capabilityActionable(index, 'notifications')).toBe(false)
    },
  )

  it('blocks actions when the successful response is not JSON', async () => {
    fetchSpy.mockResolvedValueOnce(new Response('invalid JSON'))
    expect(capabilityActionable(await loadCapabilities(), 'notifications')).toBe(false)
  })

  it('does not treat a failed catalog request as a legacy deployment', async () => {
    fetchSpy.mockRejectedValueOnce(new TypeError('network down'))
    const index = await loadCapabilities()
    expect(capabilityActionable(index, 'notifications')).toBe(false)
    expect(capabilityActionBlocked(index, 'notifications')).toMatch(/catalog is unavailable/i)
    expect(capabilityActionBlocked(new Map(), 'notifications')).toMatch(/does not list notifications/)
    resetCapabilityCache()
    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify(wire)))
    expect(capabilityActionable(await loadCapabilities(), 'judgments')).toBe(true)
  })

  it('times out a stalled catalog for all readers and recovers on manual refresh', async () => {
    vi.useFakeTimers()
    try {
      fetchSpy.mockReturnValueOnce(new Promise(() => {}))
      const pending = loadCapabilities()
      expect(loadCapabilities()).toBe(pending)
      await vi.advanceTimersByTimeAsync(30_000)
      expect(fetchSpy.mock.calls[0][1].signal?.aborted).toBe(true)
      const index = await pending
      expect(index).toBeUndefined()
      expect(capabilityActionable(index, 'judgments')).toBe(false)

      resetCapabilityCache()
      fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify(wire)))
      expect(capabilityActionable(await loadCapabilities(), 'judgments')).toBe(true)
    } finally {
      vi.useRealTimers()
    }
  })

  it('rejects when the API is unreachable, so a failed read is not read as an older server', async () => {
    fetchSpy.mockRejectedValueOnce(new TypeError('network down'))
    await expect(api.listCapabilities()).rejects.toThrow()
  })

  it('rejects on an error status other than 404', async () => {
    fetchSpy.mockResolvedValueOnce({ ok: false, status: 500, json: async () => ({ error: 'internal' }) } as Response)
    await expect(api.listCapabilities()).rejects.toThrow()
  })

  it('rejects a body without a capability list', async () => {
    fetchSpy.mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ capabilities: 'all' }) } as Response)
    await expect(api.listCapabilities()).rejects.toThrow()
  })

  it('reads the catalog once per page load', async () => {
    fetchSpy.mockResolvedValue({ ok: true, status: 200, json: async () => wire } as Response)
    const [a, b] = await Promise.all([loadCapabilities(), loadCapabilities()])
    expect(a).toBe(b)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })
})

describe('capability gating', () => {
  const index = new Map(
    wire.capabilities.map((c) => [
      c.key,
      { ...c, requires: c.requires ?? [], values: c.values ?? [], planned: c.planned === true },
    ]),
  )

  it('gates a disabled subsystem and lets an enabled one through', () => {
    expect(disabledCapability(index, 'fleet')?.switch).toBe('SYNAPSE_FLEET_ENABLED')
    expect(disabledCapability(index, 'judgments')).toBeNull()
  })

  it('shows everything when the deployment reports no catalog', () => {
    expect(disabledCapability(null, 'fleet')).toBeNull()
  })

  it('shows a key the catalog does not know', () => {
    expect(disabledCapability(index, 'time_travel')).toBeNull()
  })

  it('names the switch, and the dependencies when there are any', () => {
    expect(capabilityHint(index.get('fleet')!)).toBe(
      'Agent fleet transport is disabled. Set SYNAPSE_FLEET_ENABLED=true on the API and restart it.',
    )
    expect(capabilityHint(index.get('cspm')!)).toContain('It also needs: fleet_assets.')
  })

  it('does not name a switch for a subsystem this build does not ship', () => {
    expect(capabilityHint(index.get('ticketing')!)).toBe('Ticketing is not available in this build yet.')
  })
})

describe('capability readiness', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    resetCapabilityCache()
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })

  /** sandbox and dast are verbatim from a running synapse-api (sandbox + judgments, no egress); agent carries unsupported metadata on purpose. */
  const observed = {
    capabilities: [
      {
        key: 'sandbox', name: 'Sandboxed tool execution', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED',
        readiness: {
          state: 'available', source: 'this_process', reason: 'The sandbox runner passed its startup self-check in this API process.',
          observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
        },
      },
      {
        key: 'dast', name: 'Governed DAST', enabled: true, switch: 'SYNAPSE_SANDBOX_ENABLED',
        requires: ['sandbox', 'judgments'],
        readiness: {
          state: 'unavailable', source: 'this_process',
          reason: 'DAST routes are not wired: this process has neither enforced sandbox egress nor a durable verifier.',
          observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
        },
      },
      {
        key: 'cspm', name: 'Cloud security posture management', enabled: true, switch: 'SYNAPSE_CSPM_ENABLED',
        requires: ['fleet_assets'],
        readiness: { state: 'unknown', source: 'none', reason: 'Work runs on synapse-worker; this server records no worker readiness.' },
      },
      {
        key: 'agent', name: 'AI agent', enabled: true, switch: 'SYNAPSE_AGENT_ENABLED',
        readiness: { state: 'ready', source: 'oracle', reason: 'trust me', observed_age_seconds: -5 },
      },
      { key: 'fleet', name: 'Agent fleet transport', enabled: true, switch: 'SYNAPSE_FLEET_ENABLED' },
      {
        key: 'notifications', name: 'Notifications', enabled: true, switch: 'SYNAPSE_NOTIFICATIONS_ENABLED',
        readiness: {
          state: 'available', source: 'unsupported', reason: 'unknown observer',
          observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
        },
      },
      {
        key: 'ticketing', name: 'Ticketing', enabled: true, switch: 'SYNAPSE_TICKETING_ENABLED',
        readiness: { state: 'available', source: 'configuration', reason: 'switch is on', observed_age_seconds: 0 },
      },
      {
        key: 'search', name: 'Search', enabled: true, switch: 'SYNAPSE_SEARCH_ENABLED',
        readiness: { state: 'available', source: 'none', reason: 'nothing recorded' },
      },
    ],
  }

  async function load() {
    fetchSpy.mockResolvedValueOnce({ ok: true, status: 200, json: async () => observed } as Response)
    return loadCapabilities()
  }

  it('maps readiness, keeps it absent for an older server, and reads unsupported metadata as unknown', async () => {
    const index = await load()
    expect(index?.get('sandbox')?.readiness).toEqual({
      state: 'available', source: 'this_process', reason: 'The sandbox runner passed its startup self-check in this API process.',
      observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 3,
    })
    expect(index?.get('cspm')?.readiness).toEqual({
      state: 'unknown', source: 'none', reason: 'Work runs on synapse-worker; this server records no worker readiness.',
      observedAt: '', observedAgeSeconds: null,
    })
    expect(index?.get('agent')?.readiness).toEqual({
      state: 'unknown', source: 'none', reason: 'trust me', observedAt: '', observedAgeSeconds: null,
    })
    expect(index?.get('fleet')?.readiness).toBeUndefined()
  })

  it('reads a supported state with an unsupported source as unknown, apart from an older server', async () => {
    const index = await load()
    expect(index?.get('notifications')?.readiness).toEqual({
      state: 'unknown', source: 'none', reason: 'unknown observer', observedAt: '', observedAgeSeconds: null,
    })
    expect(capabilityActionable(index, 'notifications')).toBe(false)
    expect(index?.get('fleet')?.readiness).toBeUndefined()
    expect(capabilityActionable(index, 'fleet')).toBe(true)
  })

  it.each([
    ['ticketing', 'configuration'],
    ['search', 'none'],
  ])('reads available from %s with source %s as unknown, because that pair is never emitted', async (key) => {
    const index = await load()
    expect(index?.get(key)?.readiness).toEqual({
      state: 'unknown', source: 'none', reason: expect.any(String), observedAt: '', observedAgeSeconds: null,
    })
    expect(capabilityActionable(index, key)).toBe(false)
  })

  it.each([
    ['sandbox', true],
    ['dast', false],
    ['cspm', false],
    ['agent', false],
    ['fleet', true],
    ['notifications', false],
    ['ticketing', false],
    ['search', false],
    ['time_travel', false],
  ])('offers actions for %s only when ready: %s', async (key, want) => {
    expect(capabilityActionable(await load(), key)).toBe(want)
  })

  it('keeps acting on a deployment that reports no catalog', () => {
    expect(capabilityActionable(null, 'dast')).toBe(true)
  })

  it('gates navigation to an enabled subsystem whose routes were observed unwired, not to an unknown one', async () => {
    const index = await load()
    expect(disabledCapability(index, 'dast')?.key).toBe('dast')
    expect(disabledCapability(index, 'cspm')).toBeNull()
    expect(disabledCapability(index, 'sandbox')).toBeNull()
  })

  it('explains an enabled subsystem that is not ready with the server reason', async () => {
    const index = await load()
    expect(capabilityHint(index!.get('dast')!)).toBe(
      'Governed DAST is switched on but not available. DAST routes are not wired: this process has neither enforced sandbox egress nor a durable verifier. Observed 3 seconds before this catalog was read.',
    )
    expect(capabilityHint(index!.get('cspm')!)).toContain('readiness is unconfirmed')
  })
})

describe('malformed readiness never enables an action', () => {
  let fetchSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    resetCapabilityCache()
    fetchSpy = vi.spyOn(globalThis, 'fetch')
  })

  const entry = (key: string, readiness?: unknown) => {
    const base = { key, name: key, enabled: true, switch: `SYNAPSE_${key.toUpperCase()}_ENABLED` }
    return readiness === undefined ? base : { ...base, readiness }
  }

  /** Every entry is switched on, so readiness alone decides whether the helper offers an action. */
  const malformed = {
    capabilities: [
      entry('explicit_null', null),
      entry('not_an_object', 'available'),
      entry('array', ['available']),
      entry('no_time_negative_age', { state: 'available', source: 'this_process', reason: 'wired', observed_age_seconds: -5 }),
      entry('no_time_no_age', { state: 'available', source: 'this_process', reason: 'wired' }),
      entry('time_without_age', { state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48Z' }),
      entry('unparseable_time', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: 'yesterday-ish', observed_age_seconds: 3,
      }),
      entry('null_age', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: null,
      }),
      entry('infinite_age', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: Infinity,
      }),
      entry('date_only_time', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15', observed_age_seconds: 3,
      }),
      entry('time_without_offset', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48', observed_age_seconds: 3,
      }),
      entry('fractional_age', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 0.25,
      }),
      entry('text_age', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: '3',
      }),
      entry('non_leap_february_29', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-02-29T12:00:00Z', observed_age_seconds: 3,
      }),
      entry('april_31', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-04-31T12:00:00Z', observed_age_seconds: 3,
      }),
      entry('century_february_29', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2100-02-29T12:00:00Z', observed_age_seconds: 3,
      }),
      entry('month_13', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-13-01T12:00:00Z', observed_age_seconds: 3,
      }),
      entry('day_zero', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-00T12:00:00Z', observed_age_seconds: 3,
      }),
      entry('hour_24', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T24:00:00Z', observed_age_seconds: 3,
      }),
      entry('leap_second', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-31T23:59:60Z', observed_age_seconds: 3,
      }),
      entry('offset_minute_60', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48+07:60', observed_age_seconds: 3,
      }),
      entry('leap_day_2024', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2024-02-29T12:00:00Z', observed_age_seconds: 3,
      }),
      entry('leap_day_2000_offset', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2000-02-29T23:30:00-05:00', observed_age_seconds: 3,
      }),
      entry('april_30', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-04-30T12:00:00Z', observed_age_seconds: 3,
      }),
      entry('missing_reason', {
        state: 'available', source: 'this_process', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('null_reason', {
        state: 'available', source: 'this_process', reason: null, observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('overlong_reason', {
        state: 'available', source: 'this_process', reason: 'x'.repeat(201), observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('blank_reason', {
        state: 'available', source: 'this_process', reason: '', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('whitespace_reason', {
        state: 'available', source: 'this_process', reason: '   ', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('multiline_reason', {
        state: 'available', source: 'this_process', reason: 'wired\nfine', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('carriage_return_reason', {
        state: 'available', source: 'this_process', reason: 'wired\rfine', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('tab_reason', {
        state: 'available', source: 'this_process', reason: 'wired\tfine', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('observation_on_unobserved_source', {
        state: 'unknown', source: 'none', reason: 'nothing recorded', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 3,
      }),
      entry('well_formed_offset', {
        state: 'available', source: 'this_process', reason: '🟢'.repeat(200), observed_at: '2026-12-15T19:02:48.5+07:00', observed_age_seconds: 12,
      }),
      entry('well_formed', {
        state: 'available', source: 'this_process', reason: 'wired', observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 0,
      }),
      entry('omitted'),
    ],
  }

  async function load() {
    fetchSpy.mockResolvedValueOnce({ ok: true, status: 200, json: async () => malformed } as Response)
    return loadCapabilities()
  }

  it.each([
    'explicit_null',
    'not_an_object',
    'array',
    'no_time_negative_age',
    'no_time_no_age',
    'time_without_age',
    'unparseable_time',
    'null_age',
    'infinite_age',
    'date_only_time',
    'time_without_offset',
    'fractional_age',
    'text_age',
    'non_leap_february_29',
    'april_31',
    'century_february_29',
    'month_13',
    'day_zero',
    'hour_24',
    'leap_second',
    'offset_minute_60',
    'missing_reason',
    'null_reason',
    'overlong_reason',
    'blank_reason',
    'whitespace_reason',
    'multiline_reason',
    'carriage_return_reason',
    'tab_reason',
  ])('reads %s as unknown and offers no action', async (key) => {
    const index = await load()
    expect(index?.get(key)?.readiness).toEqual({
      state: 'unknown', source: 'none', reason: expect.any(String), observedAt: '', observedAgeSeconds: null,
    })
    expect(capabilityActionable(index, key)).toBe(false)
  })

  it.each(['\v', '\f', '\u0085', '\u2028', '\u2029'])('rejects a reason with line separator %j', async (separator) => {
    const readiness = {
      state: 'available', source: 'this_process', reason: 'first' + separator + 'second',
      observed_at: '2026-12-15T12:02:48Z', observed_age_seconds: 0,
    }
    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({ capabilities: [entry('notifications', readiness)] })))
    const index = await loadCapabilities()
    expect(capabilityActionable(index, 'notifications')).toBe(false)
    expect(index?.get('notifications')?.readiness?.reason).toBe('')
  })

  it('keeps a well-formed observation available, observed this second', async () => {
    const index = await load()
    expect(index?.get('well_formed')?.readiness).toEqual({
      state: 'available', source: 'this_process', reason: 'wired', observedAt: '2026-12-15T12:02:48Z', observedAgeSeconds: 0,
    })
    expect(capabilityActionable(index, 'well_formed')).toBe(true)
  })

  it('keeps an observation at the contract limits: an offset date-time, a 200-character reason', async () => {
    const index = await load()
    expect(index?.get('well_formed_offset')?.readiness).toEqual({
      state: 'available',
      source: 'this_process',
      reason: '🟢'.repeat(200),
      observedAt: '2026-12-15T19:02:48.5+07:00',
      observedAgeSeconds: 12,
    })
    expect(capabilityActionable(index, 'well_formed_offset')).toBe(true)
  })

  it.each([
    ['leap_day_2024', '2024-02-29T12:00:00Z'],
    ['leap_day_2000_offset', '2000-02-29T23:30:00-05:00'],
    ['april_30', '2026-04-30T12:00:00Z'],
  ])('keeps the real calendar date %s available', async (key, observedAt) => {
    const index = await load()
    expect(index?.get(key)?.readiness).toEqual({
      state: 'available', source: 'this_process', reason: 'wired', observedAt, observedAgeSeconds: 3,
    })
    expect(capabilityActionable(index, key)).toBe(true)
  })

  it('drops a valid timestamp and age when the source is none', async () => {
    const index = await load()
    expect(index?.get('observation_on_unobserved_source')?.readiness).toEqual({
      state: 'unknown', source: 'none', reason: 'nothing recorded', observedAt: '', observedAgeSeconds: null,
    })
    expect(capabilityActionable(index, 'observation_on_unobserved_source')).toBe(false)
  })

  it('keeps an omitted readiness field as an older server, separate from an explicit null', async () => {
    const index = await load()
    expect(index?.get('omitted')?.readiness).toBeUndefined()
    expect(capabilityActionable(index, 'omitted')).toBe(true)
    expect(index?.get('explicit_null')?.readiness).toBeDefined()
    expect(capabilityActionable(index, 'explicit_null')).toBe(false)
  })
})
