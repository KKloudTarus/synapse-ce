import { useState, type FormEvent } from 'react'
import { Dataflow03 } from '@untitledui/icons'
import { ApiError, api } from '../../lib/api'
import type { SIEMAckMode, SIEMProvider, SIEMSink, SIEMStatus } from '../../lib/api'
import { Button, Card, EmptyState, ErrorState, Field, Input, Pill, Select, Spinner } from '../../components/ui'
import { useFetch } from '../../hooks'
import { canManageIntegrations, isAdminRole } from '../../lib/roles'

export const SIEM_PROVIDER_OPTIONS: Array<{ value: SIEMProvider; label: string }> = [
  { value: 'splunk_hec', label: 'Splunk HEC' },
  { value: 'elasticsearch', label: 'Elasticsearch' },
  { value: 'syslog_tls', label: 'Syslog TLS (RFC 5424)' },
  { value: 'microsoft_sentinel', label: 'Microsoft Sentinel' },
]

export const SIEM_PROVIDER_FIELDS: Record<SIEMProvider, {
  originPlaceholder: string
  originLabel?: string
  targetLabel: string
  targetPlaceholder: string
  credentialLabel: string
  credentialPlaceholder?: string
  targetHint?: string
}> = {
  splunk_hec: {
    originPlaceholder: 'https://splunk.example:8088',
    targetLabel: 'Collector path',
    targetPlaceholder: '/services/collector/event',
    credentialLabel: 'Credential',
  },
  elasticsearch: {
    originPlaceholder: 'https://elasticsearch.example:9200',
    targetLabel: 'Index',
    targetPlaceholder: 'synapse-siem',
    credentialLabel: 'Credential',
  },
  syslog_tls: {
    originPlaceholder: 'tls://syslog.example:6514',
    originLabel: 'Syslog TLS endpoint',
    targetLabel: 'Application name',
    targetPlaceholder: 'synapse',
    credentialLabel: 'TLS credential JSON',
    credentialPlaceholder: '{"ca_pem":"...","client_cert_pem":"...","client_key_pem":"..."}',
  },
  microsoft_sentinel: {
    originPlaceholder: 'https://<endpoint>.<region>.ingest.monitor.azure.com',
    targetLabel: 'DCR / stream',
    targetPlaceholder: 'dcr-0123456789abcdef0123456789abcdef/Custom-SynapseSIEM',
    credentialLabel: 'Entra client credential JSON',
    credentialPlaceholder: '{"tenant_id":"...","client_id":"...","client_secret":"..."}',
    targetHint: 'Use the DCR immutable ID and a Custom- stream declaration.',
  },
}

const conditions: Record<SIEMAckMode, string> = {
  hec_acceptance: 'Success requires Splunk HEC to accept the HTTP batch. HEC acceptance alone does not confirm indexing or searchability.',
  indexer_ack: 'Success requires Splunk indexer acknowledgement. A lost acknowledgement can cause a duplicate on replay.',
  bulk_item: 'Success requires Elasticsearch to accept each item. The cursor stops at the first failed item, including a conflict.',
  transport_write: 'Success requires a complete TLS frame write. Syslog has no application acknowledgement, so replay can duplicate records.',
  ingestion_acceptance: 'Success requires the Sentinel Logs Ingestion API to return HTTP 204. Search results may take longer to appear.',
}

function message(error: unknown) {
  if (error instanceof ApiError && error.status) return `${error.message} (HTTP ${error.status})`
  return error instanceof Error ? error.message : 'The request failed.'
}

export function SIEM() {
  const identity = useFetch(() => api.me())
  const canAdmin = isAdminRole(identity.data?.role)
  const canManage = canManageIntegrations(identity.data?.role)
  const list = useFetch(async () => {
    try {
      return await api.listSIEMSinks()
    } catch (error) {
      if (error instanceof ApiError && error.status === 403) return 'denied' as const
      throw error
    }
  }, { enabled: canManage })

  if (identity.loading) return <Spinner label="Loading permissions" />
  if (identity.error) return <LoadError error={identity.error} retry={identity.refetch} />
  if (!canManage) return (
    <EmptyState icon={Dataflow03} title="Administrator access required"
      hint="Only a tenant administrator or an integration administrator can see SIEM destinations and their status." />
  )
  if (list.data === 'denied') return <ErrorState message="Permission denied. This session cannot manage SIEM streams." />
  if (list.error) return <LoadError error={list.error} retry={list.refetch} />
  if (list.loading) return <Spinner label="Loading SIEM streams" />
  if (!list.data) return <EmptyState icon={Dataflow03} title="SIEM streams are not enabled" hint="This server has no SIEM sink API." />

  return <Streams initial={list.data} canAdmin={canAdmin} />
}

function Streams({ initial, canAdmin }: { initial: SIEMSink[]; canAdmin: boolean }) {
  const [sinks, setSinks] = useState(initial)
  const [adding, setAdding] = useState(false)
  const showForm = canAdmin && (adding || !sinks.length)
  return (
    <div className="min-w-0 space-y-4 [overflow-wrap:anywhere]">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-3xl">
          <h2 className="text-lg font-semibold text-primary">SIEM streams</h2>
          <p className="mt-1 text-sm text-secondary">
            Audit and incident records are exported at least once. Gaps stop delivery. Legacy audit history from before tenant chains is excluded.
          </p>
        </div>
        {canAdmin && !showForm && <Button onClick={() => setAdding(true)}>Add sink</Button>}
      </header>
      {!canAdmin && <p className="text-sm text-tertiary">Only tenant administrators can add a sink or change its host, secret or data class.</p>}
      {!sinks.length && <p className="text-sm text-tertiary">No SIEM destinations</p>}
      {showForm && <CreateSink
        onCancel={sinks.length ? () => setAdding(false) : undefined}
        onCreated={(sink) => { setAdding(false); setSinks((rows) => [sink, ...rows]) }}
      />}
      {sinks.length > 0 && (
        <>
          <p id="siem-test-hint" className="text-sm text-secondary">
            Test sends one synthetic Signal record, even when paused. It leaves the cursor unchanged. Test results last until you leave this page.
          </p>
          <ul className="space-y-3" aria-label="SIEM destinations">
            {sinks.map((sink) => <Destination key={sink.id} initial={sink} />)}
          </ul>
        </>
      )}
    </div>
  )
}

function LoadError({ error, retry }: { error: string; retry: () => void }) {
  return (
    <div className="space-y-2">
      <ErrorState message={error} />
      <Button variant="secondary" onClick={retry}>Retry</Button>
    </div>
  )
}

type TestResult = { at: Date; sink: SIEMSink } & ({ error: string } | { guarantee: string })

function Destination({ initial }: { initial: SIEMSink }) {
  const [sink, setSink] = useState(initial)
  const [statusRequest, setStatusRequest] = useState(0)
  const [pending, setPending] = useState<'test' | 'pause' | 'resume' | null>(null)
  const [changeError, setChangeError] = useState('')
  const [lastTest, setLastTest] = useState<TestResult>()
  const tested = lastTest && lastTest.sink.generation === sink.generation && lastTest.sink.secret_version === sink.secret_version
    && lastTest.sink.ack_mode === sink.ack_mode && lastTest.sink.target === sink.target ? lastTest : undefined
  const status = useFetch(async (signal) => {
    const next = await api.siemSinkStatus(sink.id)
    if (next.sink.id !== sink.id || next.sink.version < sink.version) throw new Error('Status is out of date. Refresh status to try again.')
    if (!signal.aborted) setSink((previous) => next.sink.version >= previous.version ? next.sink : previous)
    return next
  }, { enabled: statusRequest > 0, deps: [statusRequest] })
  const disabled = !!pending
  const state = sink.paused ? 'Paused' : sink.blocked_reason ? 'Blocked' : sink.enabled ? 'Enabled' : 'Disabled'
  const provider = SIEM_PROVIDER_OPTIONS.find((option) => option.value === sink.provider)?.label ?? sink.provider

  async function test() {
    setPending('test')
    setLastTest(undefined)
    try {
      const result = await api.testSIEMSink(sink.id)
      if (result.result !== 'accepted') throw new Error('The provider did not confirm the test record.')
      if (result.guarantee !== sink.ack_mode) throw new Error('Acknowledgement mode changed. Refresh status before testing again.')
      setLastTest({ sink, at: new Date(), guarantee: result.guarantee })
    } catch (error) {
      setLastTest({ sink, at: new Date(), error: message(error) })
    } finally {
      setPending(null)
    }
  }

  async function change(action: 'pause' | 'resume') {
    setPending(action)
    setChangeError('')
    try {
      const update = action === 'pause' ? api.pauseSIEMSink : api.resumeSIEMSink
      const next = await update(sink.id, sink.version)
      setSink((previous) => next.version >= previous.version ? next : previous)
      if (statusRequest) setStatusRequest((request) => request + 1)
    } catch (error) {
      setChangeError(error instanceof ApiError && error.status === 409
        ? 'This destination changed. Check its status before trying again.' : message(error))
    } finally {
      setPending(null)
    }
  }

  return (
    <li aria-label={sink.name}>
      <Card bodyClass="space-y-3 p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-semibold text-primary">{sink.name}</h3>
              <Pill className={sink.paused || sink.blocked_reason ? 'text-warning-primary' : undefined}>{state}</Pill>
            </div>
            <p className="mt-1 text-sm text-secondary">{provider} · {sink.origin} · {sink.target}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" disabled={disabled} loading={status.loading}
              onClick={() => { setChangeError(''); setStatusRequest((request) => request + 1) }}>
              {statusRequest ? 'Refresh status' : 'Status'}
            </Button>
            <Button variant="secondary" disabled={disabled} loading={pending === 'test'} aria-describedby="siem-test-hint" onClick={test}>Test</Button>
            {!sink.paused && <Button variant="secondary" disabled={disabled} loading={pending === 'pause'} onClick={() => change('pause')}>Pause</Button>}
            {(sink.paused || sink.blocked_reason) && <Button disabled={disabled} loading={pending === 'resume'} onClick={() => change('resume')}>Resume</Button>}
          </div>
        </div>
        {sink.blocked_reason && <p className="text-sm text-error-primary">{sink.blocked_reason}</p>}
        {changeError && <ErrorState message={changeError} />}
        <p className="text-sm text-secondary">{conditions[sink.ack_mode] ?? 'Acknowledgement condition unavailable.'}</p>
        {tested ? (
          <p role={'error' in tested ? 'alert' : 'status'} className={'error' in tested ? 'text-sm text-error-primary' : 'text-sm text-success-primary'}>
            {'error' in tested ? 'Test failed' : 'Test passed'} · <time dateTime={tested.at.toISOString()}>{tested.at.toLocaleString()}</time>
            {' · '}{'error' in tested ? tested.error : tested.guarantee.replaceAll('_', ' ')}
          </p>
        ) : (
          <p className="text-sm text-tertiary">{pending === 'test' ? 'Testing connection…' : lastTest ? 'Settings changed. Test this destination again.' : 'No test run on this page.'}</p>
        )}
        {statusRequest > 0 && (status.loading ? <Spinner label="Loading stream status" /> : status.error ? <ErrorState message={status.error} />
          : status.data && status.data.sink.version === sink.version && <StatusPanel status={status.data} />)}
      </Card>
    </li>
  )
}

function CreateSink({ onCreated, onCancel }: { onCreated: (sink: SIEMSink) => void; onCancel?: () => void }) {
  const [name, setName] = useState('')
  const [provider, setProvider] = useState<SIEMProvider>('splunk_hec')
  const [origin, setOrigin] = useState('')
  const [target, setTarget] = useState('')
  const [secret, setSecret] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const fields = SIEM_PROVIDER_FIELDS[provider]

  function changeProvider(value: string) {
    setProvider(value as SIEMProvider)
    setOrigin('')
    setTarget('')
    setSecret('')
    setError(null)
  }

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (saving) return
    setSaving(true)
    setError(null)
    setSecret('')
    try {
      const sink = await api.createSIEMSink({ name, provider, origin, target, data_class: 'signal', secret })
      onCreated(sink)
    } catch (caught) {
      setError(message(caught))
    } finally {
      setSaving(false)
    }
  }
  return (
    <Card title="New destination" className="max-w-5xl" bodyClass="p-4 sm:p-6">
      <form className="@container" onSubmit={submit}>
        <fieldset disabled={saving} className="grid min-w-0 gap-4 @xl:grid-cols-2">
          <Field label="Name" htmlFor="siem-name">
            <Input id="siem-name" autoFocus={!!onCancel} maxLength={80} value={name} onChange={(event) => setName(event.target.value)} required />
          </Field>
          <Field label="Provider" htmlFor="siem-provider">
            <Select
              id="siem-provider"
              ariaLabel="Provider"
              value={provider}
              disabled={saving}
              onValueChange={changeProvider}
              options={SIEM_PROVIDER_OPTIONS}
            />
          </Field>
          <Field label={fields.originLabel ?? 'HTTPS origin'} htmlFor="siem-origin">
            <Input
              id="siem-origin"
              type="url"
              value={origin}
              onChange={(event) => setOrigin(event.target.value)}
              placeholder={fields.originPlaceholder}
              required
            />
          </Field>
          <Field label={fields.targetLabel} htmlFor="siem-target">
            <Input
              id="siem-target"
              aria-describedby={fields.targetHint ? 'siem-target-hint' : undefined}
              value={target}
              onChange={(event) => setTarget(event.target.value)}
              placeholder={fields.targetPlaceholder}
              required={provider === 'elasticsearch' || provider === 'microsoft_sentinel'}
            />
            {fields.targetHint ? <p id="siem-target-hint" className="mt-1 text-xs text-tertiary">{fields.targetHint}</p> : null}
          </Field>
          <Field label={fields.credentialLabel} htmlFor="siem-secret">
            <Input
              id="siem-secret"
              type="password"
              value={secret}
              onChange={(event) => setSecret(event.target.value)}
              placeholder={fields.credentialPlaceholder}
              autoComplete="new-password"
              required
            />
          </Field>
          <div className="space-y-1 self-center text-sm text-secondary">
            <p className="font-semibold text-primary">Data class · Signal</p>
            <p>Summary and Detail require an engagement policy and are not currently available.</p>
          </div>
        </fieldset>
        {error && <ErrorState className="mt-4" message={error} />}
        <div className="mt-4 flex flex-wrap justify-end gap-2 border-t border-secondary pt-4">
          {onCancel && <Button variant="ghost" disabled={saving} type="button" onClick={onCancel}>Cancel</Button>}
          <Button type="submit" loading={saving}>Add sink</Button>
        </div>
      </form>
    </Card>
  )
}

function StatusPanel({ status }: { status: SIEMStatus }) {
  const partitions = status.partitions ?? []
  const notes = new Set(partitions.map((item) => item.coverage_note).filter(Boolean))
  return (
    <section className="space-y-2 border-t border-secondary pt-3 text-sm">
      <h4 className="font-semibold text-primary">Status for {status.sink.name}</h4>
      {!partitions.length && <p className="text-tertiary">No source status reported.</p>}
      {partitions.map((partition) => (
        <div key={partition.source} className="grid gap-x-4 gap-y-1 text-secondary sm:grid-cols-2 lg:grid-cols-4">
          <span className="font-medium text-primary capitalize">{partition.source.replaceAll('_', ' ')}</span>
          <span>{partition.caught_up ? 'Caught up' : `${partition.lag_records} record${partition.lag_records === 1 ? '' : 's'} behind`}</span>
          <span>Backlog age {Math.floor(partition.backlog_age_seconds)} s</span>
          <span>Cursor <code>{partition.cursor || '—'}</code></span>
          {partition.blocked && partition.blocked !== status.sink.blocked_reason && (
            <span className="col-span-full text-error-primary">{partition.blocked}</span>
          )}
        </div>
      ))}
      {[...notes].map((note) => <p key={note} className="text-xs text-tertiary">{note}</p>)}
    </section>
  )
}

export default SIEM
