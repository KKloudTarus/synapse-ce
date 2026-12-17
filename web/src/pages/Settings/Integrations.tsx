import { Link01, Plus, RefreshCw01 } from '@untitledui/icons'
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { Button, Card, EmptyState, ErrorState, Field, Input, Pill, Select, Spinner, cn } from '../../components/ui'
import { api } from '../../lib/api'
import { capabilityActionBlocked, capabilityHint, loadCapabilities, resetCapabilityCache } from '../../lib/capabilities'
import { useFetch } from '../../hooks'
import { canManageIntegrations, isAdminRole } from '../../lib/roles'
import { hasCurrentSuccessfulTest, testHistoryIncomplete } from './integrationHealth'
import type {
  Integration,
  IntegrationBinding,
  IntegrationExternalRun,
  IntegrationFieldDescriptor,
  IntegrationInput,
  IntegrationOperation,
  IntegrationOperationType,
  IntegrationProviderDescriptor,
  Project,
} from '../../lib/types'

const TERMINAL_STATES = new Set(['succeeded', 'partial', 'failed', 'cancelled'])
const endpointExamples: Record<string, string> = {
  'github-issues': 'https://github.com', 'gitlab-issues': 'https://gitlab.com',
  'azure-boards': 'https://dev.azure.com/organization/project', servicenow: 'https://instance.service-now.com',
  linear: 'https://api.linear.app/graphql',
  sharepoint: 'https://tenant.sharepoint.com/sites/security', onedrive: 'https://tenant-my.sharepoint.com/personal/service_account',
  'google-drive': 'https://www.googleapis.com', bitbucket: 'https://bitbucket.org',
  notion: 'https://api.notion.com',
  's3-compatible': 'https://s3.eu-west-1.amazonaws.com',
}


export function Integrations() {
  const [providers, setProviders] = useState<IntegrationProviderDescriptor[]>([])
  const [integrations, setIntegrations] = useState<Integration[]>([])
  const [projects, setProjects] = useState<Project[]>([])
  const [selectedId, setSelectedId] = useState('')
  const [operations, setOperations] = useState<IntegrationOperation[]>([])
  const [bindings, setBindings] = useState<IntegrationBinding[]>([])
  const [runs, setRuns] = useState<IntegrationExternalRun[]>([])
  const [loading, setLoading] = useState(true)
  const [detail, setDetail] = useState<{ id: string; error?: string }>()
  const [creating, setCreating] = useState(false)
  const [editVersion, setEditVersion] = useState<number>()
  const [credentialVersion, setCredentialVersion] = useState<number>()
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const selectedIdRef = useRef(selectedId)
  const detailGeneration = useRef(0)
  selectedIdRef.current = selectedId
  // Operating an integration needs manage_integrations; creating one, changing its endpoint and
  // replacing its credential need administer (#1358). The server enforces both.
  const { data: me } = useFetch(() => api.me(), { deps: [] })
  const canAdmin = isAdminRole(me?.role)
  const canManage = canManageIntegrations(me?.role)
  const showCreateForm = creating && canAdmin

  const selected = integrations.find((item) => item.id === selectedId) ?? null
  const provider = providers.find((item) => item.provider === selected?.provider) ?? null
  const { data: capabilities, loading: checking, refetch } = useFetch(loadCapabilities)
  const detailReady = detail?.id === selectedId && detail.error === undefined
  const documentation = provider?.capabilities.includes('documents')
  const testBlocked = documentation
    ? checking ? 'Checking documentation readiness…' : capabilityActionBlocked(capabilities, 'docpublish')
    : null
  const publication = documentation && capabilities?.get('docpublish')
  const testHint = testBlocked ?? (publication && publication.readiness ? capabilityHint(publication) : undefined)

  const loadOverview = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [providerItems, integrationItems, projectItems] = await Promise.all([
        api.listIntegrationProviders(),
        api.listIntegrations(),
        api.listProjects(),
      ])
      setProviders(providerItems)
      setIntegrations(integrationItems)
      setProjects(projectItems)
      setSelectedId((current) => integrationItems.some((item) => item.id === current) ? current : (integrationItems[0]?.id ?? ''))
      if (integrationItems.length === 0) setCreating(true)
    } catch (caught) {
      setError(message(caught))
    } finally {
      setLoading(false)
    }
  }, [])

  const loadDetail = useCallback(async (integrationId: string, mode: 'select' | 'quiet' | 'retry' = 'select') => {
    if (!integrationId || selectedIdRef.current !== integrationId) return
    const generation = ++detailGeneration.current
    if (mode !== 'quiet') setDetail(undefined)
    try {
      const [item, operationItems, bindingItems, runItems, projectItems] = await Promise.all([
        api.getIntegration(integrationId),
        api.listIntegrationOperations(integrationId),
        api.listIntegrationBindings(integrationId),
        api.listIntegrationExternalRuns(integrationId),
        mode === 'retry' ? api.listProjects() : undefined,
      ])
      if (generation !== detailGeneration.current || selectedIdRef.current !== integrationId) return
      setIntegrations((current) => current.map((entry) => entry.id === item.id ? item : entry))
      setOperations(operationItems)
      setBindings(bindingItems)
      setRuns(runItems)
      if (projectItems) setProjects(projectItems)
      setDetail({ id: integrationId })
    } catch (caught) {
      if (generation !== detailGeneration.current || selectedIdRef.current !== integrationId) return
      setDetail({ id: integrationId, error: message(caught) })
    }
  }, [])

  useEffect(() => { void loadOverview() }, [loadOverview])
  useEffect(() => {
    setOperations([])
    setBindings([])
    setRuns([])
    setEditVersion(undefined)
    setCredentialVersion(undefined)
    void loadDetail(selectedId)
  }, [loadDetail, selectedId])

  const activeOperation = operations.find((operation) => operation.integrationId === selectedId && !TERMINAL_STATES.has(operation.state))
  const activeOperationId = activeOperation?.id
  useEffect(() => {
    if (!activeOperationId || !selectedId) return
    let live = true
    const isCurrent = () => live && selectedIdRef.current === selectedId
    const poll = async () => {
      try {
        const current = await api.getIntegrationOperation(activeOperationId)
        if (!isCurrent()) return
        setOperations((items) => items.map((item) => item.id === current.id ? current : item))
        if (TERMINAL_STATES.has(current.state)) {
          void loadDetail(selectedId, 'quiet')
          setNotice(`${operationLabel(current.type)} ${current.state}.`)
        } else {
          timer = window.setTimeout(poll, 1000)
        }
      } catch (caught) {
        if (isCurrent()) setError(message(caught))
      }
    }
    let timer = window.setTimeout(poll, 1000)

    return () => {
      live = false
      window.clearTimeout(timer)
    }
  }, [activeOperationId, loadDetail, selectedId])

  async function operate(key: string, action: () => Promise<void>, success: string) {
    setBusy(key)
    setError('')
    setNotice('')
    try {
      await action()
      setNotice(success)
    } catch (caught) {
      setError(message(caught))
    } finally {
      setBusy('')
    }
  }

  async function saveCreated(input: IntegrationInput, secrets: Record<string, string>) {
    await operate('create', async () => {
      const item = await api.createIntegration(input)
      setIntegrations((current) => [...current, item])
      setSelectedId(item.id)
      setCreating(false)
      if (Object.values(secrets).some(Boolean)) await api.setIntegrationCredential(item, secrets)
      await loadOverview()
    }, 'Integration created.')
  }

  async function saveUpdated(input: IntegrationInput) {
    if (!selected) return
    await operate('update', async () => {
      const item = await api.updateIntegration(selected, input)
      setIntegrations((current) => current.map((entry) => entry.id === item.id ? item : entry))
      setEditVersion(undefined)
    }, 'Integration configuration updated.')
  }

  async function runOperation(type: IntegrationOperationType) {
    if (!selected || (type === 'test' && testBlocked)) return
    await operate(`operation:${type}`, async () => {
      const operation = await api.startIntegrationOperation(selected.id, type)
      setOperations((current) => [operation, ...current.filter((item) => item.id !== operation.id)])
    }, `${operationLabel(type)} queued.`)
  }

  async function toggleEnabled() {
    if (!selected) return
    await operate('toggle', async () => {
      const item = await api.setIntegrationEnabled(selected, !selected.enabled)
      setIntegrations((current) => current.map((entry) => entry.id === item.id ? item : entry))
    }, `${selected.name} ${selected.enabled ? 'disabled' : 'enabled'}.`)
  }

  async function archiveSelected() {
    if (!selected || !window.confirm(`Archive ${selected.name}? Historical operations and runs remain available.`)) return
    await operate('archive', async () => {
      await api.archiveIntegration(selected)
      const remaining = integrations.filter((item) => item.id !== selected.id)
      setIntegrations(remaining)
      setSelectedId(remaining[0]?.id ?? '')
      if (remaining.length === 0) setCreating(true)
    }, `${selected.name} archived.`)
  }

  async function saveCredential(secrets: Record<string, string>) {
    if (!selected) return
    await operate('credential', async () => {
      await api.setIntegrationCredential(selected, secrets)
      setCredentialVersion(undefined)
      await loadDetail(selected.id, 'quiet')
    }, 'Credentials saved and cleared from the form.')
  }

  async function deleteCredential() {
    if (!selected || !window.confirm(`Delete credentials for ${selected.name}?`)) return
    await operate('delete-credential', async () => {
      await api.deleteIntegrationCredential(selected)
      await loadDetail(selected.id, 'quiet')
    }, 'Credentials deleted.')
  }

  if (loading) return <Spinner label="Loading integrations…" />
  if (error && providers.length === 0) return <ErrorState message={error} />

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <Link to="/settings/integrations" className="text-sm font-semibold text-brand-secondary hover:underline">← All integrations</Link>
          <h2 className="text-lg font-semibold text-primary">External integrations</h2>
          <p className="mt-1 text-sm text-tertiary">Connect external systems for ticketing, documentation, repository events, and Project analyses.</p>
        </div>
        {canAdmin && <Button onClick={() => setCreating(true)}><Plus className="size-4" />Add integration</Button>}
      </div>

      {error && <ErrorState message={error} />}
      {notice && <div role="status" className="rounded-lg border border-secondary bg-secondary px-4 py-3 text-sm text-primary">{notice}</div>}

      {showCreateForm && (
        <IntegrationForm
          providers={providers}
          loading={busy === 'create'}
          onCancel={() => setCreating(false)}
          onSubmit={saveCreated}
        />
      )}

      {integrations.length === 0 && !showCreateForm ? (
        <EmptyState icon={Link01} title="No integrations configured" hint={canAdmin ? 'Add a provider connection to receive webhooks or discover external pipelines.' : 'A tenant administrator can add a provider connection.'} action={canAdmin ? <Button onClick={() => setCreating(true)}>Add integration</Button> : undefined} />
      ) : integrations.length > 0 && (
        <div className="grid gap-5 xl:grid-cols-[280px_minmax(0,1fr)]">
          <Card title="Connections" bodyClass="p-2">
            <div className="space-y-1" role="list">
              {integrations.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedId(item.id)}
                  aria-pressed={item.id === selectedId}
                  className={cn(
                    'w-full rounded-lg px-3 py-3 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand',
                    item.id === selectedId ? 'bg-brand-primary text-brand-secondary' : 'hover:bg-secondary',
                  )}
                >
                  <span className="flex items-center justify-between gap-2">
                    <span className="truncate text-sm font-semibold">{item.name}</span>
                    <StatusPill value={item.enabled ? 'enabled' : 'disabled'} />
                  </span>
                  <span className="mt-1 block truncate text-xs text-tertiary">{item.provider} · {item.endpoint}</span>
                </button>
              ))}
            </div>
          </Card>

          {!selected || !provider ? <Spinner label="Loading integration details…" /> : (
            <div key={selected.id} className="min-w-0 space-y-5">
              {detail?.id !== selected.id ? <Spinner label="Loading integration details…" /> : detail.error !== undefined && (
                <div className="space-y-3">
                  <ErrorState message={`Connection details and operation history are unavailable. ${detail.error}`} />
                  <Button variant="secondary" onClick={() => void loadDetail(selected.id, 'retry')}>Retry</Button>
                </div>
              )}
              <IntegrationOverview
                detailReady={detailReady}
                integration={selected}
                provider={provider}
                operations={operations}
                activeOperation={activeOperation}
                busy={busy}
                editVersion={canAdmin ? editVersion : undefined}
                credentialVersion={canAdmin ? credentialVersion : undefined}
                canAdmin={canAdmin}
                canManage={canManage}
                onEdit={() => setEditVersion(selected.version)}
                onCancelEdit={() => setEditVersion(undefined)}
                onUpdate={saveUpdated}
                onCredentialOpen={() => setCredentialVersion(selected.version)}
                onCredentialClose={() => setCredentialVersion(undefined)}
                onCredentialSave={saveCredential}
                onCredentialDelete={deleteCredential}
                testBlocked={!!testBlocked}
                testHint={testHint}
                onRetry={documentation && !checking && capabilities === undefined ? () => { resetCapabilityCache(); refetch() } : undefined}
                onOperation={runOperation}
                onToggle={toggleEnabled}
                onArchive={archiveSelected}
              />
              <BindingsCard detailReady={detailReady} canManage={canManage} integration={selected} provider={provider} projects={projects} operations={operations} bindings={bindings} busy={busy} operate={operate} onReload={() => loadDetail(selected.id, 'quiet')} />
              {detailReady && <>
                {selected.provider === 'bitbucket' && <BitbucketWebhookCard key={selected.id} canAdmin={canAdmin} integration={selected} bound={bindings.length === 1} />}
                <RunsCard runs={runs} />
                <OperationsCard canManage={canManage} operations={operations} activeOperation={activeOperation} busy={busy} operate={operate} />
              </>}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

function IntegrationOverview({ detailReady, integration, provider, operations, activeOperation, busy, editVersion, credentialVersion, canAdmin, canManage, onEdit, onCancelEdit, onUpdate, onCredentialOpen, onCredentialClose, onCredentialSave, onCredentialDelete, testBlocked, testHint, onRetry, onOperation, onToggle, onArchive }: {
  detailReady: boolean
  integration: Integration
  provider: IntegrationProviderDescriptor
  operations: IntegrationOperation[]
  activeOperation?: IntegrationOperation
  busy: string
  editVersion?: number
  credentialVersion?: number
  canAdmin: boolean
  canManage: boolean
  onEdit: () => void
  onCancelEdit: () => void
  onUpdate: (input: IntegrationInput) => Promise<void>
  onCredentialOpen: () => void
  onCredentialClose: () => void
  onCredentialSave: (secrets: Record<string, string>) => Promise<void>
  onCredentialDelete: () => Promise<void>
  testBlocked: boolean
  testHint?: string
  onRetry?: () => void
  onOperation: (type: IntegrationOperationType) => Promise<void>
  onToggle: () => Promise<void>
  onArchive: () => Promise<void>
}) {
  const editing = editVersion !== undefined
  const credentialOpen = credentialVersion !== undefined
  if (!detailReady && !editing && !credentialOpen) return null
  const connectionChanged = (editing && editVersion !== integration.version) || (credentialOpen && credentialVersion !== integration.version)
  const latest = operations[0]
  const supportsTest = provider.capabilities.includes('test_connection')
  const supportsDiscover = provider.capabilities.includes('discover_pipelines')
  const supportsPoll = provider.capabilities.includes('read_runs')
  const requiresCredential = provider.secretFields.length > 0
  const changingCredentials = busy === 'credential' || busy === 'delete-credential'
  const successfulTest = operations.find((operation) => operation.type === 'test' && operation.state === 'succeeded')
  const successfulPoll = operations.find((operation) => operation.type === 'poll' && operation.state === 'succeeded')
  const staleAfter = Math.max(integration.pollIntervalSeconds * 2, 600) * 1000
  const stale = supportsPoll && integration.enabled && (!successfulPoll || Date.now() - Date.parse(successfulPoll.finishedAt ?? successfulPoll.updatedAt) > staleAfter)
  const documentation = provider.capabilities.includes('documents')
  const tested = documentation ? hasCurrentSuccessfulTest(integration, operations) : !!successfulTest
  const incomplete = documentation && !tested && testHistoryIncomplete(operations)
  const enableReady = (!requiresCredential || integration.credentialConfigured) && (!supportsTest || tested)
  const health = activeOperation ? activeOperation.state : latest?.state === 'failed' ? 'error' : stale ? 'stale'
    : !integration.enabled ? 'disabled' : incomplete ? 'test unconfirmed' : documentation && !tested ? 'untested' : 'healthy'

  return (
    <Card
      title={<span className="flex flex-wrap items-center gap-2">{integration.name}<Pill>{provider.name}</Pill>{detailReady && <StatusPill value={health} />}</span>}
      actions={detailReady && <span className="text-xs text-tertiary">v{integration.version}</span>}
    >
      {detailReady && connectionChanged && <ErrorState message="The connection changed while you were editing. Cancel and reopen the affected form to use the latest settings." />}
      {editing ? (
        <IntegrationForm providers={[provider]} integration={integration} loading={busy === 'update'} onCancel={onCancelEdit} onSubmit={detailReady && editVersion === integration.version ? onUpdate : undefined} />
      ) : detailReady && (
        <div className="space-y-5">
          <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-4">
            <Stat label="Endpoint" value={integration.endpoint} />
            <Stat label="Credentials" value={requiresCredential ? (integration.credentialConfigured ? 'Configured' : 'Missing') : 'Not required'} />
            <Stat label="Last successful test" value={!supportsTest ? 'Not applicable'
              : incomplete && !successfulTest ? 'None in recent history' : formatDate(successfulTest?.finishedAt)} />
            <Stat label="Last successful poll" value={supportsPoll ? formatDate(successfulPoll?.finishedAt) : 'Not applicable'} />
          </dl>
          {latest?.errors[0] && <ErrorState message={latest.errors[0]} />}
          {testHint && <p id="connection-readiness" className="break-words text-sm text-tertiary">{testHint}</p>}
          {onRetry && <Button variant="secondary" onClick={onRetry}>Refresh</Button>}
          <div className="flex flex-wrap gap-2">
            {canAdmin && <Button variant="secondary" onClick={onEdit}>Edit configuration</Button>}
            {canAdmin && requiresCredential && <Button variant="secondary" disabled={credentialOpen} onClick={onCredentialOpen}>{integration.credentialConfigured ? 'Replace credentials' : 'Add credentials'}</Button>}
            {canAdmin && requiresCredential && integration.credentialConfigured && <Button variant="ghost" loading={busy === 'delete-credential'} onClick={onCredentialDelete}>Delete credentials</Button>}
            {canManage && <>
            {supportsTest && <Button variant="secondary" aria-describedby={testHint ? 'connection-readiness' : undefined} disabled={changingCredentials || testBlocked || !!activeOperation || (requiresCredential && !integration.credentialConfigured)} loading={busy === 'operation:test'} onClick={() => onOperation('test')}>Test connection</Button>}
            {supportsDiscover && <Button variant="secondary" disabled={!!activeOperation || (requiresCredential && !integration.credentialConfigured)} loading={busy === 'operation:discover'} onClick={() => onOperation('discover')}>Discover</Button>}
            {supportsPoll && <Button variant="secondary" disabled={!!activeOperation || !integration.enabled} loading={busy === 'operation:poll'} onClick={() => onOperation('poll')}>Poll now</Button>}
            <Button disabled={changingCredentials || !!activeOperation || (!integration.enabled && !enableReady)} loading={busy === 'toggle'} onClick={onToggle}>{integration.enabled ? 'Disable' : 'Enable'}</Button>
            <Button variant="ghost" loading={busy === 'archive'} onClick={onArchive}>Archive</Button>
            </>}
          </div>
        </div>
      )}
      {credentialOpen && (
        <div className="mt-5 border-t border-secondary pt-5">
          <CredentialForm fields={provider.secretFields} loading={busy === 'credential'} onCancel={onCredentialClose} onSubmit={detailReady && credentialVersion === integration.version ? onCredentialSave : undefined} />
        </div>
      )}
    </Card>
  )
}

function IntegrationForm({ providers, integration, loading, onCancel, onSubmit }: {
  providers: IntegrationProviderDescriptor[]
  integration?: Integration
  loading: boolean
  onCancel: () => void
  onSubmit?: (input: IntegrationInput, secrets: Record<string, string>) => Promise<void>
}) {
  const [providerSlug, setProviderSlug] = useState(integration?.provider ?? providers[0]?.provider ?? '')
  const descriptor = providers.find((item) => item.provider === providerSlug) ?? providers[0]
  const supportsPoll = descriptor?.capabilities.includes('read_runs') ?? false
  const inboundOnly = descriptor?.capabilities.length === 0
  const [name, setName] = useState(integration?.name ?? '')
  const [endpoint, setEndpoint] = useState(integration?.endpoint ?? '')
  const [pollInterval, setPollInterval] = useState(String(integration?.pollIntervalSeconds ?? 300))
  const [allowPrivate, setAllowPrivate] = useState(integration?.allowPrivateNetwork ?? false)
  const [config, setConfig] = useState<Record<string, unknown>>(integration?.config ?? {})
  const [secrets, setSecrets] = useState<Record<string, string>>({})
  const [formError, setFormError] = useState('')

  useEffect(() => {
    if (!integration) {
      setConfig({})
      setSecrets({})
    }
  }, [integration, providerSlug])

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!onSubmit) return
    setFormError('')
    if (!descriptor || !name.trim() || !endpoint.trim()) return setFormError('Provider, name, and HTTPS endpoint are required.')
    const seconds = supportsPoll ? Number(pollInterval) : (integration?.pollIntervalSeconds ?? 300)
    if (supportsPoll && (!Number.isInteger(seconds) || seconds < 30 || seconds > 86400)) return setFormError('Poll interval must be between 30 and 86400 seconds.')
    const missingSecret = !integration && descriptor.secretFields.some((field) => field.required && !secrets[field.name]?.trim())
    if (missingSecret) return setFormError('Complete all required credential fields.')
    await onSubmit({ provider: descriptor.provider, name: name.trim(), endpoint: endpoint.trim(), config, allowPrivateNetwork: allowPrivate, pollIntervalSeconds: seconds }, secrets)
    setSecrets({})
  }

  return (
    <Card title={integration ? `Edit ${integration.name}` : 'Add integration'} className={integration ? 'border-0 shadow-none' : undefined} bodyClass={integration ? 'p-0' : undefined}>
      <form className="space-y-4" onSubmit={submit}>
        {formError && <ErrorState message={formError} />}
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Provider" htmlFor="integration-provider">
            <Select id="integration-provider" value={descriptor?.provider ?? ''} disabled={!!integration} onValueChange={setProviderSlug} options={providers.map((item) => ({ value: item.provider, label: item.name }))} />
          </Field>
          <Field label="Display name" htmlFor="integration-name"><Input id="integration-name" value={name} onChange={(event) => setName(event.target.value)} maxLength={120} required /></Field>
          <Field label="HTTPS endpoint" hint={`Example: ${endpointExamples[descriptor?.provider ?? ''] ?? 'https://jenkins.example.com'}`} htmlFor="integration-endpoint"><Input id="integration-endpoint" type="url" value={endpoint} onChange={(event) => setEndpoint(event.target.value)} placeholder={endpointExamples[descriptor?.provider ?? ''] ?? 'https://jenkins.example.com'} required /></Field>
          {supportsPoll && <Field label="Poll interval (seconds)" htmlFor="integration-poll"><Input id="integration-poll" type="number" min={30} max={86400} value={pollInterval} onChange={(event) => setPollInterval(event.target.value)} required /></Field>}
          {descriptor?.configFields.map((field) => <DynamicField key={field.name} field={field} value={config[field.name]} onChange={(value) => setConfig((current) => ({ ...current, [field.name]: value }))} />)}
        </div>
        {!inboundOnly && <label className="flex items-start gap-3 rounded-lg border border-secondary p-3 text-sm text-secondary">
          <input type="checkbox" className="mt-0.5 size-4 accent-brand" checked={allowPrivate} onChange={(event) => setAllowPrivate(event.target.checked)} />
          <span><strong className="block text-primary">Allow private network</strong>Only enable for explicitly approved self-hosted endpoints; public-network protections remain enforced per request.</span>
        </label>}
        {!integration && descriptor?.secretFields.length > 0 && (
          <div className="grid gap-4 border-t border-secondary pt-4 md:grid-cols-2">
            {descriptor.secretFields.map((field) => <DynamicField key={field.name} field={field} value={secrets[field.name]} onChange={(value) => setSecrets((current) => ({ ...current, [field.name]: String(value) }))} />)}
          </div>
        )}
        <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={onCancel}>Cancel</Button><Button type="submit" disabled={!onSubmit} loading={loading}>{integration ? 'Save changes' : 'Create integration'}</Button></div>
      </form>
    </Card>
  )
}

function CredentialForm({ fields, loading, onCancel, onSubmit }: { fields: IntegrationFieldDescriptor[]; loading: boolean; onCancel: () => void; onSubmit?: (values: Record<string, string>) => Promise<void> }) {
  const [values, setValues] = useState<Record<string, string>>({})
  const [formError, setFormError] = useState('')
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (!onSubmit) return
    if (fields.some((field) => field.required && !values[field.name]?.trim())) return setFormError('Complete all required credential fields.')
    await onSubmit(values)
    setValues({})
  }
  return (
    <form className="space-y-4" onSubmit={submit}>
      <div><h3 className="text-sm font-semibold text-primary">Write-only credentials</h3><p className="mt-1 text-xs text-tertiary">Saved values are encrypted and never loaded back into this form.</p></div>
      {formError && <ErrorState message={formError} />}
      <div className="grid gap-4 md:grid-cols-2">{fields.map((field) => <DynamicField key={field.name} field={field} value={values[field.name]} onChange={(value) => setValues((current) => ({ ...current, [field.name]: String(value) }))} />)}</div>
      <div className="flex justify-end gap-2"><Button type="button" variant="ghost" onClick={onCancel}>Cancel</Button><Button type="submit" disabled={!onSubmit} loading={loading}>Save credentials</Button></div>
    </form>
  )
}

function DynamicField({ field, value, onChange }: { field: IntegrationFieldDescriptor; value: unknown; onChange: (value: unknown) => void }) {
  if (field.kind === 'boolean') {
    return <label className="flex items-center gap-2 text-sm text-secondary"><input type="checkbox" className="size-4 accent-brand" checked={value === true} onChange={(event) => onChange(event.target.checked)} />{field.label}</label>
  }
  return <Field label={field.label} hint={field.description} htmlFor={`integration-field-${field.name}`}><Input id={`integration-field-${field.name}`} type={field.kind === 'password' ? 'password' : 'text'} autoComplete={field.kind === 'password' ? 'new-password' : 'off'} value={typeof value === 'string' ? value : ''} onChange={(event) => onChange(event.target.value)} required={field.required} /></Field>
}

function BindingsCard({ detailReady, canManage, integration, provider, projects, operations, bindings, busy, operate, onReload }: { detailReady: boolean; canManage: boolean; integration: Integration; provider: IntegrationProviderDescriptor; projects: Project[]; operations: IntegrationOperation[]; bindings: IntegrationBinding[]; busy: string; operate: (key: string, action: () => Promise<void>, success: string) => Promise<void>; onReload: () => Promise<void> }) {
  const supportsDiscover = provider.capabilities.includes('discover_pipelines')
  const bindableProjects = !supportsDiscover ? projects.filter((item) => item.sourceBinding.kind === 'git') : projects
  const pipelines = useMemo(() => operations.find((operation) => operation.type === 'discover' && operation.state === 'succeeded')?.pipelines ?? [], [operations])
  const available = pipelines.filter((pipeline) => !bindings.some((binding) => binding.externalKey === pipeline.externalKey))
  const [pipelineKey, setPipelineKey] = useState('')
  const [projectId, setProjectId] = useState('')
  if (!detailReady) return null
  const projectNames = new Map(projects.map((project) => [project.id, project.name]))
  const selectedPipeline = available.find((pipeline) => pipeline.externalKey === pipelineKey)
  const selectedProject = bindableProjects.find((project) => project.id === projectId)

  async function bind() {
    if (!selectedProject) return
    if (supportsDiscover) {
      if (!selectedPipeline) return
      await operate('bind', async () => {
        await api.createIntegrationBinding(integration.id, projectId, selectedPipeline.externalKey, selectedPipeline.fullName || selectedPipeline.name)
        setPipelineKey('')
        setProjectId('')
        await onReload()
      }, 'Pipeline bound to Project.')
      return
    }
    if (bindings.length > 0) return
    await operate('bind', async () => {
      await api.createIntegrationBinding(integration.id, projectId, `/inbound/${projectId}`, selectedProject.name)
      setProjectId('')
      await onReload()
    }, 'Inbound integration bound to Project.')
  }

  return (
    <Card title="Project bindings" actions={<Pill>{bindings.length}</Pill>}>
      <div className="space-y-4">
        {!canManage ? null : supportsDiscover ? (
          pipelines.length === 0 ? <p className="text-sm text-tertiary">Run discovery to select a pipeline.</p> : (
            <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]">
              <Select value={selectedPipeline?.externalKey ?? ''} onValueChange={setPipelineKey} ariaLabel="Discovered pipeline" placeholder="Select pipeline" options={available.map((pipeline) => ({ value: pipeline.externalKey, label: `${pipeline.fullName || pipeline.name} (${pipeline.kind})` }))} />
              <Select value={selectedProject?.id ?? ''} onValueChange={setProjectId} ariaLabel="Synapse Project" placeholder="Select Project" options={projects.map((project) => ({ value: project.id, label: project.name }))} />
              <Button disabled={!selectedPipeline || !selectedProject} loading={busy === 'bind'} onClick={bind}>Bind</Button>
            </div>
          )
        ) : bindings.length > 0 ? (
          <p className="text-sm text-tertiary">This inbound integration is already bound to a Project. Remove the binding before choosing another Project.</p>
        ) : (
          <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_auto]">
            <Select value={selectedProject?.id ?? ''} onValueChange={setProjectId} ariaLabel="Synapse Project" placeholder="Select Project" options={bindableProjects.map((project) => ({ value: project.id, label: project.name }))} />
            <Button disabled={!selectedProject} loading={busy === 'bind'} onClick={bind}>Bind Project</Button>
          </div>
        )}
        {bindings.length === 0 ? <p className="text-sm text-tertiary">{supportsDiscover ? 'No pipelines are bound yet.' : 'No Projects are bound yet.'}</p> : (
          <div className="divide-y divide-secondary rounded-lg border border-secondary">
            {bindings.map((binding) => (
              <div key={binding.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm">
                <div className="min-w-0"><p className="truncate font-medium text-primary">{binding.externalName}</p><p className="truncate text-xs text-tertiary">{projectNames.get(binding.projectId) ?? binding.projectId} · {binding.externalKey}</p></div>
                {canManage && <Button variant="ghost" loading={busy === `unbind:${binding.id}`} onClick={() => operate(`unbind:${binding.id}`, async () => { await api.deleteIntegrationBinding(integration.id, binding.id); await onReload() }, 'Binding removed.')}>Remove</Button>}
              </div>
            ))}
          </div>
        )}
      </div>
    </Card>
  )
}

function RunsCard({ runs }: { runs: IntegrationExternalRun[] }) {
  return (
    <Card title="Recent external runs" actions={<Pill>{runs.length}</Pill>} bodyClass="p-0">
      {runs.length === 0 ? <p className="p-6 text-sm text-tertiary">No external runs materialized yet.</p> : (
        <div data-integration-runs className="overflow-x-auto"><table className="w-full min-w-[720px] text-left text-sm"><thead className="border-b border-secondary bg-secondary/40 text-xs uppercase tracking-wide text-tertiary"><tr><th className="px-5 py-3">Run</th><th className="px-5 py-3">Pipeline</th><th className="px-5 py-3">Result</th><th className="px-5 py-3">Revision</th><th className="px-5 py-3">Correlation</th><th className="px-5 py-3">Updated</th></tr></thead><tbody className="divide-y divide-secondary">{runs.map((run) => <tr key={run.id}><td className="px-5 py-3 font-medium text-primary">{run.url ? <a className="text-brand-secondary hover:underline" href={run.url} target="_blank" rel="noreferrer">#{run.number || run.providerKey}</a> : `#${run.number || run.providerKey}`}</td><td className="max-w-64 truncate px-5 py-3 text-secondary">{run.pipelineKey}</td><td className="px-5 py-3"><StatusPill value={run.lifecycle === 'completed' ? run.result : run.lifecycle} /></td><td className="px-5 py-3 font-mono text-xs text-tertiary">{run.revision ? run.revision.slice(0, 12) : '—'}</td><td className="px-5 py-3"><StatusPill value={run.correlation} /></td><td className="px-5 py-3 text-tertiary">{formatDate(run.providerUpdatedAt)}</td></tr>)}</tbody></table></div>
      )}
    </Card>
  )
}

function OperationsCard({ canManage, operations, activeOperation, busy, operate }: { canManage: boolean; operations: IntegrationOperation[]; activeOperation?: IntegrationOperation; busy: string; operate: (key: string, action: () => Promise<void>, success: string) => Promise<void> }) {
  return (
    <Card title="Operation history" actions={activeOperation && canManage ? <Button variant="ghost" loading={busy === 'cancel'} onClick={() => operate('cancel', async () => { await api.cancelIntegrationOperation(activeOperation.id) }, 'Operation cancelled.')}>Cancel active</Button> : <RefreshCw01 className="size-4 text-tertiary" />} bodyClass="p-0">
      {operations.length === 0 ? <p className="p-6 text-sm text-tertiary">No operations have run yet.</p> : <div className="divide-y divide-secondary">{operations.map((operation) => <div key={operation.id} className="grid gap-2 px-5 py-4 text-sm sm:grid-cols-[120px_110px_minmax(0,1fr)_auto]"><span className="font-medium capitalize text-primary">{operationLabel(operation.type)}</span><StatusPill value={operation.state} /><span className="text-tertiary">{operation.type === 'discover' ? `${operation.counts.pipelines} pipelines` : operation.type === 'poll' ? `${operation.counts.runs} runs · ${operation.counts.linked} linked` : operation.errors[0] ?? 'Connection check'}</span><span className="text-xs text-tertiary">{formatDate(operation.finishedAt ?? operation.createdAt)}</span></div>)}</div>}
    </Card>
  )
}

function Stat({ label, value }: { label: string; value: string }) { return <div className="min-w-0"><dt className="text-xs font-medium uppercase tracking-wide text-tertiary">{label}</dt><dd className="mt-1 truncate text-primary" title={value}>{value}</dd></div> }

function StatusPill({ value }: { value: string }) {
  const danger = value === 'failed' || value === 'error' || value === 'failure' || value === 'ambiguous'
  const good = value === 'healthy' || value === 'enabled' || value === 'succeeded' || value === 'success' || value === 'linked'
  const warning = value === 'stale' || value === 'partial' || value === 'unstable' || value === 'missing'
  return <Pill className={danger ? 'bg-high/10 text-high' : good ? 'bg-low/10 text-low' : warning ? 'bg-medium/10 text-medium' : ''}>{value.replaceAll('_', ' ')}</Pill>
}

function operationLabel(type: IntegrationOperationType) { return type === 'test' ? 'Connection test' : type === 'discover' ? 'Discovery' : 'Poll' }
function formatDate(value?: string | null) { return value ? new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value)) : 'Never' }
function message(error: unknown) { return error instanceof Error ? error.message : 'An unexpected error occurred.' }

export default Integrations

function BitbucketWebhookCard({ canAdmin, integration, bound }: { canAdmin: boolean; integration: Integration; bound: boolean }) {
  const [secret, setSecret] = useState('')
  const [saving, setSaving] = useState(false)
  const [path, setPath] = useState('')
  const [error, setError] = useState('')
  const secretBytes = new Blob([secret]).size
  const validSecret = secretBytes >= 32 && secretBytes <= 128 && secret.trim() === secret

  async function save(event: FormEvent) {
    event.preventDefault()
    setSaving(true)
    setError('')
    const submitted = secret
    setSecret('')
    try {
      const result = await api.configureInboundWebhook(integration.id, submitted)
      setPath(result.path)
    } catch (err) {
      setError(message(err))
    } finally {
      setSaving(false)
    }
  }

  return <Card title="Bitbucket webhook">
    <div className="space-y-4">
      <p className="text-sm text-secondary">In Bitbucket Cloud, configure this webhook for repository pushes and pull request creation or updates. Use the same secret here and in Bitbucket.</p>
      {!bound && <p className="text-sm text-tertiary">Bind one Git Project before configuring the webhook.</p>}
      {!canAdmin ? <p className="text-sm text-tertiary">An administrator must configure or rotate the webhook secret.</p> : <form onSubmit={save} className="space-y-3">
        <Field label="Webhook secret" htmlFor="bitbucket-webhook-secret" hint="Use a random secret of 32–128 bytes. Saving again rotates the secret; the previous secret remains valid for less than 24 hours.">
          <Input id="bitbucket-webhook-secret" type="password" autoComplete="new-password" value={secret} onChange={(event) => setSecret(event.target.value)} disabled={!bound || saving} required maxLength={128} />
        </Field>
        <Button type="submit" disabled={!bound || !validSecret} loading={saving}>Save webhook secret</Button>
      </form>}
      {error && <ErrorState message={error} />}
      {path && <div className="space-y-2">
        <p className="text-sm text-secondary">Add this path to the public URL of your Synapse instance and copy it into Bitbucket's webhook URL.</p>
        <code className="block break-all text-sm text-primary">{path}</code>
        <p className="text-sm text-tertiary">The secret is never returned. Copy the path before leaving this page.</p>
      </div>}
    </div>
  </Card>
}
