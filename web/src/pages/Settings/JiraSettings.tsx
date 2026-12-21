import { CheckDone01, Plus, RefreshCw01, Trash01 } from '@untitledui/icons'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useLocation } from 'react-router-dom'
import { Button, Card, EmptyState, ErrorState, Field, Input, Spinner } from '../../components/ui'
import { api, type TicketMapping, type TicketMetadata } from '../../lib/api'
import type { Integration, IntegrationOperation, IntegrationProviderDescriptor } from '../../lib/types'
import { canManageIntegrations, isAdminRole } from '../../lib/roles'
import { matchesCurrentOperationRevision, TERMINAL_STATES } from './integrationProviders'
import { JiraInboundSettings } from './JiraInboundSettings'
import { initialTicketScope, ProjectTicketsHint, TicketReturnLink, type TicketScopes } from './TicketProviderNavigation'

type MappingDraft = Omit<TicketMapping, 'id' | 'version'>
const blankMapping = (scope: TicketMapping['scope'] = 'engagement', scopeId = '', integrationId = ''): MappingDraft => ({ integrationId, scope, scopeId, projectKey: '', issueType: '', component: '', labels: [], priorityMap: {}, securityLevel: '', waiverReason: '', dataClass: 'summary', locale: 'en', summaryTemplate: '', descriptionTemplate: '', fieldValues: {}, transitionId: '', statusTransitions: {}, groupingMode: 'finding' as const, autoPushEnabled: false, autoPushMinSeverity: 'high' })
const message = (cause: unknown) => cause instanceof Error ? cause.message : 'The Jira request failed.'
const severities = ['critical', 'high', 'medium', 'low', 'info']
const coreJiraFields = new Set(['summary', 'description', 'project', 'issuetype', 'components', 'priority', 'security', 'labels'])
const supportedFieldType = (type: string) => !type || ['string', 'number', 'boolean', 'date'].includes(type.toLowerCase())
const supportedField = (field: TicketMetadata['fields'][number]) => field.values.length > 0 || supportedFieldType(field.type)

/** Jira Cloud/DC connections and engagement mappings. Values for Jira-owned fields always come from metadata discovery. */
export function JiraSettings() {
  const { search } = useLocation()
  const [reload, setReload] = useState(0)
  const [role, setRole] = useState<string>()
  const [providers, setProviders] = useState<IntegrationProviderDescriptor[]>([])
  const [integrations, setIntegrations] = useState<Integration[]>([])
  const [scopes, setScopes] = useState<TicketScopes>({ project: [], engagement: [] })
  const [mappingScope, setMappingScope] = useState<TicketMapping['scope']>('engagement')
  const [selectedScope, setSelectedScope] = useState('')
  const [mappings, setMappings] = useState<TicketMapping[]>([])
  const [loadedScope, setLoadedScope] = useState('')
  const [selected, setSelected] = useState<TicketMapping | null>(null)
  const [draft, setDraft] = useState<MappingDraft>(blankMapping())
  const [metadata, setMetadata] = useState<TicketMetadata | null>(null)
  const [metadataError, setMetadataError] = useState<string | null>(null)
  const [mappingError, setMappingError] = useState<string | null>(null)
  const [metadataLoading, setMetadataLoading] = useState(false)
  const [metadataRevision, setMetadataRevision] = useState(0)
  const metadataRequest = useRef(0)
  const mappingRequest = useRef(0)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const jiraProviders = useMemo(() => providers.filter((provider) => provider.provider === 'jira-cloud' || provider.provider === 'jira-dc'), [providers])
  const jiraIntegrations = useMemo(() => integrations.filter((integration) => jiraProviders.some((provider) => provider.provider === integration.provider) && !integration.archived), [integrations, jiraProviders])
  const enabled = jiraIntegrations.filter((item) => item.enabled)
  const defaultIntegrationId = enabled[0]?.id ?? ''
  const connection = enabled.find((item) => item.id === draft.integrationId)
  const savedMappings = mappings.filter((mapping) => integrations.some((item) =>
    item.id === mapping.integrationId && (item.provider === 'jira-cloud' || item.provider === 'jira-dc')))
  const requested = initialTicketScope(search, scopes)
  const canManage = canManageIntegrations(role)
  const canAdmin = isAdminRole(role)
  const scopeTargets = scopes[mappingScope]
  const scopeKey = `${mappingScope}:${selectedScope}`
  const mappingReady = Boolean(selectedScope) && loadedScope === scopeKey
  const invalidateMetadata = useCallback((loading: boolean) => {
    metadataRequest.current++
    setMetadata(null)
    setMetadataError(null)
    setMetadataLoading(loading)
    setMetadataRevision((current) => current + 1)
  }, [])

  useEffect(() => {
    let live = true
    setLoading(true)
    setRole(undefined)
    setError(null)
    setNotice(null)
    void api.me().then(async (me) => {
      if (!live) return
      const nextRole = me?.role ?? ''
      if (!canManageIntegrations(nextRole)) { setRole(nextRole); return }
      const [providerList, integrationList, engagements, projects] = await Promise.all([
        api.listIntegrationProviders(), api.listIntegrations(), api.listEngagements(), api.listProjects(),
      ])
      if (!live) return
      const targets = { engagement: engagements, project: projects }
      const { scope, scopeId } = initialTicketScope(search, targets)
      setRole(nextRole)
      setProviders(providerList)
      setIntegrations(integrationList)
      setScopes(targets)
      setMappingScope(scope)
      setSelectedScope(scopeId)
      setSelected(null)
      setDraft(blankMapping(scope, scopeId))
    }).catch((cause) => { if (live) setError(message(cause)) }).finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [search, reload])

  useEffect(() => {
    if (selected || draft.integrationId === defaultIntegrationId || connection) return
    invalidateMetadata(Boolean(defaultIntegrationId))
    setDraft(blankMapping(mappingScope, selectedScope, defaultIntegrationId))
  }, [connection, defaultIntegrationId, draft.integrationId, invalidateMetadata, mappingScope, selected, selectedScope])

  useEffect(() => {
    const request = ++mappingRequest.current
    setMappings([])
    setLoadedScope('')
    setMappingError(null)
    if (loading || !canManage || !selectedScope) return
    api.listTicketMappings(mappingScope, selectedScope).then((value) => {
      if (request === mappingRequest.current) { setMappings(value); setLoadedScope(scopeKey) }
    }, (cause) => { if (request === mappingRequest.current) setMappingError(message(cause)) })
    return () => { mappingRequest.current += 1 }
  }, [canManage, loading, mappingScope, selectedScope, scopeKey])

  useEffect(() => {
    const request = ++metadataRequest.current
    setMetadata(null)
    setMetadataError(null)
    if (loading || !canAdmin || !connection || !draft.scopeId) { setMetadataLoading(false); return }
    setMetadataLoading(true)
    api.jiraMetadata(draft.integrationId, draft.projectKey, draft.issueType).then(
      (value) => { if (request === metadataRequest.current) setMetadata(value) },
      (cause) => { if (request === metadataRequest.current) setMetadataError(message(cause)) },
    ).finally(() => { if (request === metadataRequest.current) setMetadataLoading(false) })
    return () => { metadataRequest.current += 1 }
  }, [canAdmin, connection, draft.integrationId, draft.projectKey, draft.issueType, draft.scopeId, loading, metadataRevision])

  function update(next: Partial<MappingDraft>) {
    const destinationChanged = 'integrationId' in next || 'projectKey' in next || 'issueType' in next
    if (destinationChanged) invalidateMetadata(true)
    setDraft((current) => ({
      ...current,
      ...(destinationChanged && { component: '', priorityMap: {}, securityLevel: '', waiverReason: '', fieldValues: {}, statusTransitions: {} }),
      ...next,
    }))
    setNotice(null)
  }
  function resetScope(scope: TicketMapping['scope'], scopeId: string) {
    mappingRequest.current++
    setMappingScope(scope)
    setSelectedScope(scopeId)
    setError(null)
    setMappingError(null)
    setMappings([])
    setLoadedScope('')
    setSelected(null)
    invalidateMetadata(Boolean(defaultIntegrationId))
    setDraft(blankMapping(scope, scopeId, defaultIntegrationId))
    setNotice(null)
  }
  function changeScope(scope: TicketMapping['scope']) {
    if (scope !== mappingScope) resetScope(scope, scopes[scope][0]?.id ?? '')
  }
  function changeScopeTarget(scopeId: string) {
    if (scopeId !== selectedScope) resetScope(mappingScope, scopeId)
  }
  function chooseMapping(value: TicketMapping) {
    if (selected?.id === value.id) return
    setSelected(value)
    setMappingScope(value.scope)
    setSelectedScope(value.scopeId)
    invalidateMetadata(Boolean(value.integrationId))
    setDraft(({ ...value, transitionId: '', id: undefined, version: undefined }) as MappingDraft)
    setNotice(null)
  }
  function newMapping() { setSelected(null); invalidateMetadata(Boolean(defaultIntegrationId)); setDraft(blankMapping(mappingScope, selectedScope, defaultIntegrationId)); setNotice(null) }
  async function saveMapping() {
    if (!canAdmin || !mappingReady || !connection || !metadata || busy || metadataLoading) return
    setBusy(true); setError(null); setNotice(null)
    try {
      const input = { ...draft, labels: draft.labels.map((item) => item.trim()).filter(Boolean), transitionId: '' }
      const saved = selected ? await api.updateTicketMapping(selected, input) : await api.createTicketMapping(input)
      setMappings((current) => selected ? current.map((item) => item.id === saved.id ? saved : item) : [...current, saved])
      setSelected(saved); setDraft(({ ...saved, transitionId: '', id: undefined, version: undefined }) as MappingDraft); setNotice('Jira mapping saved.')
    } catch (cause) { setError(message(cause)) } finally { setBusy(false) }
  }
  async function removeMapping(value: TicketMapping) {
    setBusy(true); setError(null)
    try { await api.deleteTicketMapping(value); setMappings((current) => current.filter((item) => item.id !== value.id)); newMapping(); setNotice('Jira mapping removed.') } catch (cause) { setError(message(cause)) } finally { setBusy(false) }
  }
  async function test(integration: Integration): Promise<IntegrationOperation> {
    setBusy(true); setError(null); setNotice(null)
    try { const operation = await api.startIntegrationOperation(integration.id, 'test'); setNotice(operation.state === 'succeeded' ? `Connection test succeeded for ${integration.name}.` : `Connection test ${operation.state} for ${integration.name}.`); return operation } catch (cause) { setError(message(cause)); throw cause } finally { setBusy(false) }
  }

  if (loading) return <Spinner label="Loading Jira settings…" />
  if (error && role === undefined) return <div className="space-y-3"><TicketReturnLink /><ErrorState message={error} /><Button variant="secondary" onClick={() => setReload((value) => value + 1)}>Retry</Button></div>
  return <div className="min-w-0 space-y-4 wrap-anywhere">
    <header className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="text-lg font-semibold text-primary">Jira</h2>{canManage && <p className="mt-1 text-sm text-secondary">Manage Jira Cloud and Data Center connections for finding tickets.</p>}</div><Button variant="secondary" disabled={busy} onClick={() => setReload((value) => value + 1)}><RefreshCw01 className="size-4" /> Refresh</Button></header>
    <TicketReturnLink />
    {error && <ErrorState message={error} />}{notice && <p role="status" className="text-sm text-success-primary">{notice}</p>}
    {!canManage ? <EmptyState icon={CheckDone01} title="Jira settings require integration access" hint="Ask a tenant administrator to set up a Jira connection. An integration administrator can test, enable or disable existing connections." /> : <>
      <Connections providers={jiraProviders} integrations={jiraIntegrations} canAdmin={canAdmin} busy={busy} onCreated={(integration) => setIntegrations((current) => [...current, integration])} onConfigured={(integration) => setIntegrations((current) => current.map((item) => item.id === integration.id ? integration : item))} onUpdated={(integration) => setIntegrations((current) => current.map((item) => item.id === integration.id ? integration : item))} onTest={test} onTestResult={() => setNotice(null)} />
      {!defaultIntegrationId && !error && <div className="space-y-1.5 rounded-lg border border-secondary bg-secondary/40 p-4 text-sm text-secondary">
        <p><strong className="font-medium text-primary">Ticket mappings</strong> · Test and enable a connection to map a project or engagement.</p>
        <p><strong className="font-medium text-primary">Optional signed webhook</strong> · Receive Jira comments and retest proposals after setup.</p>
      </div>}
      {(jiraIntegrations.length > 0 || savedMappings.length > 0 || requested.missing) && <Card title="Jira ticket mappings" bodyClass="space-y-4">
        <div className="grid grid-cols-1 items-start gap-3 md:grid-cols-2"><Field label="Mapping scope"><select aria-label="Mapping scope" disabled={busy} value={mappingScope} onChange={(event) => changeScope(event.target.value === 'project' ? 'project' : 'engagement')} className="w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary"><option value="engagement">Engagement</option><option value="project">Project</option></select></Field><Field label={mappingScope === 'project' ? 'Project' : 'Engagement'}><select aria-label="Mapping scope target" disabled={busy} value={selectedScope} onChange={(event) => changeScopeTarget(event.target.value)} className="w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary"><option value="">Select {mappingScope}</option>{scopeTargets.map((target) => <option key={target.id} value={target.id}>{target.name}</option>)}</select></Field></div>
        {!selectedScope && requested.missing && <p role="alert" className="text-sm text-error-primary">The requested scope is unavailable. Select a scope target to continue.</p>}
        {mappingScope === 'project' && <ProjectTicketsHint project={scopes.project.find((item) => item.id === selectedScope)} />}
        {!mappingError && !mappingReady && selectedScope && <p role="status" className="text-sm text-tertiary">Loading Jira mappings…</p>}
        {!defaultIntegrationId && mappingReady && savedMappings.length === 0 && <p className="text-sm text-tertiary">No saved Jira mappings for this {mappingScope}.</p>}
        {savedMappings.length > 0 && <div className="flex flex-wrap gap-2" aria-label="Saved Jira mappings">{savedMappings.map((item) => <button aria-pressed={selected?.id === item.id} type="button" disabled={busy || !mappingReady} key={item.id} onClick={() => chooseMapping(item)} className="rounded-md border border-secondary px-3 py-2 text-left text-sm text-primary hover:bg-secondary disabled:cursor-not-allowed disabled:opacity-50">{integrations.find((entry) => entry.id === item.integrationId)?.name} · {item.projectKey} · {item.issueType}</button>)}</div>}
        {metadataError && <ErrorState message={metadataError} />}
        {metadataLoading && <p role="status" className="text-sm text-secondary">Loading Jira project fields…</p>}
        {!canAdmin ? <p className="text-sm text-secondary">Only tenant administrators can change a Jira destination or its security waiver.</p>
          : selected && !connection ? <div className="space-y-2">
              <p role="alert" className="text-sm text-warning-primary">This mapping needs an enabled Jira connection. Test and enable the original connection or create a new mapping.</p>
              <div className="flex flex-wrap gap-2">
                {defaultIntegrationId && <Button variant="secondary" disabled={busy} onClick={newMapping}>New mapping</Button>}
                <Button variant="danger" disabled={busy || !mappingReady} onClick={() => void removeMapping(selected)}>Delete mapping</Button>
              </div>
            </div>
          : selectedScope && defaultIntegrationId && <MappingForm draft={draft} metadata={metadata} metadataLoading={metadataLoading} integrations={enabled} busy={busy || !mappingReady} editing={!!selected} onChange={update} onSave={saveMapping} onNew={newMapping} onDelete={() => selected && void removeMapping(selected)} />}
      </Card>}
      {mappingError && <ErrorState message={mappingError} />}
      {defaultIntegrationId && <JiraInboundSettings integrations={enabled} canAdmin={canAdmin} />}
    </>}
  </div>
}

function Connections({ providers, integrations, canAdmin, busy, onCreated, onConfigured, onUpdated, onTest, onTestResult }: { providers: IntegrationProviderDescriptor[]; integrations: Integration[]; canAdmin: boolean; busy: boolean; onCreated: (value: Integration) => void; onConfigured: (value: Integration) => void; onUpdated: (value: Integration) => void; onTest: (value: Integration) => Promise<IntegrationOperation>; onTestResult: (value: IntegrationOperation) => void }) {
  const [open, setOpen] = useState(false)
  const [provider, setProvider] = useState(providers[0]?.provider ?? ''); const [name, setName] = useState(''); const [endpoint, setEndpoint] = useState(''); const [error, setError] = useState<string | null>(null); const [tests, setTests] = useState<Record<string, IntegrationOperation>>({}); const [action, setAction] = useState<string | null>(null)
  const refreshEpoch = useRef(0); const createPending = useRef(false)
  async function refreshTest(integration: Integration, epoch = refreshEpoch.current) { setAction(integration.id); setError(null); try { const operations = await api.listIntegrationOperations(integration.id); let latest = operations.find((operation) => operation.type === 'test'); if (latest && !TERMINAL_STATES.has(latest.state)) latest = await api.getIntegrationOperation(latest.id); if (epoch === refreshEpoch.current && latest && matchesCurrentOperationRevision(latest, integration)) { setTests((current) => ({ ...current, [integration.id]: latest })); onTestResult(latest) } } catch (cause) { if (epoch === refreshEpoch.current) setError(message(cause)) } finally { setAction((current) => current === integration.id ? null : current) } }
  useEffect(() => { const epoch = ++refreshEpoch.current; setTests((current) => Object.fromEntries(Object.entries(current).filter(([id, operation]) => { const integration = integrations.find((item) => item.id === id); return integration !== undefined && matchesCurrentOperationRevision(operation, integration) }))); integrations.forEach((integration) => { void api.listIntegrationOperations(integration.id).then((operations) => { const latest = operations.find((operation) => operation.type === 'test'); if (epoch === refreshEpoch.current && latest && matchesCurrentOperationRevision(latest, integration)) setTests((current) => ({ ...current, [integration.id]: latest })) }, (cause) => { if (epoch === refreshEpoch.current) setError(message(cause)) }) }) }, [integrations])
  async function create() { if (createPending.current) return; createPending.current = true; setAction('create'); setError(null); try { const value = await api.createIntegration({ provider, name, endpoint, config: {}, allowPrivateNetwork: false, pollIntervalSeconds: 300 }); onCreated(value); setOpen(false); setName(''); setEndpoint('') } catch (cause) { setError(message(cause)) } finally { createPending.current = false; setAction(null) } }
  async function test(integration: Integration) { setAction(integration.id); setError(null); try { const operation = await onTest(integration); if (matchesCurrentOperationRevision(operation, integration)) setTests((current) => ({ ...current, [integration.id]: operation })) } catch { /* the parent renders the safe request error */ } finally { setAction(null) } }
  async function setEnabled(integration: Integration, enabled: boolean) { setAction(integration.id); setError(null); try { onUpdated(await api.setIntegrationEnabled(integration, enabled)) } catch (cause) { setError(message(cause)) } finally { setAction(null) } }
  return <Card title="Connections" actions={canAdmin && !open && providers.length ? <Button variant={integrations.length ? 'secondary' : 'primary'} disabled={busy || action !== null} onClick={() => setOpen(true)}><Plus className="size-4" /> Add Jira</Button> : undefined} bodyClass="space-y-4">
    {error && <ErrorState message={error} />}
    {integrations.length === 0 ? !open && <p className="text-sm text-secondary">{!canAdmin ? 'Ask a tenant administrator to connect Jira.' : providers.length ? 'Add a connection, save its credentials and run a connection test.' : 'No Jira provider is available.'}</p> : <ul className="space-y-2">{integrations.map((integration) => { const testRecord = tests[integration.id]; const current = matchesCurrentOperationRevision(testRecord, integration); const canEnable = integration.credentialConfigured && current && testRecord?.state === 'succeeded'; const testSummary = current && testRecord ? ` · Last test: ${testRecord.state}${testRecord.state === 'failed' && testRecord.errors[0] ? ` (${testRecord.errors[0]})` : ''}` : integration.enabled ? ' · No test result for this configuration' : ' · Test required before enabling'; const working = busy || action !== null; return <li key={integration.id} className="rounded-lg border border-secondary p-3"><div className="flex flex-wrap items-center justify-between gap-3"><span className="min-w-0 space-y-1"><span className="block font-medium text-primary">{integration.name}</span><span className="block font-mono text-xs text-secondary">{integration.endpoint}</span><span className="block text-sm text-secondary">{integration.credentialConfigured ? 'Credentials configured' : 'Credentials required'} · {integration.enabled ? 'Enabled' : 'Disabled'}{testSummary}</span></span><span className="flex min-w-0 flex-wrap items-center gap-2">{canAdmin && <CredentialEditor integration={integration} fields={providers.find((provider) => provider.provider === integration.provider)?.secretFields ?? []} onConfigured={onConfigured} />}<Button variant="secondary" className="px-2 py-1 text-xs" disabled={!integration.credentialConfigured || working} onClick={() => void test(integration)}>Test connection</Button><Button variant="ghost" className="px-2 py-1 text-xs" disabled={working} onClick={() => void refreshTest(integration)}>Refresh test result</Button><Button variant={integration.enabled ? 'danger' : 'secondary'} className="px-2 py-1 text-xs" disabled={working || (!integration.enabled && !canEnable)} onClick={() => void setEnabled(integration, !integration.enabled)}>{integration.enabled ? 'Disable' : 'Enable'}</Button></span></div></li> })}</ul>}
    {open && <div className="grid grid-cols-1 items-start gap-3 rounded-lg border border-secondary bg-secondary/40 p-4 lg:grid-cols-3"><Field label="Provider"><select aria-label="Jira provider" disabled={action !== null} value={provider} onChange={(event) => { setProvider(event.target.value); setError(null) }} className="w-full min-w-0 rounded-lg border border-secondary bg-primary px-3 py-2.5 text-sm text-primary">{providers.map((item) => <option key={item.provider} value={item.provider}>{item.name}</option>)}</select></Field><Field label="Display name"><Input disabled={action !== null} value={name} onChange={(event) => setName(event.target.value)} /></Field><Field label="HTTPS endpoint"><Input disabled={action !== null} type="url" placeholder={provider === 'jira-dc' ? 'https://jira.example.com' : 'https://team.atlassian.net'} value={endpoint} onChange={(event) => setEndpoint(event.target.value)} /></Field><div className="flex flex-wrap justify-end gap-2 lg:col-span-3"><Button loading={action === 'create'} disabled={action !== null || !name.trim() || !endpoint.startsWith('https://')} onClick={() => void create()}>Create connection</Button><Button variant="ghost" disabled={action !== null} onClick={() => { setOpen(false); setError(null) }}>Cancel</Button></div></div>}
  </Card>
}

function CredentialEditor({ integration, fields, onConfigured }: { integration: Integration; fields: IntegrationProviderDescriptor['secretFields']; onConfigured: (integration: Integration) => void }) {
  const [open, setOpen] = useState(false); const [values, setValues] = useState<Record<string, string>>({}); const [busy, setBusy] = useState(false); const [error, setError] = useState<string | null>(null)
  async function save() { setBusy(true); setError(null); try { await api.setIntegrationCredential(integration, values); onConfigured(await api.getIntegration(integration.id)); setOpen(false) } catch (cause) { setError(message(cause)) } finally { setValues({}); setBusy(false) } }
  if (!fields.length) return null
  return <><Button variant="ghost" className="px-2 py-1 text-xs" disabled={busy} onClick={() => { setValues({}); setOpen((value) => !value) }}>{integration.credentialConfigured ? 'Replace credentials' : 'Add credentials'}</Button>{open && <div className="mt-3 grid w-full min-w-0 grid-cols-1 gap-2 border-t border-secondary pt-3 md:grid-cols-2">{fields.map((field) => <Field key={field.name} label={field.label} hint={field.description || undefined}><Input type={field.kind === 'password' ? 'password' : 'text'} autoComplete="off" value={values[field.name] ?? ''} onChange={(event) => setValues((current) => ({ ...current, [field.name]: event.target.value }))} /></Field>)}<div className="md:col-span-2 flex flex-wrap gap-2"><Button loading={busy} disabled={fields.some((field) => field.required && !(values[field.name] ?? '').trim())} onClick={() => void save()}>Save credentials</Button><Button variant="ghost" disabled={busy} onClick={() => { setValues({}); setOpen(false) }}>Cancel</Button></div>{error && <div className="md:col-span-2"><ErrorState message={error} /></div>}</div>}</>
}

function MappingForm({ draft, metadata, metadataLoading, integrations, busy, editing, onChange, onSave, onNew, onDelete }: { draft: MappingDraft; metadata: TicketMetadata | null; metadataLoading: boolean; integrations: Integration[]; busy: boolean; editing: boolean; onChange: (value: Partial<MappingDraft>) => void; onSave: () => void; onNew: () => void; onDelete: () => void }) {
  const option = (items: Array<{ id: string; name: string }>) => <>{items.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</>
  const resolvedReporter = metadata?.fields.some((field) => field.id === 'reporter' && field.required && !field.hasDefault && field.type === 'user') ? metadata.resolvedReporter : undefined
  const jiraFields = (metadata?.fields ?? []).filter((field) => !(field.id === 'reporter' && resolvedReporter) && !coreJiraFields.has(field.id.toLowerCase()) && !coreJiraFields.has(field.name.toLowerCase()))
  const unsupportedRequired = jiraFields.filter((field) => field.required && !field.hasDefault && !supportedField(field))
  const missingRequired = jiraFields.filter((field) => field.required && supportedField(field) && !field.hasDefault && !draft.fieldValues[field.id])
  const saveDisabled = metadataLoading || !metadata || !draft.integrationId || !draft.scopeId || !draft.projectKey || !draft.issueType ||
    !metadata.projects.some((item) => item.id === draft.projectKey) || !metadata.issueTypes.some((item) => item.id === draft.issueType) ||
    Object.values(draft.statusTransitions).some((value) => !/^[1-9][0-9]{0,18}$/.test(value ?? '')) ||
    (draft.groupingMode === 'vulnerability_project' && (draft.scope !== 'project' || draft.dataClass !== 'detail')) ||
    (!draft.securityLevel && !draft.waiverReason.trim()) || unsupportedRequired.length > 0 || missingRequired.length > 0
  const selectClass = 'w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary'
  return <div className="grid min-w-0 grid-cols-1 items-start gap-4 border-t border-secondary pt-4 md:grid-cols-2">
    <h3 className="text-sm font-semibold text-primary md:col-span-2">Destination</h3>
    <Field label="Jira connection"><select aria-label="Jira connection" disabled={busy} value={draft.integrationId} onChange={(event) => onChange({ integrationId: event.target.value, projectKey: '', issueType: '' })} className={selectClass}>{integrations.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></Field>
    <Field label="Output locale"><select aria-label="Output locale" disabled={busy} value={draft.locale} onChange={(event) => onChange({ locale: event.target.value === 'vi' ? 'vi' : 'en' })} className={selectClass}><option value="en">English</option><option value="vi">Tiếng Việt</option></select></Field>
    <Field label="Jira project"><select aria-label="Jira project" disabled={busy || metadataLoading || !metadata} value={draft.projectKey} onChange={(event) => onChange({ projectKey: event.target.value, issueType: '' })} className={selectClass}><option value="">Select project</option>{option(metadata?.projects ?? [])}</select></Field>
    <Field label="Issue type"><select aria-label="Issue type" disabled={busy || metadataLoading || !metadata || !draft.projectKey} value={draft.issueType} onChange={(event) => onChange({ issueType: event.target.value })} className={selectClass}><option value="">Select issue type</option>{option(metadata?.issueTypes ?? [])}</select></Field>
    <Field label="Component"><select aria-label="Component" disabled={busy || metadataLoading || !metadata} value={draft.component} onChange={(event) => onChange({ component: event.target.value })} className={selectClass}><option value="">None</option>{option(metadata?.components ?? [])}</select></Field>
    <Field label="Labels (comma separated)"><Input disabled={busy} value={draft.labels.join(',')} onChange={(event) => onChange({ labels: event.target.value.split(',') })} /></Field>
    <h3 className="border-t border-secondary pt-4 text-sm font-semibold text-primary md:col-span-2">Visibility and content</h3>
    <Field label="Security level"><select aria-label="Security level" disabled={busy || metadataLoading || !metadata} value={draft.securityLevel} onChange={(event) => onChange({ securityLevel: event.target.value, waiverReason: '' })} className={selectClass}><option value="">No level · waiver required</option>{option(metadata?.securityLevels ?? [])}</select></Field>
    <Field label="Security waiver reason" hint="Required when no Jira security level is selected."><Input disabled={busy || !!draft.securityLevel} value={draft.waiverReason} onChange={(event) => onChange({ waiverReason: event.target.value })} /></Field>
    <Field label="Data class"><select aria-label="Data class" disabled={busy} value={draft.dataClass} onChange={(event) => onChange({ dataClass: event.target.value === 'signal' || event.target.value === 'detail' ? event.target.value : 'summary', groupingMode: event.target.value === 'detail' ? draft.groupingMode : 'finding' })} className={selectClass}><option value="signal">Signal</option><option value="summary">Summary</option><option value="detail">Detail</option></select></Field>
    <Field label="Ticket grouping" hint="Grouping by vulnerability requires a Project mapping and detail data class for the asset table."><select aria-label="Ticket grouping" disabled={busy} value={draft.groupingMode} onChange={(event) => onChange({ groupingMode: event.target.value === 'vulnerability_project' ? 'vulnerability_project' : 'finding' })} className={selectClass}><option value="finding">One ticket per finding</option><option value="vulnerability_project" disabled={draft.scope !== 'project' || draft.dataClass !== 'detail'}>One ticket per vulnerability and project</option></select></Field>
    <Field label="Summary template" hint="Leave blank to use the governed built-in template."><Input disabled={busy} value={draft.summaryTemplate} onChange={(event) => onChange({ summaryTemplate: event.target.value })} /></Field>
    <Field label="Description template" hint="Leave blank to use the governed built-in template."><textarea aria-label="Description template" disabled={busy} value={draft.descriptionTemplate} onChange={(event) => onChange({ descriptionTemplate: event.target.value })} rows={3} className={selectClass} /></Field>
    <PriorityMapping priorities={metadata?.priorities ?? []} values={draft.priorityMap} disabled={busy || metadataLoading || !metadata} onChange={(priorityMap) => onChange({ priorityMap })} />
    {resolvedReporter && <p className="md:col-span-2 text-sm text-secondary">Reporter: {resolvedReporter} (authenticated Jira user).</p>}
    <CustomFields fields={jiraFields} values={draft.fieldValues} disabled={busy || metadataLoading || !metadata} onChange={(fieldValues) => onChange({ fieldValues })} />
    {unsupportedRequired.length > 0 && <p className="md:col-span-2 text-sm text-error-primary">Required Jira fields have unsupported types and cannot be mapped: {unsupportedRequired.map((field) => `${field.name} (${field.type || 'unknown'})`).join(', ')}.</p>}
    {missingRequired.length > 0 && <p className="md:col-span-2 text-sm text-error-primary">Provide values for required Jira fields: {missingRequired.map((field) => field.name).join(', ')}.</p>}
    <h3 className="border-t border-secondary pt-4 text-sm font-semibold text-primary md:col-span-2">Automatic creation and status sync</h3>
    <div className="space-y-1.5"><label className="flex min-h-10 items-center gap-2 text-sm font-medium text-primary"><input aria-label="Automatically push confirmed findings" type="checkbox" disabled={busy} checked={draft.autoPushEnabled} onChange={(event) => onChange({ autoPushEnabled: event.target.checked })} />Automatically push confirmed findings</label><p className="text-xs text-secondary">Only confirmed findings at or above the minimum severity are sent.</p></div>
    <Field label="Minimum auto-push severity"><select aria-label="Minimum auto-push severity" disabled={busy || !draft.autoPushEnabled} value={draft.autoPushMinSeverity} onChange={(event) => onChange({ autoPushMinSeverity: event.target.value as MappingDraft['autoPushMinSeverity'] })} className={selectClass}>{severities.map((severity) => <option key={severity} value={severity}>{severity}</option>)}</select></Field>
    <TransitionBrowser integrationId={draft.integrationId} projectKey={draft.projectKey} issueType={draft.issueType} disabled={busy || metadataLoading || !metadata} />
    <StatusTransitions values={draft.statusTransitions} disabled={busy} onChange={(statusTransitions) => onChange({ statusTransitions })} />
    <div className="flex flex-wrap items-center gap-2 border-t border-secondary pt-4 md:col-span-2">
      {editing && <Button variant="danger" disabled={busy} onClick={onDelete}><Trash01 className="size-4" /> Delete mapping</Button>}
      <div className="ml-auto flex flex-wrap justify-end gap-2">
        {editing && <Button variant="secondary" disabled={busy} onClick={onNew}>New mapping</Button>}
        <Button disabled={busy || saveDisabled} onClick={onSave}>{editing ? 'Save mapping' : 'Create mapping'}</Button>
      </div>
    </div>
  </div>
}

function PriorityMapping({ priorities, values, disabled, onChange }: { priorities: TicketMetadata['priorities']; values: Record<string, string>; disabled: boolean; onChange: (value: Record<string, string>) => void }) {
  if (!priorities.length) return null
  const set = (severity: string, value: string) => { const next = { ...values }; if (value) next[severity] = value; else delete next[severity]; onChange(next) }
  return <div className="space-y-2 md:col-span-2"><p className="text-sm font-medium text-secondary">Jira priority by finding severity</p><div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-5">{severities.map((severity) => <Field key={severity} label={severity}><select aria-label={`Jira priority for ${severity}`} disabled={disabled} value={values[severity] ?? ''} onChange={(event) => set(severity, event.target.value)} className="w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary"><option value="">Provider default</option>{priorities.map((priority) => <option key={priority.id} value={priority.id}>{priority.name}</option>)}</select></Field>)}</div></div>
}

function CustomFields({ fields, values, disabled, onChange }: { fields: TicketMetadata['fields']; values: Record<string, string>; disabled: boolean; onChange: (value: Record<string, string>) => void }) {
  if (!fields.length) return null
  const set = (id: string, value: string) => { const next = { ...values }; if (value) next[id] = value; else delete next[id]; onChange(next) }
  return <div className="grid min-w-0 grid-cols-1 gap-3 md:col-span-2 md:grid-cols-2"><p className="text-sm font-medium text-secondary md:col-span-2">Discovered Jira fields</p>{fields.map((field) => { const supported = supportedField(field); const hint = `${field.required ? 'Required' : 'Optional'}${field.hasDefault ? ' · Uses Jira default when omitted' : ''}${field.type ? ` · ${field.type}` : ''}`; if (!supported) return <p key={field.id} className={field.required ? 'text-sm text-error-primary' : 'text-xs text-tertiary'}>{field.name}: {field.required ? `required field type ${field.type || 'unknown'} is unsupported; this mapping cannot be saved.` : `type ${field.type || 'unknown'} is not configurable.`}</p>; const control = field.values.length ? <select aria-label={`Jira field ${field.name}`} disabled={disabled} value={values[field.id] ?? ''} onChange={(event) => set(field.id, event.target.value)} className="w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary"><option value="">{field.hasDefault ? 'Use Jira default' : 'Select value'}</option>{field.values.map((choice) => <option key={choice.id} value={choice.id}>{choice.name}</option>)}</select> : field.type.toLowerCase() === 'boolean' ? <select aria-label={`Jira field ${field.name}`} disabled={disabled} value={values[field.id] ?? ''} onChange={(event) => set(field.id, event.target.value)} className="w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary"><option value="">{field.hasDefault ? 'Use Jira default' : 'Select value'}</option><option value="true">True</option><option value="false">False</option></select> : <Input aria-label={`Jira field ${field.name}`} type={field.type.toLowerCase() === 'number' ? 'number' : field.type.toLowerCase() === 'date' ? 'date' : 'text'} disabled={disabled} value={values[field.id] ?? ''} onChange={(event) => set(field.id, event.target.value)} />; return <Field key={field.id} label={field.name} hint={hint}>{control}</Field> })}</div>
}

function TransitionBrowser({ integrationId, projectKey, issueType, disabled }: { integrationId: string; projectKey: string; issueType: string; disabled: boolean }) {
  const [issueKey, setIssueKey] = useState(''); const [transitions, setTransitions] = useState<TicketMetadata['transitions']>([]); const [busy, setBusy] = useState(false); const [error, setError] = useState<string | null>(null); const request = useRef(0)
  useEffect(() => { request.current++; setIssueKey(''); setTransitions([]); setError(null); setBusy(false) }, [integrationId, projectKey, issueType])
  async function discover() { if (!integrationId || !projectKey || !issueType || !issueKey.trim()) return; const current = ++request.current; setBusy(true); setError(null); try { const value = await api.jiraMetadata(integrationId, projectKey, issueType, issueKey.trim()); if (current === request.current) setTransitions(value.transitions) } catch (cause) { if (current === request.current) setError(message(cause)) } finally { if (current === request.current) setBusy(false) } }
  return <div className="space-y-2 md:col-span-2"><Field label="Existing Jira issue key" htmlFor="jira-existing-issue" hint="Discovery is read-only; new tickets use Jira's initial workflow status."><div className="flex flex-wrap gap-2"><Input id="jira-existing-issue" className="min-w-0 grow basis-36" aria-label="Existing Jira issue key" disabled={disabled || busy} value={issueKey} placeholder="SEC-123" onChange={(event) => setIssueKey(event.target.value)} /><Button variant="secondary" loading={busy} disabled={disabled || !issueKey.trim() || !integrationId || !projectKey || !issueType} onClick={() => void discover()}>Discover transitions</Button></div></Field>{error && <ErrorState message={error} />}{transitions.length > 0 && <Field label="Discovered Jira transitions"><ul aria-label="Discovered Jira transitions" className="space-y-1 rounded-lg border border-secondary bg-secondary px-3 py-2 text-sm text-primary">{transitions.map((transition) => <li key={transition.id}>{transition.name} ({transition.id})</li>)}</ul></Field>}</div>
}

function StatusTransitions({ values, disabled, onChange }: { values: TicketMapping['statusTransitions']; disabled: boolean; onChange: (value: TicketMapping['statusTransitions']) => void }) {
  const statuses = [['remediated', 'Remediated'], ['accepted', 'Accepted risk'], ['false_positive', 'False positive'], ['reopen', 'Reopen']] as const
  const invalid = Object.values(values).some((value) => !/^[1-9][0-9]{0,18}$/.test(value ?? ''))
  return <fieldset className="min-w-0 rounded-lg border border-secondary p-3 md:col-span-2"><legend className="px-1 text-sm font-medium text-primary">Outbound status sync</legend><p className="mb-3 text-sm text-secondary">Use transition IDs from your Jira workflow. Leave all blank to disable. Synapse transitions with a comment before updating fields.</p>{invalid && <p role="alert" className="mb-3 text-sm text-error-primary">Transition IDs must contain 1–19 digits and start with 1–9.</p>}<div className="grid gap-3 md:grid-cols-2">{statuses.map(([key, label]) => <Field key={key} label={`${label} transition ID`}><Input aria-label={`${label} transition ID`} inputMode="numeric" pattern="[1-9][0-9]*" disabled={disabled} value={values[key] ?? ''} onChange={(event) => { const next = { ...values }; if (event.target.value) next[key] = event.target.value; else delete next[key]; onChange(next) }} /></Field>)}</div></fieldset>
}
