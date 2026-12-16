import { useEffect, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { Link01, RefreshCw01, Tag01, Trash01 } from '@untitledui/icons'
import { Button, Card, EmptyState, ErrorState, Field, Input, Spinner } from '../../components/ui'
import { api, type TicketMapping, type TicketMetadata } from '../../lib/api'
import { ticketDestination, ticketDestinationLabel } from '../../lib/ticket-destinations'
import type { Integration, IntegrationProviderDescriptor } from '../../lib/types'
import { canManageIntegrations, isAdminRole } from '../../lib/roles'
import { initialTicketScope, ProjectTicketsHint, TicketReturnLink, type TicketScopes } from './TicketProviderNavigation'

type Draft = Omit<TicketMapping, 'id' | 'version'>
const blank = (integrationId = '', scopeId = '', scope: Draft['scope'] = 'engagement'): Draft => ({ integrationId, scope, scopeId, projectKey: '', issueType: '', component: '', labels: [], priorityMap: {}, securityLevel: '', waiverReason: '', dataClass: 'summary', locale: 'en', summaryTemplate: '', descriptionTemplate: '', fieldValues: {}, transitionId: '', statusTransitions: {}, groupingMode: 'finding', autoPushEnabled: false, autoPushMinSeverity: 'high' })
const message = (error: unknown) => error instanceof Error ? error.message : 'Ticket settings could not be loaded.'
const isJira = (provider: string) => provider === 'jira-cloud' || provider === 'jira-dc'
const privacy: Record<string, string> = { private_repository: 'Private repository required. Visibility and write access are checked again before issue creation.', confidential_issue: 'Every issue is confidential. Access is checked again before issue creation.', provider_access: 'Access follows the selected provider project or team. Review its membership before enabling delivery.' }

export function TicketProviderSettings() {
  const { search, state } = useLocation()
  const [role, setRole] = useState<string>()
  const [providers, setProviders] = useState<IntegrationProviderDescriptor[]>([])
  const [integrations, setIntegrations] = useState<Integration[]>([])
  const [knownIntegrations, setKnownIntegrations] = useState<Integration[]>([])
  const [scopes, setScopes] = useState<TicketScopes>({ engagement: [], project: [] })
  const [draft, setDraft] = useState<Draft>(blank())
  const [selected, setSelected] = useState<TicketMapping | null>(null)
  const [mappings, setMappings] = useState<TicketMapping[]>([])
  const [metadata, setMetadata] = useState<TicketMetadata | null>(null)
  const [loading, setLoading] = useState(true)
  const [mappingError, setMappingError] = useState<string | null>(null)
  const [mappingLoading, setMappingLoading] = useState(false)
  const [metadataLoading, setMetadataLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [metadataError, setMetadataError] = useState<string | null>(null)
  const [notice, setNotice] = useState('')
  const [reload, setReload] = useState(0)
  const metadataEpoch = useRef(0)
  const mappingEpoch = useRef(0)
  const canManage = canManageIntegrations(role)
  const canAdmin = isAdminRole(role)
  const active = integrations.filter((item) => item.enabled)
  const eligible = active.some((item) => item.id === draft.integrationId)
  const requested = initialTicketScope(search, scopes)

  useEffect(() => {
    let live = true
    setLoading(true); setError(null); setRole(undefined)
    void api.me().then(async (me) => {
      if (!live) return
      const nextRole = me?.role ?? ''
      if (!canManageIntegrations(nextRole)) { setRole(nextRole); return }
      const [descriptors, items, engagements, projects] = await Promise.all([api.listIntegrationProviders(), api.listIntegrations(), api.listEngagements(), api.listProjects()])
      if (!live) return
      const supported = descriptors.filter((item) => item.capabilities.includes('tickets') && !isJira(item.provider))
      const available = items.filter((item) => !item.archived && supported.some((provider) => provider.provider === item.provider))
      setRole(nextRole); setProviders(supported); setIntegrations(available); setKnownIntegrations(items)
      const targets = { engagement: engagements, project: projects }
      const { scope, scopeId } = initialTicketScope(search, targets)
      setScopes(targets)
      setSelected(null)
      setDraft(blank(available.find((item) => item.enabled)?.id, scopeId, scope))
    }).catch((cause) => { if (live) setError(message(cause)) }).finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [search, reload])

  useEffect(() => {
    const epoch = ++metadataEpoch.current
    setMetadata(null)
    setMetadataError(null)
    if (loading || !canManage || !draft.scopeId || !eligible || (!canAdmin && !selected?.id)) { setMetadataLoading(false); return }
    setMetadataLoading(true)
    api.ticketMetadata(draft.integrationId, draft.projectKey).then((value) => { if (epoch === metadataEpoch.current) setMetadata(value) }, (cause) => { if (epoch === metadataEpoch.current) setMetadataError(message(cause)) }).finally(() => { if (epoch === metadataEpoch.current) setMetadataLoading(false) })
    return () => { metadataEpoch.current += 1 }
  }, [canAdmin, canManage, draft.integrationId, draft.projectKey, draft.scope, draft.scopeId, eligible, loading, selected?.id])

  useEffect(() => {
    const epoch = ++mappingEpoch.current
    setMappings([])
    setMappingError(null)
    if (loading || !canManage || !draft.scopeId) { setMappingLoading(false); return }
    setMappingLoading(true)
    api.listTicketMappings(draft.scope, draft.scopeId).then((value) => { if (epoch === mappingEpoch.current) setMappings(value) }, (cause) => { if (epoch === mappingEpoch.current) setMappingError(message(cause)) }).finally(() => { if (epoch === mappingEpoch.current) setMappingLoading(false) })
    return () => { mappingEpoch.current += 1 }
  }, [canManage, draft.scope, draft.scopeId, loading])

  function update(value: Partial<Draft>) {
    if ((value.integrationId !== undefined && value.integrationId !== draft.integrationId) || (value.projectKey !== undefined && value.projectKey !== draft.projectKey)) { metadataEpoch.current++; setMetadata(null); setMetadataLoading(true) }
    setDraft((current) => ({ ...current, ...value })); setNotice('')
  }
  function changeScope(scope: Draft['scope'], scopeId = scope === draft.scope ? draft.scopeId : scopes[scope][0]?.id ?? '') {
    if (scope === draft.scope && scopeId === draft.scopeId) return
    mappingEpoch.current++; setSelected(null); setMappings([]); setError(null); setMappingError(null)
    setDraft(blank(eligible ? draft.integrationId : active[0]?.id, scopeId, scope)); setNotice('')
  }
  function choose(mapping: TicketMapping) {
    if (selected?.id === mapping.id) return
    setSelected(mapping)
    setDraft({ ...mapping })
    setError(null)
    setNotice('')
  }
  async function save() {
    if (saveDisabled) return
    setBusy(true); setError(null)
    try {
      const saved = selected ? await api.updateTicketMapping(selected, draft) : await api.createTicketMapping(draft)
      setMappings((items) => selected ? items.map((item) => item.id === saved.id ? saved : item) : [...items, saved]); setSelected(saved); setDraft({ ...saved }); setNotice('Ticket mapping saved.')
    } catch (cause) { setError(message(cause)) } finally { setBusy(false) }
  }
  async function remove() {
    if (!canAdmin || !selected || busy) return
    setBusy(true); setError(null)
    try { await api.deleteTicketMapping(selected); setMappings((items) => items.filter((item) => item.id !== selected.id)); setSelected(null); setDraft(blank(active[0]?.id, draft.scopeId, draft.scope)); setNotice('Ticket mapping removed.') } catch (cause) { setError(message(cause)) } finally { setBusy(false) }
  }
  const provider = providers.find((item) => item.provider === integrations.find((item) => item.id === draft.integrationId)?.provider)
  // Jira mappings have their own settings surface. A current Jira connection is
  // enough to route those rows there; a missing or archived native connection
  // remains visible so its stale target can be diagnosed rather than hidden.
  const visibleMappings = mappings.filter((mapping) => !isJira(knownIntegrations.find((item) => item.id === mapping.integrationId)?.provider ?? ''))
  const selectedDestination = selected ? ticketDestination(selected, integrations, providers) : null
  const selectedDestinationUnavailable = Boolean(selected && !selectedDestination)
  const hasOtherScopes = scopes.engagement.length + scopes.project.length > (draft.scopeId ? 1 : 0)
  const saveDisabled = !canAdmin || busy || mappingLoading || Boolean(mappingError) || !eligible || selectedDestinationUnavailable ||
    !draft.scopeId || !draft.projectKey || !draft.issueType || metadataLoading || !metadata?.projects.some((item) => item.id === draft.projectKey) ||
    !metadata.issueTypes.some((item) => item.id === draft.issueType)
  const choices = (items: Array<{ id: string; name: string }>) => items.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)
  const selectClass = 'w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary'
  if (loading) return <Spinner label="Loading ticket providers…" />
  if (error && role === undefined) return <div className="space-y-3"><TicketReturnLink /><ErrorState message={error} /><Button variant="secondary" onClick={() => setReload((value) => value + 1)}>Retry</Button></div>
  if (!canManage) return <EmptyState icon={Tag01} title="Ticket settings require integration access" hint="Ask a tenant administrator or integration administrator to configure ticket destinations." />
  return <div className="min-w-0 space-y-4 wrap-anywhere">
    <header className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="text-lg font-semibold text-primary">Tickets</h2><p className="mt-1 text-sm text-secondary">Create tickets from an approved preview. Provider changes produce proposals for human review.</p></div><Button variant="secondary" disabled={busy} onClick={() => { setReload((value) => value + 1); setNotice('') }}><RefreshCw01 className="size-4" />Refresh</Button></header>
    <nav aria-label="Ticket setup" className="flex flex-wrap items-center gap-x-5 gap-y-1 text-sm font-medium text-brand-secondary">
      <TicketReturnLink />
      {canAdmin && <Link className="inline-flex min-h-9 items-center gap-1.5 hover:underline" to="/settings/integrations/ci?group=ticketing"><Link01 className="size-4" />Manage connections and credentials</Link>}
      <Link className="inline-flex min-h-9 items-center hover:underline" to={{ pathname: '/settings/integrations/jira', search }} state={state}>Jira settings</Link>
    </nav>
    {error && <ErrorState message={error} />}{metadataError && <ErrorState message={metadataError} />}{notice && <p role="status" className="text-sm text-success-primary">{notice}</p>}
    {!error && !active.length && <div className="space-y-1 rounded-lg border border-secondary bg-secondary/40 p-4 text-sm">
      <h3 className="font-semibold text-primary">{integrations.length ? 'No enabled ticket provider connections' : 'No ticket provider connections'}</h3>
      <p className="text-secondary">{canAdmin
        ? 'Test and enable a connection, then map an engagement or project to its ticket destination.'
        : 'Ask a tenant administrator to add and enable a ticket destination.'}</p>
    </div>}
    {(active.length > 0 || visibleMappings.length > 0 || hasOtherScopes || requested.missing || mappingError) && <Card title={active.length ? 'Ticket mappings' : 'Saved mappings'} bodyClass="space-y-4">
      {!canAdmin && <p className="text-sm text-tertiary">Only tenant administrators can create or change ticket destinations. Existing mappings remain visible.</p>}
      <div className="grid grid-cols-1 items-start gap-3 md:grid-cols-2"><Field label="Scope"><select aria-label="Ticket mapping scope" className={selectClass} value={draft.scope} disabled={busy} onChange={(event) => changeScope(event.target.value === 'project' ? 'project' : 'engagement')}><option value="engagement">Engagement</option><option value="project">Project</option></select></Field><Field label="Scope target"><select aria-label="Ticket scope target" className={selectClass} value={draft.scopeId} disabled={busy} onChange={(event) => changeScope(draft.scope, event.target.value)}><option value="">Select scope</option>{choices(scopes[draft.scope])}</select></Field></div>
      {!draft.scopeId && requested.missing && <p role="alert" className="text-sm text-error-primary">The requested scope is unavailable. Select a scope target to continue.</p>}
      {draft.scope === 'project' && <ProjectTicketsHint project={scopes.project.find((item) => item.id === draft.scopeId)} />}
      {mappingError ? <ErrorState message={mappingError} /> : mappingLoading ? <Spinner label="Loading ticket mappings…" /> : visibleMappings.length ? <ul aria-label="Saved ticket mappings" className="flex flex-wrap gap-2">{visibleMappings.map((mapping) => <li key={mapping.id} className="min-w-0 max-w-full"><Button variant="secondary" className="max-w-full text-left wrap-anywhere" aria-pressed={selected?.id === mapping.id} disabled={busy} onClick={() => choose(mapping)}>{ticketDestinationLabel(mapping, integrations, providers)}</Button></li>)}</ul> : <p className="text-sm text-tertiary">No mappings for this scope.</p>}
      {(selected || (canAdmin && active.length > 0 && draft.scopeId && !mappingError)) && <>
        <fieldset disabled={!canAdmin || busy || mappingLoading || selectedDestinationUnavailable || !eligible} className="grid min-w-0 grid-cols-1 items-start gap-3 border-t border-secondary pt-4 md:grid-cols-2"><legend className="sr-only">Ticket destination</legend>
        <Field label="Connection"><select aria-label="Ticket connection" className={selectClass} value={draft.integrationId} disabled={!!selected} onChange={(event) => update({ integrationId: event.target.value, projectKey: '', issueType: '', priorityMap: {}, labels: [], fieldValues: {} })}>{selectedDestinationUnavailable && <option value={draft.integrationId}>Connection unavailable</option>}{integrations.map((item) => <option disabled={!item.enabled} key={item.id} value={item.id}>{item.name} · {item.endpoint}{item.enabled ? '' : ' (disabled)'}</option>)}</select></Field>
        <p className="self-end text-sm text-secondary">{provider?.description}</p>
        {selected && (selectedDestination ? <p role="status" className="md:col-span-2 text-sm text-secondary">Saved destination: {selectedDestination.provider} · {selectedDestination.connection} · {selectedDestination.endpoint} · {selectedDestination.mapping}</p> : <p role="alert" className="md:col-span-2 text-sm text-error-primary">This saved mapping no longer resolves to a provider connection. Its destination was {selected.projectKey} · {selected.issueType}. {canAdmin ? 'Enable a connection to create a replacement mapping.' : 'Ask a tenant administrator to replace the mapping.'}</p>)}
        {selectedDestination && !eligible && <p role="alert" className="md:col-span-2 text-sm text-warning-primary">This connection is disabled. Test and enable it before editing the mapping.</p>}
        {provider?.secretFields.length === 0 && <p className="md:col-span-2 text-sm text-secondary">Uses the SCM connector for this tenant and forge host. Configure its credential in source-control settings.</p>}
        {metadataLoading && <div className="md:col-span-2"><Spinner label="Discovering ticket metadata…" /></div>}
        <Field label="Provider project or repository"><select aria-label="Provider project" className={selectClass} disabled={metadataLoading || !metadata} value={draft.projectKey} onChange={(event) => update({ projectKey: event.target.value, issueType: '', priorityMap: {}, fieldValues: {} })}><option value="">Select destination</option>{choices(metadata?.projects ?? [])}</select></Field>
        <Field label="Issue type"><select aria-label="Provider issue type" className={selectClass} disabled={metadataLoading || !metadata} value={draft.issueType} onChange={(event) => update({ issueType: event.target.value })}><option value="">Select type</option>{choices(metadata?.issueTypes ?? [])}</select></Field>
        {metadata?.securityPolicy && <p role="status" className="md:col-span-2 text-sm text-secondary">{privacy[metadata.securityPolicy] ?? 'The provider must verify its configured access policy before writing.'}</p>}
        <Field label="Data class"><select aria-label="Ticket data class" className={selectClass} value={draft.dataClass} onChange={(event) => update({ dataClass: event.target.value as Draft['dataClass'] })}><option value="signal">Signal</option><option value="summary">Summary</option><option value="detail">Detail</option></select></Field>
        <Field label="Ticket language"><select aria-label="Ticket language" className={selectClass} value={draft.locale} onChange={(event) => update({ locale: event.target.value === 'vi' ? 'vi' : 'en' })}><option value="en">English</option><option value="vi">Tiếng Việt</option></select></Field>
        <Field label="Summary template" hint="Leave blank to use the governed default."><Input value={draft.summaryTemplate} onChange={(event) => update({ summaryTemplate: event.target.value })} /></Field><Field label="Description template" hint="Leave blank to use the governed default."><textarea aria-label="Ticket description template" className={selectClass} rows={3} value={draft.descriptionTemplate} onChange={(event) => update({ descriptionTemplate: event.target.value })} /></Field>
        <p className="md:col-span-2 text-xs text-tertiary">One ticket per finding. Provider updates create proposals for review. Reconcile uncertain requests before retrying them.</p>
        </fieldset>
      <div className="flex flex-wrap items-center gap-2 border-t border-secondary pt-4">
        {selected && canAdmin && <Button variant="danger" disabled={busy || mappingLoading} onClick={() => void remove()}><Trash01 className="size-4" />Delete mapping</Button>}
        <div className="ml-auto flex flex-wrap justify-end gap-2">
          {selected && canAdmin && active.length > 0 && <Button variant="secondary" disabled={busy || mappingLoading} onClick={() => { setSelected(null); setDraft(blank(active[0].id, draft.scopeId, draft.scope)); setError(null); setNotice('') }}>New mapping</Button>}
          <Button loading={busy} disabled={saveDisabled} onClick={() => void save()}>{selected ? 'Save ticket mapping' : 'Create ticket mapping'}</Button>
        </div>
      </div>
      </>}
    </Card>}
  </div>
}
