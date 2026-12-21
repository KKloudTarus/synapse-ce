import { Link } from 'react-router-dom'
import { useEffect, useMemo, useRef, useState } from 'react'
import { AlertTriangle, CheckCircle, File06, LinkExternal02, Trash01 } from '@untitledui/icons'
import { Button, ErrorState, Spinner } from '../../../components/ui'
import { ConfirmDialog } from '../../../components/synapse/ConfirmDialog'
import { api } from '../../../lib/api'
import { documentsApi, type DocumentIntent, type DocumentLink, type DocumentSourceKind } from '../../../lib/api/documents'
import { integrationsApi } from '../../../lib/api/integrations'
import type { AssessmentCycleSummary, Integration } from '../../../lib/types'
import { canManageIntegrations, isAdminRole } from '../../../lib/roles'
import { DocumentSchedulePanel, DocumentSelect } from './DocumentSchedulePanel'

const documentProviders = new Set(['confluence-cloud', 'confluence-dc', 'google-drive', 'sharepoint', 'onedrive', 's3-compatible', 'notion'])
const destinationManagedSnapshotProfile = 'destination_managed_snapshot_v1'
const terminalStates = new Set(['done', 'failed', 'uncertain'])
const cyclePageLimit = 100
const maxCyclePages = 3
const intentStoragePrefix = 'synapse.document-publication.intent'

type ProjectContext = { id: string; key: string }
export type DocumentSourceOption = { kind: DocumentSourceKind; sourceRef: string; label: string }

export type DocumentPublishingPanelProps =
  | { engagementId: string; project?: never }
  | { engagementId?: never; project: ProjectContext }

function requestKey(prefix: string): string {
  const suffix = typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(36).slice(2)}`
  return `${prefix}-${suffix}`
}

function shortHash(value: string): string {
  return value.length > 16 ? `${value.slice(0, 12)}…${value.slice(-4)}` : value
}

function message(cause: unknown): string {
  return cause instanceof Error ? cause.message : 'The document request could not be completed.'
}

function isPublishableDocumentIntegration(item: Integration): boolean {
  if (!documentProviders.has(item.provider) || !item.enabled || item.archived || !item.credentialConfigured) return false
  const { space, read_group, data_class, publication_profile } = item.config ?? {}
  if (!item.id || data_class !== 'detail' || ![space, read_group].every((value) =>
    typeof value === 'string' && value.trim() && new TextEncoder().encode(value).length <= 255)) return false
  return item.provider === 'notion' ? publication_profile === destinationManagedSnapshotProfile : !publication_profile
}

function isDestinationManagedSnapshot(link: DocumentLink): boolean {
  return link.accessProfile === destinationManagedSnapshotProfile
}

function isDestinationManagedIntent(intent: DocumentIntent): boolean {
  return intent.accessProfile === destinationManagedSnapshotProfile
}

function intentStorageKey(tenantID: string | undefined, userID: string | undefined, scope: 'engagement' | 'project', scopeID: string): string | null {
  if (!tenantID || !userID || !scopeID) return null
  return `${intentStoragePrefix}:${encodeURIComponent(tenantID)}:${encodeURIComponent(userID)}:${scope}:${encodeURIComponent(scopeID)}`
}

function storedIntentID(key: string | null): string | null {
  if (!key || typeof window === 'undefined') return null
  try {
    const value = window.sessionStorage.getItem(key)
    return value ? value : null
  } catch {
    return null
  }
}

function storeIntentID(key: string | null, intentID: string | null): void {
  if (!key || typeof window === 'undefined') return
  try {
    if (intentID) window.sessionStorage.setItem(key, intentID)
    else window.sessionStorage.removeItem(key)
  } catch {
    // Session storage is only a convenience for restoring the read-only status view.
  }
}

function statusOf(cause: unknown): number | undefined {
  const status = (cause as { status?: unknown } | null)?.status
  return typeof status === 'number' ? status : undefined
}

function projectSources(project: ProjectContext, cycles: AssessmentCycleSummary[]): DocumentSourceOption[] {
	const result: DocumentSourceOption[] = [{ kind: 'project_quality_summary', sourceRef: `project:${project.id}`, label: 'Project quality summary' }]
  for (const cycle of cycles) {
    if (cycle.projectId === project.id && cycle.status === 'completed' && cycle.activeClosureManifestId) {
      result.push({ kind: 'assessment_closure_report', sourceRef: `assessment-cycle:${cycle.id}`, label: `Closure report · ${cycle.name}` })
    }
  }
  return result
}

async function currentProjectCycles(projectID: string): Promise<{ items: AssessmentCycleSummary[]; incomplete: boolean }> {
  const items: AssessmentCycleSummary[] = []
  let cursor = ''
  for (let page = 0; page < maxCyclePages; page++) {
    const result = await api.listAssessmentCycles({ boundaryKind: 'project', limit: cyclePageLimit, cursor })
    items.push(...result.items.filter((cycle) => cycle.projectId === projectID && cycle.status === 'completed' && Boolean(cycle.activeClosureManifestId)))
    if (!result.nextCursor) return { items, incomplete: false }
    cursor = result.nextCursor
  }
  return { items, incomplete: true }
}

export function DocumentPublishingPanel({ engagementId, project }: DocumentPublishingPanelProps) {
  const isProject = project !== undefined
  const scopeID = project?.id ?? engagementId ?? ''
  const baseSources = useMemo<DocumentSourceOption[]>(() => project
    ? [{ kind: 'project_quality_summary', sourceRef: `project:${project.id}`, label: 'Project quality summary' }]
    : [{ kind: 'engagement_report', sourceRef: `engagement:${engagementId}`, label: 'Engagement report' }], [engagementId, project])
  const [links, setLinks] = useState<DocumentLink[]>([])
  const [integrations, setIntegrations] = useState<Integration[]>([])
  const [sources, setSources] = useState<DocumentSourceOption[]>(baseSources)
  const [selectedIntegration, setSelectedIntegration] = useState('')
  const [selectedSourceRef, setSelectedSourceRef] = useState(baseSources[0]?.sourceRef ?? '')
  const [role, setRole] = useState<string>()
  const canPublish = role === 'reviewer' || isAdminRole(role)
  const [connectionsFailed, setConnectionsFailed] = useState(false)
  const [retrying, setRetrying] = useState(false)
  const [cyclesIncomplete, setCyclesIncomplete] = useState(false)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [history, setHistory] = useState<{ link: DocumentLink; snapshots: DocumentIntent[] } | null>(null)
  const [historyLoading, setHistoryLoading] = useState<string | null>(null)
  const [historyError, setHistoryError] = useState<string | null>(null)
  const [pending, setPending] = useState<DocumentIntent | null>(null)
  const [purge, setPurge] = useState<DocumentLink | null>(null)
  const [pendingStorageKey, setPendingStorageKey] = useState<string | null>(null)
  const epoch = useRef(0)
  const pendingStorageKeyRef = useRef<string | null>(null)
  const intentGeneration = useRef(0)
  const connectionGeneration = useRef(0)
  const pendingNeedsPoll = pending !== null && !terminalStates.has(pending.state)
  const availableIntegrations = integrations.filter(isPublishableDocumentIntegration)
  const selectedIntegrationItem = availableIntegrations.find((item) => item.id === selectedIntegration)
  const sourceAvailable = sources.some((item) => item.sourceRef === selectedSourceRef)

  const setTrackedPending = (next: DocumentIntent | null) => {
    setPending(next)
    storeIntentID(pendingStorageKeyRef.current, next?.id ?? null)
  }

  const isCurrentIntentOperation = (current: number, storageKey: string | null, generation: number) =>
    current === epoch.current && storageKey === pendingStorageKeyRef.current && generation === intentGeneration.current

  const refreshIntegrations = async () => {
    const generation = ++connectionGeneration.current
    try {
      const items = await integrationsApi.listIntegrations()
      if (generation !== connectionGeneration.current) return
      setIntegrations(items)
      setConnectionsFailed(false)
      setSelectedIntegration((old) => old || items.find(isPublishableDocumentIntegration)?.id || '')
    } catch {
      if (generation !== connectionGeneration.current) return
      setIntegrations([])
      setConnectionsFailed(true)
    }
  }

  const refresh = async (current = epoch.current) => {
    try {
      const linksRequest = project ? documentsApi.listProjectDocuments(project.key) : documentsApi.listEngagementDocuments(engagementId ?? '')
      const [nextLinks, me] = await Promise.all([linksRequest, api.me(), refreshIntegrations()])
      if (current !== epoch.current) return
      const cycleResult = project && me?.features?.assessmentLifecycleRead !== false
        ? await currentProjectCycles(project.id)
        : { items: [] as AssessmentCycleSummary[], incomplete: false }
      if (current !== epoch.current) return
      const nextSources = project ? projectSources(project, cycleResult.items) : baseSources
      const nextPendingStorageKey = intentStorageKey(me?.tenantId, me?.id, isProject ? 'project' : 'engagement', scopeID)
      if (pendingStorageKeyRef.current !== nextPendingStorageKey) {
        intentGeneration.current++
        setPending(null)
        setBusy(false)
        setPurge(null)
      }
      pendingStorageKeyRef.current = nextPendingStorageKey
      setPendingStorageKey(nextPendingStorageKey)
      setLinks(nextLinks)
      setSources(nextSources)
      setCyclesIncomplete(cycleResult.incomplete)
      setRole(me?.role)
      setError(null)
    } catch (cause) {
      if (current === epoch.current) setError(message(cause))
    }
  }

  useEffect(() => {
    const current = ++epoch.current
    intentGeneration.current++
    pendingStorageKeyRef.current = null
    setPendingStorageKey(null)
    setPending(null)
    setBusy(false)
    setPurge(null)
    setHistory(null)
    setHistoryLoading(null)
    setHistoryError(null)
    setRole(undefined)
    setLinks([])
    setSources(baseSources)
    setSelectedSourceRef(baseSources[0]?.sourceRef ?? '')
    setSelectedIntegration('')
    setIntegrations([])
    setConnectionsFailed(false)
    setCyclesIncomplete(false)
    setRetrying(false)
    setLoading(true)
    void refresh(current).finally(() => {
      if (current === epoch.current) setLoading(false)
    })
    return () => {
      epoch.current += 1
      connectionGeneration.current += 1
    }
  }, [engagementId, project?.id, project?.key])

  useEffect(() => {
    if (!pendingStorageKey) return
    const intentID = storedIntentID(pendingStorageKey)
    if (!intentID) return
    const current = epoch.current
    const generation = intentGeneration.current
    let cancelled = false
    void documentsApi.documentIntent(intentID).then((next) => {
      if (cancelled || !isCurrentIntentOperation(current, pendingStorageKey, generation) || storedIntentID(pendingStorageKey) !== intentID) return
      setTrackedPending(next)
    }, (cause) => {
      if (cancelled || !isCurrentIntentOperation(current, pendingStorageKey, generation) || storedIntentID(pendingStorageKey) !== intentID) return
      const status = statusOf(cause)
      if (status === 404 || status === 403) {
        storeIntentID(pendingStorageKey, null)
        setPending(null)
        if (status === 403) setError('You no longer have access to this publication intent.')
        return
      }
      setError(message(cause))
    })
    return () => { cancelled = true }
  }, [pendingStorageKey])

  useEffect(() => {
    if (!pending || terminalStates.has(pending.state)) return
    let cancelled = false
    let remaining = 3
    const current = epoch.current
    const storageKey = pendingStorageKeyRef.current
    const generation = intentGeneration.current
    const poll = async () => {
      if (!isCurrentIntentOperation(current, storageKey, generation)) return
      try {
        const next = await documentsApi.documentIntent(pending.id)
        if (cancelled || !isCurrentIntentOperation(current, storageKey, generation)) return
        setTrackedPending(next)
        if (!terminalStates.has(next.state) && --remaining > 0) window.setTimeout(() => { void poll() }, 1500)
        else if (next.state === 'done') void refresh(current)
      } catch (cause) {
        if (!cancelled && isCurrentIntentOperation(current, storageKey, generation)) setError(message(cause))
      }
    }
    const timer = window.setTimeout(() => { void poll() }, 1500)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [pending?.id, pendingNeedsPoll])

  async function publish() {
    const source = sources.find((item) => item.sourceRef === selectedSourceRef)
    if (!canPublish || !selectedIntegrationItem || !source || busy) return
    const current = epoch.current
    const storageKey = pendingStorageKeyRef.current
    const generation = ++intentGeneration.current
    setBusy(true)
    setError(null)
    try {
      const result = await documentsApi.publish({ integrationId: selectedIntegration, sourceKind: source.kind, scopeId: scopeID, sourceRef: source.sourceRef, requestKey: requestKey('publish') })
      if (!isCurrentIntentOperation(current, storageKey, generation)) return
      setTrackedPending(result.intent ?? null)
      if (result.skipped || result.link) await refresh()
    } catch (cause) {
      if (isCurrentIntentOperation(current, storageKey, generation)) setError(message(cause))
    } finally {
      if (isCurrentIntentOperation(current, storageKey, generation)) setBusy(false)
    }
  }

  async function unpublish() {
    if (!purge || busy) return
    const current = epoch.current
    const storageKey = pendingStorageKeyRef.current
    const generation = ++intentGeneration.current
    setBusy(true)
    setError(null)
    try {
      const result = await documentsApi.unpublish(purge.id, requestKey('unpublish'))
      if (!isCurrentIntentOperation(current, storageKey, generation)) return
      setTrackedPending(result.intent ?? null)
      setPurge(null)
      if (result.skipped || result.link) await refresh()
    } catch (cause) {
      if (isCurrentIntentOperation(current, storageKey, generation)) setError(message(cause))
    } finally {
      if (isCurrentIntentOperation(current, storageKey, generation)) setBusy(false)
    }
  }

  async function loadSnapshots(link: DocumentLink) {
    if (historyLoading) return
    const current = epoch.current
    setHistory({ link, snapshots: [] })
    setHistoryLoading(link.id)
    setHistoryError(null)
    try {
      const snapshots = await documentsApi.listSnapshots(link.id)
      if (current !== epoch.current) return
      setHistory({ link, snapshots })
    } catch (cause) {
      if (current === epoch.current) setHistoryError(message(cause))
    } finally {
      if (current === epoch.current) setHistoryLoading(null)
    }
  }

  function toggleSnapshots(link: DocumentLink) {
    if (history?.link.id === link.id && !historyLoading) {
      setHistory(null)
      setHistoryError(null)
      return
    }
    void loadSnapshots(link)
  }

  async function resumePreparedPublication() {
    if (!pending || isDestinationManagedIntent(pending) || pending.state !== 'failed' || pending.errorCode !== 'provider_refused' || pending.action !== 'create' || busy) return
    const current = epoch.current
    const storageKey = pendingStorageKeyRef.current
    const generation = ++intentGeneration.current
    setBusy(true)
    setError(null)
    try {
      const next = await documentsApi.resumePreparedPublication(pending.id, pending.version)
      if (!isCurrentIntentOperation(current, storageKey, generation)) return
      setTrackedPending(next)
      await refresh()
    } catch (cause) {
      if (isCurrentIntentOperation(current, storageKey, generation)) setError(message(cause))
    } finally {
      if (isCurrentIntentOperation(current, storageKey, generation)) setBusy(false)
    }
  }

  async function refreshPendingStatus() {
    if (!pending || busy) return
    const current = epoch.current
    const storageKey = pendingStorageKeyRef.current
    const generation = ++intentGeneration.current
    setBusy(true)
    setError(null)
    try {
      const next = await documentsApi.documentIntent(pending.id)
      if (!isCurrentIntentOperation(current, storageKey, generation)) return
      setTrackedPending(next)
      if (next.state === 'done') await refresh(current)
    } catch (cause) {
      if (!isCurrentIntentOperation(current, storageKey, generation)) return
      const status = statusOf(cause)
      if (status === 404 || status === 403) {
        storeIntentID(storageKey, null)
        setPending(null)
        if (status === 403) setError('You no longer have access to this publication intent.')
        return
      }
      setError(message(cause))
    } finally {
      if (isCurrentIntentOperation(current, storageKey, generation)) setBusy(false)
    }
  }

  async function retry() {
    const current = epoch.current
    setRetrying(true)
    await (role ? refreshIntegrations() : refresh())
    if (current === epoch.current) setRetrying(false)
  }

  if (loading) return <Spinner label="Loading document publications…" />
  return (
    <section aria-labelledby="document-publishing-title" className="min-w-0 space-y-3 rounded-xl border border-secondary bg-primary p-4 [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <h3 id="document-publishing-title" className="text-sm font-semibold text-primary">Publish report</h3>
        <span className="text-sm text-secondary">{sources.length > 1 ? 'Project reports' : sources[0]?.label}</span>
      </div>
      {error && !purge && <ErrorState message={error} />}
      {!role && error && <Button variant="secondary" loading={retrying} onClick={() => void retry()}>Retry publications</Button>}
      {role && connectionsFailed ? (
        <div className="flex flex-wrap items-center gap-2 text-sm text-secondary">
          <span role="alert">Document connections could not be loaded.</span>
          <Button variant="secondary" loading={retrying} onClick={() => void retry()}>Retry connections</Button>
        </div>
      ) : role && !availableIntegrations.length ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg bg-secondary px-3 py-2 text-sm text-secondary">
          <p>{integrations.some((item) => documentProviders.has(item.provider))
            ? 'Check the document connection, credentials, sharing group and detail data class.'
            : 'Publishing a PDF requires a document connection.'}
            {!isAdminRole(role) && ' Ask an administrator to configure one.'}
          </p>
          {canManageIntegrations(role) && <Link className="inline-flex min-h-9 items-center font-semibold text-brand-secondary underline" to="/settings/integrations/ci?group=documentation">
            {isAdminRole(role) ? 'Set up document connections' : 'View document connections'}
          </Link>}
        </div>
      ) : null}
      {role && !canPublish && <p className="text-sm text-tertiary">A reviewer or administrator can publish reports and manage delivery schedules.</p>}
      {cyclesIncomplete && <p className="text-xs text-warning-primary">Only the first {maxCyclePages * cyclePageLimit} project cycles were checked. Use the cycle view before publishing a closure report if it is not listed.</p>}
      {canPublish && availableIntegrations.length > 0 && (
        <div className={`flex flex-wrap items-end gap-3 ${sources.length > 1 ? 'max-w-4xl' : 'max-w-xl'}`}>
          {isProject && (sources.length > 1 || !sourceAvailable) && (
            <DocumentSelect label="Report source" value={sourceAvailable ? selectedSourceRef : ''} onChange={(event) => setSelectedSourceRef(event.target.value)} disabled={busy}>
              {!sourceAvailable && <option disabled value="">Choose another report</option>}
              {sources.map((item) => <option key={item.sourceRef} value={item.sourceRef}>{item.label}</option>)}
            </DocumentSelect>
          )}
          <DocumentSelect label="Document connection" value={selectedIntegrationItem?.id ?? ''} onChange={(event) => setSelectedIntegration(event.target.value)} disabled={busy}>
            {!selectedIntegrationItem && <option disabled value="">Choose another connection</option>}
            {availableIntegrations.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
          </DocumentSelect>
          <Button className="min-h-11" loading={busy} onClick={() => void publish()} disabled={!selectedIntegrationItem || !sourceAvailable}>
            <File06 className="size-4" />Publish report
          </Button>
        </div>
      )}
      {canPublish && selectedIntegrationItem?.provider === 'notion' && <p role="note" className="rounded-md border border-warning-primary/30 bg-warning-primary/10 px-3 py-2 text-xs text-secondary">Notion uses destination-managed snapshot publishing. The workspace owner controls workspace, inherited, guest, and anonymous-link access. Synapse cannot verify the effective ACL; observing a missing public URL does not prove the page is private. Each republish creates a new page.</p>}
      {pending ? <div className="space-y-2 rounded-md bg-secondary px-3 py-2 text-xs text-secondary"><p>Publication intent {pending.state}{pending.errorCode ? ` (${pending.errorCode})` : ''}. Automatic status refresh is bounded; use Refresh status to check it again.</p><Button variant="secondary" className="px-2 py-1 text-xs" loading={busy} disabled={busy} onClick={() => void refreshPendingStatus()}>Refresh status</Button>{canPublish && !isDestinationManagedIntent(pending) && pending.state === 'failed' && pending.errorCode === 'provider_refused' && pending.action === 'create' ? <div className="flex flex-wrap items-center gap-2"><p>After destination access is fixed, Synapse verifies restricted sharing before any report content is uploaded.</p><Button variant="secondary" className="px-2 py-1 text-xs" loading={busy} disabled={busy} onClick={() => void resumePreparedPublication()}>Resume prepared publication</Button></div> : null}</div> : null}
      {links.length > 0 && <ul aria-label="Published reports" className="space-y-2">{links.map((link) => <li key={link.id} className="rounded-md border border-secondary px-3 py-2 text-xs"><div className="flex flex-wrap items-center justify-between gap-2"><div className="min-w-0"><div className="flex items-center gap-1.5 font-medium text-primary">{!link.retiredAt && (link.restrictionStatus === 'restriction_lost' || link.restrictionStatus === 'unverifiable') ? <AlertTriangle className="size-4 text-warning-primary" /> : <CheckCircle className="size-4 text-success" />}{link.retiredAt ? link.removalKind === 'trash' ? 'Moved to destination trash' : 'Unpublished' : isDestinationManagedSnapshot(link) && (link.restrictionStatus === 'restriction_lost' || link.restrictionStatus === 'unverifiable') ? <span role="status">Destination observation failed</span> : isDestinationManagedSnapshot(link) ? <span role="status">Destination-managed snapshot</span> : link.restrictionStatus === 'restriction_lost' ? <span role="status">Restricted sharing lost</span> : link.restrictionStatus === 'unverifiable' ? <span role="status">Sharing could not be verified</span> : 'Published'} · {link.remoteRevisionKind === 'opaque' ? `revision ${link.revision}` : `v${link.remoteVersion}`}</div>{!link.retiredAt && link.restrictionCheckedAt ? <p className="mt-1 text-tertiary">Last {isDestinationManagedSnapshot(link) ? 'destination' : 'sharing'} check: {new Date(link.restrictionCheckedAt).toLocaleString()}</p> : null}{isDestinationManagedSnapshot(link) ? <p role="note" className="mt-1 text-tertiary">Destination owner controls workspace, inherited, guest, and anonymous-link access. Synapse cannot verify the effective ACL; a missing public URL does not prove privacy.</p> : null}<p className="mt-1 truncate font-mono text-tertiary" title={link.contentHash}>{shortHash(link.contentHash)}</p></div><div className="flex flex-wrap items-center gap-1.5">{!link.retiredAt && link.remoteUrl ? <a className="inline-flex items-center gap-1 text-brand-secondary underline" href={link.remoteUrl} target="_blank" rel="noreferrer"><LinkExternal02 className="size-3" />Open</a> : null}{isDestinationManagedSnapshot(link) ? <Button variant="secondary" className="px-2 py-1 text-xs" onClick={() => toggleSnapshots(link)} disabled={historyLoading !== null}>{history?.link.id === link.id ? 'Hide publication history' : 'Publication history'}</Button> : null}{canPublish && !link.retiredAt ? <Button variant="secondary" className="px-2 py-1 text-xs" onClick={() => setPurge(link)} disabled={busy}><Trash01 className="size-3.5" />Unpublish</Button> : null}</div></div>{isDestinationManagedSnapshot(link) && history?.link.id === link.id ? <div className="mt-3 border-t border-secondary pt-2" aria-label={`Publication history for ${link.id}`}>{historyLoading === link.id ? <Spinner label="Loading publication history…" /> : historyError ? <ErrorState message={historyError} /> : history.snapshots.length ? <ul className="space-y-1 text-tertiary">{history.snapshots.map((snapshot) => <li key={snapshot.id}>{snapshot.remoteUrl ? <a className="text-brand-secondary underline" href={snapshot.remoteUrl} target="_blank" rel="noreferrer">Snapshot</a> : 'Snapshot'} · {new Date(snapshot.updatedAt || snapshot.createdAt).toLocaleString()} · {snapshot.contentHash ? shortHash(snapshot.contentHash) : 'digest unavailable'}{snapshot.remoteUrl === link.remoteUrl && snapshot.contentHash === link.contentHash ? ' · Current snapshot' : ''}</li>)}</ul> : <p className="text-tertiary">No retained snapshot history is available.</p>}</div> : null}</li>)}</ul>}
      {role && <DocumentSchedulePanel
        scope={isProject ? 'project' : 'engagement'}
        scopeID={scopeID}
        sources={sources}
        canManage={canPublish}
        canSetUp={isAdminRole(role)}
        publishableIntegrations={availableIntegrations}
        refreshIntegrations={refreshIntegrations}
      />}
      <ConfirmDialog open={purge !== null} title={purge && isDestinationManagedSnapshot(purge) ? 'Move current snapshot to trash' : 'Unpublish report'} description={purge && isDestinationManagedSnapshot(purge) ? 'Moves the current Notion snapshot to its recoverable Trash. Files may persist, older snapshots remain, and Synapse does not claim permanent purge.' : 'This permanently removes the page, its attachments, and its version history from the destination.'} confirmLabel={purge && isDestinationManagedSnapshot(purge) ? 'Move current snapshot to Trash' : 'Unpublish permanently'} busy={busy} error={error} onCancel={() => { if (!busy) setPurge(null) }} onConfirm={() => void unpublish()} />
    </section>
  )
}
