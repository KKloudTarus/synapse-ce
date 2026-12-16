import { Link01, LinkExternal02, RefreshCw01, Send01, Trash01 } from '@untitledui/icons'
import { useEffect, useId, useRef, useState } from 'react'
import { Button, ErrorState, Input, Spinner } from '../../../components/ui'
import { api, type FindingTickets, type TicketIntent, type TicketPreview } from '../../../lib/api'
import { newIdempotencyKey } from '../../../lib/api/client'
import { canTriage } from '../../../lib/roles'
import { disabledTicketConnectionMessage, ticketDestination, ticketDestinationLabel } from '../../../lib/ticket-destinations'
import type { Integration, IntegrationProviderDescriptor } from '../../../lib/types'
import { TicketSetup } from '../../Settings/TicketProviderNavigation'
import { previewDestination, TicketPreviewView } from './TicketPreviewView'
import { isProjectTicketScope, TicketObservations, type TicketFindingScope } from './TicketObservations'

const message = (cause: unknown) => cause instanceof Error ? cause.message : 'The ticket request failed.'

/** A finding-local view of durable ticket intents. A preview is mandatory before each submit. */
export function TicketsPanel({ findingId, findingTitle, ...scope }: TicketFindingScope & { findingId: string; findingTitle?: string }) {
  const scopeKey = isProjectTicketScope(scope) ? `project:${scope.projectKey}` : `engagement:${scope.engagementId}`
  const headingId = useId()
  const [data, setData] = useState<FindingTickets | null>(null); const [role, setRole] = useState<string>('')
  const [mappingId, setMappingId] = useState(''); const [preview, setPreview] = useState<TicketPreview | null>(null); const [url, setURL] = useState('')
  const [loading, setLoading] = useState(true); const [busy, setBusy] = useState(false); const [error, setError] = useState<string | null>(null); const [notice, setNotice] = useState<string | null>(null)
  const [destinations, setDestinations] = useState<{ integrations: Integration[]; providers: IntegrationProviderDescriptor[]; error: string | null; loading: boolean }>({ integrations: [], providers: [], error: null, loading: true })
  const submission = useRef<{ mappingId: string; digest: string; key: string } | null>(null)
  const generation = useRef(0)
  const destinationLoad = useRef(0)
  const identity = useRef({ scopeKey, findingId })
  identity.current = { scopeKey, findingId }
  const allowed = canTriage(role)
  const canRetry = role === 'admin'
  const isCurrent = (value: number) => value === generation.current && identity.current.scopeKey === scopeKey && identity.current.findingId === findingId
  async function load() {
    const current = ++generation.current
    const destinationCurrent = ++destinationLoad.current
    setLoading(true); setError(null); setPreview(null); setDestinations({ integrations: [], providers: [], error: null, loading: true })
    const destinationRequest = Promise.all([api.listIntegrations(), api.listIntegrationProviders()])
    void destinationRequest.then(([integrations, providers]) => { if (destinationCurrent === destinationLoad.current && identity.current.scopeKey === scopeKey && identity.current.findingId === findingId) setDestinations({ integrations, providers, error: null, loading: false }) }, (cause) => { if (destinationCurrent === destinationLoad.current && identity.current.scopeKey === scopeKey && identity.current.findingId === findingId) setDestinations({ integrations: [], providers: [], error: message(cause), loading: false }) })
    try { const ticketRequest = isProjectTicketScope(scope) ? api.projectSourceFindingTickets(scope.projectKey, findingId) : api.findingTickets(scope.engagementId, findingId); const [tickets, me] = await Promise.all([ticketRequest, api.me()]); if (!isCurrent(current)) return; setData(tickets); setRole(me?.role ?? ''); setMappingId((value) => tickets.mappings.some((mapping) => mapping.id === value) ? value : tickets.mappings[0]?.id ?? '') } catch (cause) { if (isCurrent(current)) setError(message(cause)) } finally { if (isCurrent(current)) setLoading(false) }
  }
  useEffect(() => { setData(null); setRole(''); setMappingId(''); setURL(''); setBusy(false); setNotice(null); submission.current = null; void load() }, [scopeKey, findingId])

  async function previewTicket() {
    if (!mappingId || !allowed || !destinationReady || busy) return
    const current = generation.current
    setBusy(true); setError(null); setNotice(null); setPreview(null)
    try {
      const next = isProjectTicketScope(scope)
        ? await api.previewProjectSourceFindingTicket(scope.projectKey, findingId, mappingId)
        : await api.previewTicket(scope.engagementId, findingId, mappingId)
      if (isCurrent(current)) setPreview(next)
    } catch (cause) {
      if (isCurrent(current)) setError(message(cause))
    } finally {
      if (isCurrent(current)) setBusy(false)
    }
  }

  async function submit() {
    if (!canSubmit || !preview) return
    const current = generation.current
    const { digest } = preview
    const previous = submission.current
    const key = previous?.mappingId === mappingId && previous.digest === digest ? previous.key : newIdempotencyKey()
    submission.current = { mappingId, digest, key }
    setBusy(true); setError(null)
    try {
      const intent = isProjectTicketScope(scope)
        ? await api.submitProjectSourceFindingTicket(scope.projectKey, findingId, mappingId, digest, key)
        : await api.submitTicket(scope.engagementId, findingId, mappingId, digest, key)
      if (!isCurrent(current)) return
      setData((value) => value ? { ...value, intents: [intent, ...value.intents.filter((item) => item.id !== intent.id)] } : value)
      setNotice('Ticket request recorded. Its durable intent will complete or remain recoverable.')
      setPreview(null)
      submission.current = null
    } catch (cause) {
      if (isCurrent(current)) setError(message(cause))
    } finally {
      if (isCurrent(current)) setBusy(false)
    }
  }

  async function addLink() { if (!url.trim()) return; const current = generation.current; setBusy(true); setError(null); try { const link = isProjectTicketScope(scope) ? await api.linkProjectSourceFindingTicket(scope.projectKey, findingId, url.trim()) : await api.linkTicket(scope.engagementId, findingId, url.trim()); if (!isCurrent(current)) return; setData((value) => value ? { ...value, links: [link, ...value.links.filter((existing) => existing.id !== link.id)] } : value); setURL(''); setNotice('Ticket link added.') } catch (cause) { if (isCurrent(current)) setError(message(cause)) } finally { if (isCurrent(current)) setBusy(false) } }
  async function unlink(linkId: string) { const current = generation.current; setBusy(true); setError(null); try { if (isProjectTicketScope(scope)) await api.unlinkProjectSourceFindingTicket(scope.projectKey, findingId, linkId); else await api.unlinkTicket(scope.engagementId, findingId, linkId); if (!isCurrent(current)) return; setData((value) => value ? { ...value, links: value.links.filter((link) => link.id !== linkId) } : value); setNotice('Ticket link removed.') } catch (cause) { if (isCurrent(current)) setError(message(cause)) } finally { if (isCurrent(current)) setBusy(false) } }
  async function replacedIntent(intent: TicketIntent, kind: 'reconcile' | 'retry', reason = '') { const current = generation.current; const currentIdentity = { scopeKey, findingId }; setBusy(true); setError(null); try { const next = kind === 'reconcile' ? await api.reconcileTicketIntent(intent) : await api.retryTicketIntent(intent, reason); if (!isCurrent(current)) return; setData((value) => value ? { ...value, intents: value.intents.map((item) => item.id === next.id ? next : item) } : value); setNotice(kind === 'reconcile' ? (next.state === 'uncertain' ? 'Reconciliation completed. The provider did not confirm a single match.' : 'Reconciliation completed.') : 'Retry queued with duplicate-risk acknowledgement.'); if (kind === 'reconcile' && next.state === 'done') { await load(); if (identity.current.scopeKey === currentIdentity.scopeKey && identity.current.findingId === currentIdentity.findingId) setBusy(false); return } } catch (cause) { if (isCurrent(current)) setError(message(cause)) } finally { if (isCurrent(current)) setBusy(false) } }
  if (loading) return <div className="rounded-lg border border-secondary bg-primary p-3"><Spinner label="Loading ticket links…" /></div>
  const selectedMapping = data?.mappings.find((mapping) => mapping.id === mappingId)
  const selectedDestination = selectedMapping ? ticketDestination(selectedMapping, destinations.integrations, destinations.providers) : null
  const destinationReady = !destinations.loading && !destinations.error && Boolean(selectedDestination)
  const canSubmit = allowed && !busy && destinationReady && selectedDestination?.enabled && Boolean(preview?.provider?.trim() && preview.endpoint?.trim() && preview.digest?.trim())
  return (
    <section aria-labelledby={headingId} className="@container min-w-0 space-y-4 rounded-lg border border-secondary bg-primary p-4 wrap-anywhere shadow-2xs">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0">
          <h3 id={headingId} className="text-sm font-semibold text-primary">Tickets</h3>
          <p className="text-sm text-secondary">{findingTitle || findingId}</p>
        </div>
        <Button variant="ghost" className="px-2 py-1" aria-label="Refresh tickets" disabled={busy} onClick={() => { setNotice(null); void load() }}>
          <RefreshCw01 className="size-4" />
        </Button>
      </div>
      {error && <ErrorState message={error} />}
      {notice && <p role="status" className="text-xs text-success-primary">{notice}</p>}
      {data && <>
        {!allowed && <p className="text-xs text-tertiary">Ticket links are visible. Someone with triage access must preview or submit a ticket.</p>}
        <div className="grid grid-cols-1 items-start gap-4 border-t border-secondary pt-3 @2xl:grid-cols-2">
          <div className="min-w-0 space-y-2">
            <label htmlFor={`ticket-link-${findingId}`} className="block text-sm font-medium text-secondary">Add an existing ticket link</label>
            <div className="flex gap-2">
              <Input id={`ticket-link-${findingId}`} type="url" className="min-w-0" value={url} disabled={!allowed || busy} placeholder="https://jira.example/browse/SEC-123" onChange={(event) => setURL(event.target.value)} />
              <Button className="shrink-0 whitespace-nowrap" variant="secondary" disabled={!allowed || busy || !url.trim()} onClick={() => void addLink()}><Link01 className="size-4" /> Link</Button>
            </div>
            <Links links={data.links} busy={busy} canEdit={allowed} onUnlink={unlink} />
          </div>
          <div className="min-w-0 space-y-2">
            {data.mappings.length ? <>
              <label htmlFor={`ticket-mapping-${findingId}`} className="block text-sm font-medium text-secondary">Ticket mapping</label>
              <select
                id={`ticket-mapping-${findingId}`}
                value={mappingId}
                disabled={busy}
                onChange={(event) => { generation.current++; setMappingId(event.target.value); setPreview(null); setError(null); setNotice(null) }}
                className="w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 text-sm text-primary"
              >
                {data.mappings.map((mapping) => <option key={mapping.id} value={mapping.id}>{ticketDestinationLabel(mapping, destinations.integrations, destinations.providers)}</option>)}
              </select>
              {destinations.loading ? <p role="status" className="text-xs text-tertiary">Loading ticket destination details…</p>
                : destinations.error ? <p role="alert" className="text-xs text-error-primary">Ticket destination details are unavailable. Refresh before previewing.</p>
                : !selectedDestination ? <p role="alert" className="text-xs text-error-primary">The selected mapping no longer resolves to a provider connection. Previewing is disabled.</p>
                : !preview && <p className="wrap-anywhere text-xs text-secondary">Destination: {selectedDestination.provider} · {selectedDestination.connection} · {selectedDestination.endpoint}</p>}
              {selectedDestination && !selectedDestination.enabled && <p role="alert" className="text-sm text-warning-primary">{disabledTicketConnectionMessage}</p>}
              <Button variant="secondary" disabled={busy || !allowed || !destinationReady} onClick={() => void previewTicket()}>Preview ticket</Button>
            </> : <TicketSetup role={role} origin={{ ...scope, findingId }} />}
          </div>
        </div>
        {preview && <div className="space-y-3">
          <TicketPreviewView preview={preview} />
          <div role="group" aria-label="Ticket submission" className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 text-sm">
              <p className="font-medium text-primary">{findingTitle || findingId}</p>
              {preview.provider && preview.endpoint && <p className="text-secondary">{[preview.provider, preview.endpoint, previewDestination(preview)].filter(Boolean).join(' · ')}</p>}
              {preview.provider && preview.endpoint && !preview.digest && <p role="alert" className="text-error-primary">This preview is incomplete. Preview the ticket again.</p>}
            </div>
            <Button disabled={!canSubmit} onClick={() => void submit()}><Send01 className="size-4" /> Submit ticket</Button>
          </div>
        </div>}
        <Intents intents={data.intents} busy={busy} allowed={allowed} canRetry={canRetry} onAction={replacedIntent} />
        <TicketObservations key={`${scopeKey}:${findingId}`} {...scope} findingId={findingId} />
      </>}
    </section>
  )
}

function Links({ links, busy, canEdit, onUnlink }: { links: FindingTickets['links']; busy: boolean; canEdit: boolean; onUnlink: (id: string) => void }) {
  if (!links.length) return <p className="text-xs text-tertiary">No linked tickets.</p>
  return <ul className="space-y-1" aria-label="Linked tickets">{links.map((link) => <li key={link.id} className="flex items-center justify-between gap-2 text-sm"><a href={link.externalUrl} target="_blank" rel="noreferrer" className="inline-flex min-w-0 items-center gap-1 text-brand-secondary hover:underline"><span className="truncate">{link.externalId || link.externalUrl}</span><LinkExternal02 className="size-3 shrink-0" /></a>{canEdit && <Button variant="ghost" aria-label={`Remove ticket ${link.externalId || link.externalUrl}`} className="px-1.5 py-1" disabled={busy} onClick={() => onUnlink(link.id)}><Trash01 className="size-3.5" /></Button>}</li>)}</ul>
}

function Intents({ intents, busy, allowed, canRetry, onAction }: { intents: TicketIntent[]; busy: boolean; allowed: boolean; canRetry: boolean; onAction: (intent: TicketIntent, kind: 'reconcile' | 'retry', reason?: string) => void }) {
  const [retrying, setRetrying] = useState<string | null>(null)
  if (!intents.length) return null
  return <div className="space-y-3 border-t border-secondary pt-3">
    <h4 className="text-sm font-medium text-primary">Delivery intents</h4>
    {intents.map((intent) => <div key={intent.id} className="space-y-3 rounded-lg border border-secondary p-3 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium text-primary">{intent.state}{intent.errorCode ? ` · ${intent.errorCode}` : ''}</p>
        <span className="font-mono text-xs text-secondary">{intent.id}</span>
      </div>
      {intent.state === 'uncertain' && <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 grow basis-72 text-secondary">
          No single provider match was proven. Reconcile checks for the stored marker without creating another ticket.
        </div>
        <Button variant="secondary" disabled={!allowed || busy} onClick={() => { setRetrying(null); onAction(intent, 'reconcile') }}>Reconcile</Button>
      </div>}
      {(intent.state === 'failed' || intent.state === 'uncertain') && <div className="border-t border-secondary pt-3">
        {!canRetry
          ? <p className="text-secondary">Only a tenant administrator can retry a request because it may create a duplicate ticket.</p>
          : retrying === intent.id
            ? <RetryForm busy={busy} onCancel={() => setRetrying(null)} onRetry={(reason) => { setRetrying(null); onAction(intent, 'retry', reason) }} />
            : <div className="flex flex-wrap items-center gap-3">
                <p className="grow text-secondary">A retry may create a duplicate ticket.</p>
                <Button variant="ghost" disabled={busy} onClick={() => setRetrying(intent.id)}>Retry…</Button>
              </div>}
      </div>}
    </div>)}
  </div>
}

function RetryForm({ busy, onCancel, onRetry }: { busy: boolean; onCancel: () => void; onRetry: (reason: string) => void }) {
  const [ack, setAck] = useState(false)
  const [reason, setReason] = useState('')
  const reasonId = useId()
  return <div className="space-y-3">
    <p className="text-error-primary">Retry can create a duplicate ticket if the provider accepted the original request before a crash or timeout.</p>
    <div className="space-y-1.5">
      <label htmlFor={reasonId} className="block font-medium text-secondary">Retry reason</label>
      <Input id={reasonId} disabled={busy} value={reason} placeholder="Reason for retry" onChange={(event) => setReason(event.target.value)} />
    </div>
    <label className="flex min-h-9 items-center gap-2 text-secondary"><input type="checkbox" disabled={busy} checked={ack} onChange={(event) => setAck(event.target.checked)} /> I understand the residual duplicate risk.</label>
    <div className="flex flex-wrap gap-2">
      <Button variant="danger" disabled={busy || !ack || !reason.trim()} onClick={() => onRetry(reason.trim())}>Retry ticket request</Button>
      <Button variant="ghost" disabled={busy} onClick={onCancel}>Cancel</Button>
    </div>
  </div>
}
