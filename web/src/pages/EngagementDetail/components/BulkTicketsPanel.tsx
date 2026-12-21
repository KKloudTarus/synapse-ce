import { useEffect, useRef, useState } from 'react'
import { Button, ErrorState, Spinner } from '../../../components/ui'
import { api, type TicketMapping, type TicketPreview } from '../../../lib/api'
import { newIdempotencyKey } from '../../../lib/api/client'
import { canTriage } from '../../../lib/roles'
import { disabledTicketConnectionMessage, ticketDestination, ticketDestinationLabel } from '../../../lib/ticket-destinations'
import type { Integration, IntegrationProviderDescriptor } from '../../../lib/types'
import { TicketSetup } from '../../Settings/TicketProviderNavigation'
import { previewDestination, TicketPreviewView } from './TicketPreviewView'

const message = (cause: unknown) => cause instanceof Error ? cause.message : 'Ticket preparation failed.'
const bulkLimit = 50

/** Bulk ticket creation snapshots and shows every selected provider-ready ticket before one submission. */
export function BulkTicketsPanel({ engagementId, findingIds, onDone }: { engagementId: string; findingIds: string[]; onDone: () => void }) {
  const [mappings, setMappings] = useState<TicketMapping[] | null>(null); const [role, setRole] = useState(''); const [mappingId, setMappingId] = useState('')
  const [previews, setPreviews] = useState<Array<{ findingId: string; preview: TicketPreview; requestKey: string }>>([]); const [busy, setBusy] = useState(false); const [error, setError] = useState<string | null>(null); const [notice, setNotice] = useState<string | null>(null)
  const [destinations, setDestinations] = useState<{ integrations: Integration[]; providers: IntegrationProviderDescriptor[]; error: string | null; loading: boolean }>({ integrations: [], providers: [], error: null, loading: true })
  const [refresh, setRefresh] = useState(0)
  const generation = useRef(0); const destinationLoad = useRef(0); const selection = useRef(findingIds); selection.current = findingIds; const selectionKey = findingIds.join('\u001f')
  useEffect(() => {
    const current = ++generation.current
    const destinationCurrent = ++destinationLoad.current
    setMappings(null); setRole(''); setMappingId(''); setPreviews([]); setBusy(false); setError(null); setNotice(null); setDestinations({ integrations: [], providers: [], error: null, loading: true })
    const selectedFindings = selection.current
    if (selectedFindings.length === 0) { setMappings([]); setError('Select at least one finding before preparing tickets.'); return }
    if (selectedFindings.length > bulkLimit) { setMappings([]); setError(`Select no more than ${bulkLimit} findings for one ticket batch.`); return }
    Promise.all([api.findingTickets(engagementId, selectedFindings[0]), api.me()]).then(([tickets, me]) => {
      if (current === generation.current) { setMappings(tickets.mappings); setMappingId(tickets.mappings[0]?.id ?? ''); setRole(me?.role ?? '') }
    }, (cause) => { if (current === generation.current) setError(message(cause)) })
    Promise.all([api.listIntegrations(), api.listIntegrationProviders()]).then(([integrations, providers]) => {
      if (destinationCurrent === destinationLoad.current) setDestinations({ integrations, providers, error: null, loading: false })
    }, (cause) => { if (destinationCurrent === destinationLoad.current) setDestinations({ integrations: [], providers: [], error: message(cause), loading: false }) })
    return () => {
      generation.current += 1
      destinationLoad.current += 1
    }
  }, [engagementId, selectionKey, refresh])
  async function prepare() { if (!mappingId || !allowed || busy || !destinationReady || findingIds.length === 0 || findingIds.length > bulkLimit) return; const current = generation.current; const selectedMapping = mappingId; const selectedFindings = [...findingIds]; setBusy(true); setError(null); setNotice(null); try { const result = await Promise.all(selectedFindings.map(async (findingId) => ({ findingId, preview: await api.previewTicket(engagementId, findingId, selectedMapping), requestKey: newIdempotencyKey() }))); if (current !== generation.current || selectedMapping !== mappingId) return; setPreviews(result); setNotice(`${result.length} ticket previews are ready for review.`) } catch (cause) { if (current === generation.current) { setPreviews([]); setError(message(cause)) } } finally { if (current === generation.current) setBusy(false) } }
  async function submit() {
    if (!canSubmit) return
    const current = generation.current; const selectedMapping = mappingId
    setBusy(true); setError(null); setNotice(null)
    try {
      const results = await api.bulkTickets(engagementId, selectedMapping, previews.map((item) => ({ findingId: item.findingId, previewDigest: item.preview.digest, requestKey: item.requestKey })))
      if (current !== generation.current || selectedMapping !== mappingId) return
      const byFinding = new Map(results.map((result) => [result.findingId, result]))
      const rejected = previews.filter(({ findingId }) => { const result = byFinding.get(findingId); return !result?.intent || !!result.errorCode })
      if (results.length !== previews.length) { setError('The provider returned an incomplete bulk ticket response. Refresh the findings before treating any request as complete.'); return }
      if (rejected.length > 0) { const details = rejected.map(({ findingId }) => `${findingId}${byFinding.get(findingId)?.errorCode ? ` (${byFinding.get(findingId)?.errorCode})` : ''}`).join(', '); setError(`Only ${previews.length - rejected.length} of ${previews.length} ticket requests were recorded. Review the rejected findings: ${details}.`); return }
      setNotice(`Recorded ${previews.length} durable ticket requests.`); onDone()
    } catch (cause) { if (current === generation.current) setError(message(cause)) } finally { if (current === generation.current) setBusy(false) }
  }
  const allowed = canTriage(role)
  const selectedMapping = mappings?.find((mapping) => mapping.id === mappingId)
  const selectedDestination = selectedMapping ? ticketDestination(selectedMapping, destinations.integrations, destinations.providers) : null
  const destinationReady = !destinations.loading && !destinations.error && Boolean(selectedDestination)
  const first = previews[0]?.preview
  const confirmed = first?.provider?.trim() && first.endpoint?.trim() && previews.every(({ preview }) =>
    preview.provider === first.provider && preview.endpoint === first.endpoint && preview.digest?.trim())
  const canSubmit = allowed && !busy && destinationReady && selectedDestination?.enabled && previews.length === findingIds.length && Boolean(confirmed)
  if (mappings === null && !error) return <Spinner label="Loading Ticket mappings…" />
  return <section aria-label="Bulk tickets" className="min-w-0 space-y-3 rounded-lg border border-secondary bg-primary p-4 wrap-anywhere">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="text-sm font-semibold text-primary">Create tickets for {findingIds.length} selected findings</h3>
      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={busy} onClick={() => setRefresh((value) => value + 1)}>Refresh tickets</Button>
        <Button variant="ghost" disabled={busy} onClick={onDone}>Cancel</Button>
      </div>
    </div>
    {error && <ErrorState message={error} />}
    {notice && <p role="status" className="text-sm text-secondary">{notice}</p>}
    {!allowed && mappings?.length ? <p className="text-sm text-secondary">A consultant, reviewer, or administrator must prepare and submit tickets.</p> : null}
    {!error && mappings?.length === 0 && <TicketSetup role={role} origin={{ engagementId, findingIds }} />}
    {mappings && mappings.length > 0 && <>
      <label className="block space-y-1.5 text-sm font-medium text-secondary">
        <span>Ticket mapping</span>
        <select aria-label="Bulk Ticket mapping" value={mappingId} disabled={busy}
          onChange={(event) => { generation.current++; setMappingId(event.target.value); setPreviews([]); setNotice(null); setError(null) }}
          className="block w-full min-w-0 rounded-lg border border-secondary bg-secondary px-3 py-2.5 font-normal text-primary">
          {mappings.map((mapping) => <option key={mapping.id} value={mapping.id}>{ticketDestinationLabel(mapping, destinations.integrations, destinations.providers)}</option>)}
        </select>
      </label>
      {destinations.loading ? <p role="status" className="text-sm text-secondary">Loading ticket destination details…</p>
        : destinations.error ? <p role="alert" className="text-sm text-error-primary">Ticket destination details are unavailable. Refresh tickets before preparing previews.</p>
        : !selectedDestination ? <p role="alert" className="text-sm text-error-primary">The selected mapping no longer resolves to a provider connection. Preparing previews is disabled.</p>
        : !first && <p className="text-sm text-secondary">Destination: {selectedDestination.provider} · {selectedDestination.connection} · {selectedDestination.endpoint}</p>}
      {selectedDestination && !selectedDestination.enabled && <p role="alert" className="text-sm text-warning-primary">{disabledTicketConnectionMessage}</p>}
      <Button variant="secondary" disabled={!allowed || busy || !destinationReady} onClick={() => void prepare()}>Prepare previews</Button>
    </>}
    {first && <>
      <div className="space-y-3" aria-label="Bulk ticket previews">
        {previews.map((item) => <TicketPreviewView key={item.findingId} findingId={item.findingId} preview={item.preview} />)}
      </div>
      <div role="group" aria-label="Bulk ticket submission" className="flex flex-wrap items-center justify-between gap-3">
        {confirmed
          ? <p className="min-w-0 text-sm text-secondary">{[first.provider, first.endpoint, previewDestination(first)].filter(Boolean).join(' · ')}</p>
          : <p className="text-sm text-error-primary">Every preview must confirm the same destination and a valid digest. Prepare fresh previews before submitting.</p>}
        <Button disabled={!canSubmit} onClick={() => void submit()}>Submit {previews.length} tickets</Button>
      </div>
    </>}
  </section>
}
