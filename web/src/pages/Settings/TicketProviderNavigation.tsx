import { Link, useLocation } from 'react-router-dom'
import type { TicketMapping } from '../../lib/api'
import { isAdminRole } from '../../lib/roles'

type Target = { id: string; name: string }
type Project = Target & { key: string }
export type TicketScopes = { engagement: Target[]; project: Project[] }

export function initialTicketScope(search: string, scopes: TicketScopes) {
  const params = new URLSearchParams(search)
  const scope: TicketMapping['scope'] = params.get('scope') === 'project' ? 'project' : 'engagement'
  const requested = params.has('scope') || params.has('projectKey') || params.has('scopeId')
  const target = !requested ? scopes[scope][0] : scope === 'project'
    ? scopes.project.find((project) => project.key === params.get('projectKey'))
    : params.get('scope') === 'engagement' && scopes.engagement.find((item) => item.id === params.get('scopeId'))
  return { scope, scopeId: target ? target.id : '', missing: requested && !target }
}

const linkStyle = 'inline-flex min-h-9 items-center font-medium text-brand-secondary hover:underline'

type Origin = { projectKey: string; findingId: string } | { engagementId: string; findingId: string } | { engagementId: string; findingIds: string[] }

export function TicketSetup({ role, origin }: { role: string; origin: Origin }) {
  return <div className="text-sm text-secondary">
    <p>No ticket mapping for this {'projectKey' in origin ? 'project' : 'engagement'}.</p>
    {isAdminRole(role)
      ? <SetupLinks origin={origin} />
      : <p>Ask a tenant administrator to add a destination in Jira or Tickets.</p>}
  </div>
}

function SetupLinks({ origin }: { origin: Origin }) {
  const { search } = useLocation()
  const query = 'projectKey' in origin
    ? new URLSearchParams({ scope: 'project', projectKey: origin.projectKey })
    : new URLSearchParams({ scope: 'engagement', scopeId: origin.engagementId })
  const state = { ticketOrigin: origin, findingSearch: search }
  return <nav aria-label="Set up ticket mappings" className="flex flex-wrap items-center gap-x-3">
    <span>Set up a mapping in</span>
    <Link className={linkStyle} to={`/settings/integrations/jira?${query}`} state={state}>Jira</Link>
    <Link className={linkStyle} to={`/settings/integrations/tickets?${query}`} state={state}>Tickets</Link>
  </nav>
}

export function TicketReturnLink() {
  const { state, search } = useLocation()
  const origin: Origin | undefined = state?.ticketOrigin
  if (!origin) return null
  const params = new URLSearchParams(search)
  const project = 'projectKey' in origin
  if (project
    ? params.get('scope') !== 'project' || params.get('projectKey') !== origin.projectKey
    : params.get('scope') !== 'engagement' || params.get('scopeId') !== origin.engagementId) return null
  const pathname = project
    ? `/code-quality/projects/${encodeURIComponent(origin.projectKey)}/source-findings`
    : `/engagements/${encodeURIComponent(origin.engagementId)}/findings`
  const bulk = 'findingIds' in origin
  return <Link className={linkStyle}
    to={{ pathname, search: state.findingSearch, hash: bulk ? '' : `#finding-${encodeURIComponent(origin.findingId)}` }}
    state={bulk ? { ticketSelection: { ...origin, open: true } } : undefined}
  >{bulk ? 'Back to selected findings' : 'Back to finding'}</Link>
}

export function ProjectTicketsHint({ project }: { project?: Project }) {
  return <p className="text-sm text-secondary">
    Create tickets from {project?.key
      ? <Link className="font-medium text-brand-secondary hover:underline" to={`/code-quality/projects/${encodeURIComponent(project.key)}/source-findings`}>Source findings</Link>
      : 'Source findings'}. Code Quality Issues do not support ticket creation.
  </p>
}
