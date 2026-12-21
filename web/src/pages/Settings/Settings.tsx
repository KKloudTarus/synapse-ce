import { Link, matchPath, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { cn, Select } from '../../components/ui'
import { useOptionalAuth } from '../../auth/AuthContext'

const GROUPS = [
  { name: 'Services', links: [
    ['Integrations', '/settings/integrations'],
    ['Connections', '/settings/integrations/ci'],
    ['Repository access', '/settings/connectors'],
    ['Jira', '/settings/integrations/jira'],
    ['Tickets', '/settings/integrations/tickets'],
    ['SIEM', '/settings/siem'],
  ] },
  { name: 'Notifications', links: [
    ['Alerting', '/settings/alerting'],
    ['Email delivery', '/settings/email'],
    ['Templates', '/settings/templates'],
    ['Language & time zone', '/settings/regional'],
  ] },
  { name: 'People & access', links: [
    ['Team', '/settings/team'],
    ['Finding ownership', '/settings/ownership'],
    ['Assignee review', '/settings/assignee-review'],
    ['Authentication', '/settings/authentication'],
  ] },
  { name: 'Governance', links: [
    ['Audit', '/settings'],
    ['SLA policy', '/settings/sla'],
    ['Offensive policy', '/settings/offensive-policy'],
    ['Relationships', '/settings/relationships'],
    ['Telemetry privacy', '/settings/privacy'],
    ['Config', '/settings/config'],
  ] },
] as const

export function Settings() {
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const identityEnabled = useOptionalAuth()?.currentUser?.features?.enterpriseIdentity === true
  const groups = GROUPS.map(({ name, links }) => ({
    name,
    links: links.filter(([, to]) => identityEnabled || to !== '/settings/authentication'),
  }))
  const options = groups.flatMap(({ name, links }) =>
    links.map(([label, value]) => ({ value, label: `${name} · ${label}` })),
  )
  const current = options.find(({ value }) => matchPath({ path: value, end: value !== '/settings/templates' }, pathname))

  return (
    <div className="mx-auto max-w-[1600px] animate-fade-in space-y-5 pb-8 @container">
      <h1 className="text-2xl font-bold tracking-tight text-primary sm:text-display-xs">Settings</h1>
      <nav aria-label="Settings sections">
        <Select
          ariaLabel="Settings section"
          value={current?.value ?? ''}
          placeholder="Choose a settings section"
          onValueChange={(to) => void navigate(to)}
          options={options}
          className="w-full @4xl:hidden"
        />
        <div className="hidden grid-cols-4 gap-4 rounded-xl border border-secondary bg-primary p-4 shadow-xs @4xl:grid">
          {groups.map(({ name, links }) => (
            <div key={name} role="group" aria-label={name} className="min-w-0">
              <p className="mb-1.5 px-2 text-xs font-semibold text-tertiary">{name}</p>
              <div className="flex flex-wrap gap-1">
                {links.map(([label, to]) => (
                  <Link
                    key={to}
                    to={to}
                    aria-current={to === current?.value ? 'page' : undefined}
                    className={cn(
                      'inline-flex min-h-8 items-center rounded-md px-2 py-1 text-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand',
                      to === current?.value
                        ? 'bg-brand-primary_alt font-semibold text-primary ring-1 ring-inset ring-brand'
                        : 'font-medium text-secondary hover:bg-secondary hover:text-primary',
                    )}
                  >
                    {label}
                  </Link>
                ))}
              </div>
            </div>
          ))}
        </div>
      </nav>
      <Outlet />
    </div>
  )
}

export default Settings
