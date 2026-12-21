import { Eye, EyeOff, GitBranch01, Key01, Lock01, Plus, Trash01 } from '@untitledui/icons'
import { useState } from 'react'
import { api, ApiError, type Connector, type ConnectorProvider } from '../../lib/api'
import { Button, Card, EmptyState, ErrorState, Field, Input, Pill, Select, Spinner } from '../../components/ui'
import { useFetch } from '../../hooks'
import { canManageIntegrations, isAdminRole } from '../../lib/roles'

const PROVIDERS: Record<ConnectorProvider, {
  label: string
  host: string
  username?: string
  hint: string
  scope: string
}> = {
  github: {
    label: 'GitHub', host: 'github.com', username: 'x-access-token',
    hint: 'Use github.com or the host of your GitHub Enterprise Server.',
    scope: 'Use a fine-grained token with Contents read access or a classic token with the repo scope.',
  },
  gitlab: {
    label: 'GitLab', host: 'gitlab.com', username: 'oauth2',
    hint: 'Use gitlab.com or the host of your self-managed GitLab instance.',
    scope: 'The token needs the read_repository scope.',
  },
  bitbucket: {
    label: 'Bitbucket', host: 'bitbucket.org',
    hint: 'Use bitbucket.org or the host of your Bitbucket Data Center instance.',
    scope: 'Use a Bitbucket credential with read access to the repository.',
  },
  'azure-devops': {
    label: 'Azure DevOps', host: 'dev.azure.com', username: 'pat',
    hint: 'Azure DevOps Services uses dev.azure.com.',
    scope: 'An Azure Repos PAT needs Code (Read & write) plus Code (Status) for PR comments and statuses.',
  },
  generic: {
    label: 'Generic', host: 'git.example.com',
    hint: 'Use a Git host that accepts tokens over HTTPS basic authentication.',
    scope: 'The token needs read access to the repositories you will scan.',
  },
}

const providerOptions = Object.entries(PROVIDERS).map(([value, { label }]) => ({ value, label }))

// The REST API suffix a self-hosted forge serves; only these providers take an API base URL.
const API_SUFFIX: Partial<Record<ConnectorProvider, string>> = { github: '/api/v3', gitlab: '/api/v4' }

const API_BASE_HINT: Partial<Record<ConnectorProvider, string>> = {
  github: 'Optional. For GitHub Enterprise Server, e.g. https://ghe.example.com/api/v3, so pull request decoration reaches it. Leave empty for github.com. The host must match Host and be on the operator allowlist.',
  gitlab: 'Optional. For self-managed GitLab, e.g. https://gitlab.example.com/api/v4, so merge request decoration reaches it. Leave empty for gitlab.com. The host must match Host and be on the operator allowlist.',
}

/**
 * Mirrors the server's shape checks so an obvious mistake is shown before submitting. The server
 * still decides: it also checks that the host equals the connector host and is allowlisted.
 */
function apiBaseError(provider: ConnectorProvider, raw: string): string | null {
  const value = raw.trim()
  if (value === '') return null
  const suffix = API_SUFFIX[provider]
  if (!suffix) return 'An API base URL applies only to GitHub Enterprise Server and self-managed GitLab.'
  let url: URL
  try {
    url = new URL(value)
  } catch {
    return 'Enter an absolute URL such as https://host' + suffix + '.'
  }
  if (url.protocol !== 'https:') return 'The API base URL must use https.'
  if (url.username || url.password || value.includes('@')) return 'The API base URL must not contain credentials.'
  if (value.includes('?') || value.includes('#')) return 'The API base URL must not have a query or fragment.'
  if (!url.pathname.replace(/\/$/, '').endsWith(suffix)) return `The API base URL path must end in ${suffix}.`
  return null
}

/**
 * Settings → Connectors. Tenant-scoped source-control connectors: a git host plus a personal access
 * token, so a server-initiated scan of a Project can clone a PRIVATE repository. The token is
 * write-only — entered here, sealed server-side, never shown again.
 */
export function Connectors() {
  const { data, loading, error, refetch } = useFetch(async (signal) => {
    try {
      const me = await api.me()
      if (signal.aborted || !canManageIntegrations(me?.role)) return null
      return { canAdmin: isAdminRole(me.role), connectors: await api.listConnectors() }
    } catch (cause) {
      if (cause instanceof ApiError && cause.status === 403) return null
      throw cause
    }
  })

  if (loading && !data) return <Spinner label="Loading connectors…" />
  if (error) return (
    <div className="space-y-3">
      <ErrorState message={error} />
      <Button variant="secondary" onClick={refetch}>Retry</Button>
    </div>
  )
  if (!data) return (
    <EmptyState icon={Lock01} title="Administrator access required"
      hint="Only tenant administrators and integration administrators can view repository connectors." />
  )
  const { connectors, canAdmin } = data
  if (!connectors) return (
    <EmptyState icon={Lock01} title="Connectors are not enabled on this deployment"
      hint="This server has no connector store for private repositories." />
  )
  return (
    <div className="min-w-0 space-y-4 [overflow-wrap:anywhere]">
      <p className="max-w-3xl text-sm text-secondary">
        Connect a Git host so Synapse can clone private repositories. Synapse encrypts the token at rest and never displays it again.
      </p>
      {canAdmin ? <AddConnector onCreated={refetch} /> : (
        <p className="text-sm text-tertiary">Only tenant administrators can add or remove a connector.</p>
      )}
      {connectors.length > 0 ? (
        <ConnectorList connectors={connectors} canRemove={canAdmin} onDeleted={refetch} />
      ) : (
        <p className="flex items-center gap-2 text-sm text-tertiary"><GitBranch01 className="size-4" /> No connectors yet</p>
      )}
    </div>
  )
}

function AddConnector({ onCreated }: { onCreated: () => void }) {
  const [provider, setProvider] = useState<ConnectorProvider>('github')
  const [name, setName] = useState('')
  const [host, setHost] = useState('')
  const [username, setUsername] = useState('')
  const [token, setToken] = useState('')
  const [apiBase, setApiBase] = useState('')
  const [showToken, setShowToken] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const meta = PROVIDERS[provider]
  const apiBaseHint = API_BASE_HINT[provider]
  // The field is shown only for providers that take it; a value typed for another provider is not sent.
  const effectiveApiBase = apiBaseHint ? apiBase.trim() : ''
  const apiBaseProblem = apiBaseError(provider, effectiveApiBase)
  const canSubmit = name.trim() !== '' && host.trim() !== '' && token.trim() !== ''
    && (!!meta.username || !!username.trim()) && apiBaseProblem === null && !busy

  function changeProvider(value: string) {
    setProvider(value as ConnectorProvider)
    setHost('')
    setApiBase('')
    setUsername('')
    setToken('')
    setShowToken(false)
    setError(null)
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!canSubmit) return
    setBusy(true)
    setError(null)
    setToken('')
    setShowToken(false)
    try {
      await api.createConnector({
        name: name.trim(),
        provider,
        host: host.trim(),
        username: username.trim() || undefined,
        token,
        apiBase: effectiveApiBase || undefined,
      })
      setName('')
      setHost('')
      setUsername('')
      setApiBase('')
      onCreated()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to add connector')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title="Add a connector" className="max-w-5xl" bodyClass="p-4 sm:p-6">
      <form className="@container" onSubmit={submit}>
        <fieldset disabled={busy} className="grid min-w-0 grid-cols-1 gap-4 @xl:grid-cols-2">
          <Field label="Provider" htmlFor="conn-provider">
            <Select
              id="conn-provider"
              value={provider}
              onValueChange={changeProvider}
              disabled={busy}
              ariaLabel="Connector provider"
              options={providerOptions}
            />
          </Field>
          <Field label="Name" htmlFor="conn-name" hint="A label to recognize this connector.">
            <Input id="conn-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={`Production ${meta.label}`} autoComplete="off" maxLength={64} required />
          </Field>
          <Field label="Host" htmlFor="conn-host" hint={meta.hint}>
            <Input id="conn-host" value={host} onChange={(e) => setHost(e.target.value)} placeholder={meta.host} required aria-describedby="conn-host-hint" autoComplete="off" spellCheck={false} />
          </Field>
          <Field label="Username" htmlFor="conn-user" hint={meta.username ? `Optional. Defaults to ${meta.username}.` : 'Enter the repository username associated with this token.'}>
            <Input id="conn-user" value={username} onChange={(e) => setUsername(e.target.value)} placeholder={meta.username ?? 'Repository username'} required={!meta.username} aria-describedby="conn-user-hint" autoComplete="off" spellCheck={false} />
          </Field>
          {apiBaseHint && (
            <Field label="API base URL" htmlFor="conn-api-base" hint={apiBaseHint}>
              <div>
                <Input
                  id="conn-api-base"
                  value={apiBase}
                  onChange={(e) => setApiBase(e.target.value)}
                  placeholder={provider === 'gitlab' ? 'https://gitlab.example.com/api/v4' : 'https://ghe.example.com/api/v3'}
                  autoComplete="off"
                  spellCheck={false}
                  aria-invalid={apiBaseProblem !== null}
                  aria-describedby={apiBaseProblem ? 'conn-api-base-error' : 'conn-api-base-hint'}
                />
                {apiBaseProblem && (
                  <p id="conn-api-base-error" role="alert" className="mt-1 text-xs text-critical">
                    {apiBaseProblem}
                  </p>
                )}
              </div>
            </Field>
          )}
          <Field label="Personal access token" htmlFor="conn-token" hint={meta.scope}>
            <div className="relative">
              <Input
                id="conn-token"
                type={showToken ? 'text' : 'password'}
                value={token}
                onChange={(e) => setToken(e.target.value)}
                placeholder={provider === 'azure-devops' ? 'Azure DevOps PAT' : `${meta.label} access token`}
                aria-describedby="conn-token-hint"
                required
                autoComplete="off"
                spellCheck={false}
                className="pr-10"
              />
              <button
                type="button"
                onClick={() => setShowToken((s) => !s)}
                aria-label={showToken ? 'Hide token' : 'Show token'}
                className="absolute inset-y-0 right-0 flex items-center px-3 text-tertiary hover:text-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/40"
              >
                {showToken ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
              </button>
            </div>
          </Field>
        </fieldset>
        {error && <ErrorState className="mt-4" message={error} />}
        <div className="mt-4 flex justify-end border-t border-secondary pt-4">
          <Button type="submit" loading={busy} disabled={!canSubmit}>
            <Plus className="size-4" /> Add connector
          </Button>
        </div>
      </form>
    </Card>
  )
}

function ConnectorList({ connectors, canRemove, onDeleted }: { connectors: Connector[]; canRemove: boolean; onDeleted: () => void }) {
  return (
    <Card title="Connectors" bodyClass="p-0">
      <ul className="divide-y divide-secondary">
        {connectors.map((c) => (
          <ConnectorRow key={c.id} connector={c} canRemove={canRemove} onDeleted={onDeleted} />
        ))}
      </ul>
    </Card>
  )
}

function ConnectorRow({ connector, canRemove, onDeleted }: { connector: Connector; canRemove: boolean; onDeleted: () => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const remove = async () => {
    if (!window.confirm(`Remove the connector for ${connector.host}? A private-repo scan on that host will stop authenticating.`)) return
    setBusy(true)
    setError(null)
    try {
      await api.deleteConnector(connector.id)
      onDeleted()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to remove connector')
      setBusy(false)
    }
  }

  return (
    <li className="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-6">
      <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-secondary text-tertiary">
        <Key01 className="size-4" />
      </div>
      <div className="min-w-0 grow basis-48">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-sm font-semibold text-primary">{connector.name}</span>
          <Pill>{PROVIDERS[connector.provider]?.label ?? connector.provider}</Pill>
        </div>
        <p className="mt-0.5 font-mono text-xs text-tertiary">
          {connector.host} · {connector.username}
        </p>
        {connector.apiBase && <p className="mt-0.5 font-mono text-xs text-tertiary">API {connector.apiBase}</p>}
        {error && <p role="alert" className="mt-1 text-xs text-critical">{error}</p>}
      </div>
      {canRemove && (
        <Button variant="secondary" onClick={remove} loading={busy} className="ml-auto shrink-0" aria-label={`Remove connector ${connector.name}`}>
          <Trash01 className="size-4" /> Remove
        </Button>
      )}
    </li>
  )
}

export default Connectors
