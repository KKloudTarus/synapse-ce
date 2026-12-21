import { Key01, ShieldTick, UserPlus01 } from '@untitledui/icons'
import { copyText } from '../../lib/clipboard'
import { useEffect, useRef, useState } from 'react'
import { api } from '../../lib/api'
import type { User, UserRole } from '../../lib/types'
import { Button, Card, EmptyState, ErrorState, Field, Input, Pill, Select, Spinner } from '../../components/ui'
import { useToast } from '../../components/synapse/Toast'
import { useUserList } from '../../hooks'
import { useOptionalAuth } from '../../auth/AuthContext'
import { EnterpriseTeam } from './EnterpriseTeam'

const ROLE_OPTIONS = [
  { value: 'member', label: 'Member' },
  { value: 'consultant', label: 'Consultant' },
  { value: 'reviewer', label: 'Reviewer' },
  { value: 'readonly', label: 'Read only' },
  { value: 'integration_admin', label: 'Integration admin' },
  { value: 'admin', label: 'Admin' },
]

function roleLabel(role: UserRole) {
  return ROLE_OPTIONS.find((option) => option.value === role)?.label ?? role
}

export function Team() {
  const enterprise = useOptionalAuth()?.currentUser?.features?.enterpriseIdentity === true
  const { data: users, loading, error, forbidden, refetch } = useUserList()

  if (forbidden) {
    return (
      <EmptyState
        icon={ShieldTick}
        title="Admin only"
        hint="Only tenant administrators can view the member list or change roles. Contact your tenant administrator to request a change."
      />
    )
  }

  if (enterprise) return <EnterpriseTeam />
  return (
    <div className="min-w-0 space-y-4 [overflow-wrap:anywhere]">
      {error && (
        <div className="space-y-2">
          <ErrorState message={error} />
          <Button variant="secondary" onClick={refetch}>Retry</Button>
        </div>
      )}
      {loading && !users && <Spinner label="Loading team…" />}
      {users && (
        <Card title={`Members (${users.length})`} bodyClass="p-0">
          <CreateUserInline onCreated={refetch} />
          {users.length > 0 ? (
            <div className="divide-y divide-secondary">
              {users.map((u) => (
                <MemberRow key={u.id} user={u} onChanged={refetch} />
              ))}
            </div>
          ) : <p className="p-4 text-sm text-tertiary">No team members yet.</p>}
        </Card>
      )}
    </div>
  )
}

/**
 * Shows a credential the server returns exactly once.
 *
 * It is masked until the operator asks to see it, cleared when they dismiss it, and cleared when
 * the screen unmounts. Left rendered, a rotated key survived every later action on the roster and
 * stayed readable in the DOM long after the admin had moved on, which makes the "shown once" copy
 * beside it untrue.
 */
function OneTimeSecret({ label, value, onDismiss }: { label: string; value: string; onDismiss: () => void }) {
  const [revealed, setRevealed] = useState(false)
  const [copied, setCopied] = useState(false)
  const { notify } = useToast()

  useEffect(() => () => setRevealed(false), [])

  return (
    <div className="mt-2 space-y-1 rounded-md border border-secondary bg-secondary/40 px-2 py-1.5">
      <div className="flex flex-wrap items-center gap-2">
        <Key01 className="size-3.5 shrink-0 text-medium" />
        <code className="min-w-0 grow basis-48 break-all font-mono text-xs text-primary">
          {revealed ? value : '•'.repeat(Math.min(value.length, 28))}
        </code>
        <button type="button" className="min-h-8 shrink-0 text-xs text-brand-secondary hover:underline" onClick={() => setRevealed((v) => !v)}>
          {revealed ? 'Hide' : 'Reveal'}
        </button>
        <button
          type="button"
          className="min-h-8 shrink-0 text-xs text-brand-secondary hover:underline"
          onClick={() => {
            void copyText(value)
              .then(() => { setCopied(true); notify('Copied. It cannot be retrieved again.', 'success') })
              .catch(() => notify('Copy failed. Reveal the value and copy it manually.', 'error'))
          }}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
        <button type="button" aria-label={`Dismiss ${label}`} className="min-h-8 shrink-0 text-xs text-tertiary hover:text-primary" onClick={onDismiss}>
          Dismiss
        </button>
      </div>
      <p className="pl-5 text-[11px] font-medium text-medium">
        {label} is shown once. Once dismissed it cannot be retrieved again.
      </p>
    </div>
  )
}

/**
 * One member, with the lifecycle actions the server has always exposed and the dashboard never
 * reached: change the role, revoke access, restore it, and rotate a key that may have leaked.
 * Without these, an operator could add a person to the tenant but never take them out of it.
 *
 * The role change is an explicit edit with a Save, not a control that writes on selection. Moving
 * someone to admin, or down to read-only, is a privilege change, and a stray click should not be
 * able to make one.
 */
function MemberRow({ user, onChanged }: { user: User; onChanged: () => void }) {
  const [busy, setBusy] = useState<'role' | 'disabled' | 'key' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [rotated, setRotated] = useState<string | null>(null)
  const [editingRole, setEditingRole] = useState(false)
  const [pendingRole, setPendingRole] = useState<UserRole>(user.role)
  const [supersededBy, setSupersededBy] = useState<UserRole | null>(null)
  const roleWhenSeeded = useRef(user.role)
  const { notify } = useToast()

  // Clearing the key when the screen unmounts, so it does not outlive the route.
  useEffect(() => () => setRotated(null), [])

  // Any action on any row refetches the roster, and this row keeps its React key across that
  // refetch, so the editor can sit open while another admin moves this member. `Save role` is
  // disabled only while the selection equals the current role, and a role that changes
  // underneath re-enables it without the operator touching anything: pressing Save would then
  // write a role they never chose, over a change they never saw. Reseed to what the server now
  // holds, and say so.
  useEffect(() => {
    if (roleWhenSeeded.current === user.role) return
    roleWhenSeeded.current = user.role
    setPendingRole(user.role)
    setSupersededBy(user.role)
  }, [user.role])

  async function run(kind: 'role' | 'disabled' | 'key', action: () => Promise<void>, done: string) {
    setBusy(kind)
    setError(null)
    // A key shown for a previous action is stale context next to a new one.
    if (kind !== 'key') setRotated(null)
    try {
      await action()
      notify(done, 'success')
      onChanged()
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : 'Action failed'
      setError(message)
      notify(message, 'error')
    } finally {
      setBusy(null)
    }
  }

  return (
    <div className="px-4 py-3 text-sm transition-colors hover:bg-secondary/30">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-primary">{user.name}</span>
        <Pill className="bg-secondary/50 text-tertiary ring-1 ring-inset ring-secondary">{roleLabel(user.role)}</Pill>
        {user.disabled && <Pill className="bg-critical/10 text-critical ring-1 ring-inset ring-critical/25">disabled</Pill>}
        <span className="font-mono text-xs tabular-nums text-tertiary">{user.id}</span>

        <div className="flex w-full flex-wrap items-center gap-2 lg:ml-auto lg:w-auto">
          <Button
            variant="secondary"
            className="h-8 px-2.5 text-xs"
            onClick={() => { setPendingRole(user.role); setSupersededBy(null); setEditingRole((open) => !open) }}
          >
            Change role
          </Button>
          <Button
            variant="secondary"
            loading={busy === 'disabled'}
            className="h-8 px-2.5 text-xs"
            onClick={() => void run(
              'disabled',
              async () => { await api.setUserDisabled(user.id, !user.disabled) },
              // Enabling revokes the key and sessions held before the change, so the user needs a
              // rotated key (or a new browser sign-in) before they can authenticate again.
              user.disabled
                ? `${user.name} is enabled. Rotate their API key to restore API access; they can sign in again in the browser.`
                : `${user.name} can no longer sign in. Their API key and browser sessions were revoked.`,
            )}
          >
            {user.disabled ? 'Enable' : 'Disable'}
          </Button>
          <Button
            variant="secondary"
            loading={busy === 'key'}
            className="h-8 px-2.5 text-xs"
            onClick={() => void run('key', async () => {
              const { apiKey } = await api.rotateUserAPIKey(user.id)
              setRotated(apiKey)
            }, `${user.name}'s API key was rotated. The previous key no longer works.`)}
          >
            <Key01 className="size-3.5" /> Rotate key
          </Button>
        </div>
      </div>

      {editingRole && (
        <fieldset className="mt-2 min-w-0 rounded-md border border-secondary bg-secondary/30 px-3 py-2">
          <legend className="max-w-full px-1 text-[11px] font-semibold uppercase tracking-wide text-quaternary">
            Role for {user.name}
          </legend>
          {supersededBy && (
            <p role="status" className="mb-2 text-xs text-warning-primary">
              {user.name} was moved to {roleLabel(supersededBy)} elsewhere while this was open. The selection now
              matches the server.
            </p>
          )}
          <div className="flex flex-wrap items-center gap-3">
            {ROLE_OPTIONS.map((option) => (
              <label key={option.value} className="flex min-h-8 items-center gap-1.5 text-sm text-secondary">
                <input
                  type="radio"
                  name={`role-${user.id}`}
                  value={option.value}
                  checked={pendingRole === option.value}
                  onChange={() => setPendingRole(option.value as UserRole)}
                />
                {option.label}
              </label>
            ))}
            <div className="ml-auto flex flex-wrap justify-end gap-2">
              <Button variant="ghost" className="h-8 px-2.5 text-xs" onClick={() => { setSupersededBy(null); setEditingRole(false) }}>Cancel</Button>
              <Button
                loading={busy === 'role'}
                disabled={pendingRole === user.role}
                className="h-8 px-2.5 text-xs"
                onClick={() => void run('role', async () => {
                  await api.updateUser(user.id, pendingRole)
                  setEditingRole(false)
                }, `${user.name} is now ${roleLabel(pendingRole)}.`)}
              >
                Save role
              </Button>
            </div>
          </div>
        </fieldset>
      )}

      {error && <p className="mt-1 text-xs text-critical">{error}</p>}

      {rotated && (
        <OneTimeSecret label={`${user.name}'s new API key`} value={rotated} onDismiss={() => setRotated(null)} />
      )}
    </div>
  )
}


function CreateUserInline({ onCreated }: { onCreated: () => void }) {
  const [name, setName] = useState('')
  const [role, setRole] = useState<UserRole>('member')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [issued, setIssued] = useState<{ name: string; key: string } | null>(null)
  const { notify } = useToast()

  async function submit() {
    if (busy) return
    if (!name.trim()) { setErr('Name required'); return }
    setBusy(true)
    setErr(null)
    try {
      const { user, apiKey } = await api.createUser(name.trim(), role)
      setIssued({ name: user.name, key: apiKey })
      setName('')
      onCreated()
      notify(`${user.name} added as ${roleLabel(user.role)}. Copy the API key now. It is shown once.`, 'success')
    } catch (e) {
      const message = e instanceof Error ? e.message : 'Failed'
      setErr(message)
      notify(message, 'error')
    } finally {
      setBusy(false)
    }
  }


  return (
    <div className="border-b border-secondary px-4 py-4">
      <form aria-label="Add team member" className="grid max-w-3xl grid-cols-1 items-start gap-3 md:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]"
        onSubmit={(event) => { event.preventDefault(); void submit() }}>
        <Field label="Name" htmlFor="team-member-name">
          <Input
            id="team-member-name"
            value={name}
            disabled={busy}
            onChange={(e) => { setName(e.target.value); setErr(null); setIssued(null) }}
            aria-describedby={err ? 'team-member-error' : undefined}
          />
        </Field>
        <Field label="Role" htmlFor="team-member-role">
          <Select id="team-member-role" value={role} disabled={busy} ariaDescribedBy="team-role-hint"
            onValueChange={(v) => setRole(v as UserRole)} options={ROLE_OPTIONS} />
        </Field>
        <Button loading={busy} type="submit" className="min-h-10 self-end justify-self-end">
          <UserPlus01 className="size-4" /> Add
        </Button>
      </form>
      {err && <p id="team-member-error" role="alert" className="mt-2 text-xs text-critical">{err}</p>}
      <p id="team-role-hint" className="mt-3 max-w-3xl text-sm text-tertiary">
        Integration admins can test existing destinations and manage routing rules. They cannot triage findings.
        Only tenant admins can add destinations or change credentials.
      </p>
      {issued && (
        <OneTimeSecret label={`${issued.name}'s API key`} value={issued.key} onDismiss={() => setIssued(null)} />
      )}
    </div>
  )
}
