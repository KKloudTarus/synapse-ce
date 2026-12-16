import { useMemo, useState, type FormEvent } from 'react'
import { Globe01 } from '@untitledui/icons'
import { Button, Card, ErrorState, Field, Input, Select, Spinner } from '../../components/ui'
import { useToast } from '../../components/synapse/Toast'
import { useFetch } from '../../hooks'
import { api, ApiError } from '../../lib/api'
import { isAdminRole } from '../../lib/roles'
import type { TenantLocale, TenantSettings } from '../../lib/api'

const LOCALE_LABELS: Record<TenantLocale, string> = {
  en: 'English',
  vi: 'Tiếng Việt (Vietnamese)',
}

// Suggestions for the time zone field. The server is the authority (time.LoadLocation); the
// browser list only helps the administrator type a valid IANA name.
function timeZoneSuggestions(): string[] {
  const intl = Intl as unknown as { supportedValuesOf?: (key: string) => string[] }
  try {
    const zones = intl.supportedValuesOf?.('timeZone') ?? []
    return zones.includes('UTC') ? zones : ['UTC', ...zones]
  } catch {
    return ['UTC']
  }
}

// Same shape the server accepts (tenancy.LoadTimeZone): an IANA name, not "Local" and not an
// offset such as +07:00, which browsers accept but the server refuses.
const TIME_ZONE_SHAPE = /^[A-Za-z0-9_+/-]{1,64}$/

/** The current time in zone, or null when the zone is not an IANA name the browser knows. */
function previewTime(zone: string): string | null {
  const name = zone.trim()
  if (!TIME_ZONE_SHAPE.test(name) || name === 'Local') return null
  try {
    return new Intl.DateTimeFormat('en-GB', {
      timeZone: zone.trim(),
      // dateStyle/timeStyle cannot be combined with timeZoneName, so the fields are spelled out.
      day: 'numeric',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      timeZoneName: 'short',
    }).format(new Date())
  } catch {
    return null
  }
}

export function RegionalSettings() {
  const identity = useFetch(() => api.me())
  const canAdmin = isAdminRole(identity.data?.role)
  const { data, loading, error, refetch } = useFetch(() => api.getTenantSettings(), { deps: [] })
  const [saved, setSaved] = useState<TenantSettings | null>(null)
  // Lives here, not in the form: a 409 reloads the settings, which remounts the form.
  const [saveError, setSaveError] = useState<string | null>(null)

  const current = saved ?? data
  if (identity.loading || loading) return <Spinner label="Loading language and time zone…" />
  if (identity.error || error) return (
    <div className="max-w-3xl space-y-2">
      <ErrorState message={identity.error || error || 'Unable to load regional settings.'} />
      <Button variant="secondary" onClick={identity.error ? identity.refetch : refetch}>Retry</Button>
    </div>
  )
  if (!current) return null

  return (
    // Keyed by revision so the form starts from the stored values. Copying them into state after
    // mount left the language select showing its placeholder for a saved `vi`.
    <RegionalSettingsForm
      key={current.revision}
      current={current}
      canAdmin={canAdmin}
      saveError={saveError}
      setSaveError={setSaveError}
      onSaved={setSaved}
      onConflict={() => {
        setSaved(null)
        refetch()
      }}
    />
  )
}

function RegionalSettingsForm({
  current,
  canAdmin,
  saveError,
  setSaveError,
  onSaved,
  onConflict,
}: {
  current: TenantSettings
  canAdmin: boolean
  saveError: string | null
  setSaveError: (message: string | null) => void
  onSaved: (next: TenantSettings) => void
  onConflict: () => void
}) {
  const { notify } = useToast()
  const zones = useMemo(timeZoneSuggestions, [])
  const [locale, setLocale] = useState<TenantLocale>(current.defaultLocale)
  const [timeZone, setTimeZone] = useState(current.timeZone)
  const [saving, setSaving] = useState(false)

  const preview = previewTime(timeZone)
  const dirty = locale !== current.defaultLocale || timeZone.trim() !== current.timeZone

  async function submit(event: FormEvent) {
    event.preventDefault()
    setSaveError(null)
    if (!preview) {
      setSaveError(`"${timeZone}" is not a time zone name. Use an IANA name such as Asia/Ho_Chi_Minh.`)
      return
    }
    setSaving(true)
    try {
      const next = await api.saveTenantSettings({
        defaultLocale: locale,
        timeZone: timeZone.trim(),
        revision: current.revision,
      })
      onSaved(next)
      notify('Language and time zone saved.', 'success')
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        onConflict()
        setSaveError('Another administrator changed these settings. Review the latest values before saving again.')
      } else {
        setSaveError(e instanceof Error ? e.message : 'Failed to save the settings.')
      }
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card title="Language and time zone" className="max-w-3xl" bodyClass="p-4 sm:p-6">
      <p className="text-sm text-secondary">
        Notifications and digests use the tenant’s default language and display dates in this time zone.
        Daylight saving changes apply automatically.
      </p>
      {!canAdmin && (
        <p className="mt-3 text-sm text-tertiary">Only tenant administrators can change these settings.</p>
      )}
      <form className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2" onSubmit={submit}>
        <Field label="Default language" htmlFor="tenant-locale">
          <Select
            id="tenant-locale"
            ariaLabel="Default language"
            value={locale}
            disabled={!canAdmin || saving}
            onValueChange={(v) => setLocale(v as TenantLocale)}
            options={current.locales.map((value) => ({ value, label: LOCALE_LABELS[value] ?? value }))}
          />
        </Field>
        <Field label="Time zone" hint="An IANA name, for example Asia/Ho_Chi_Minh or Europe/Berlin." htmlFor="tenant-time-zone">
          <Input
            id="tenant-time-zone"
            aria-describedby="tenant-time-zone-hint tenant-time-preview tenant-schedule-note"
            aria-invalid={!preview}
            list="tenant-time-zone-options"
            autoComplete="off"
            spellCheck={false}
            value={timeZone}
            disabled={!canAdmin || saving}
            onChange={(e) => { setTimeZone(e.target.value); setSaveError(null) }}
          />
        </Field>
        <datalist id="tenant-time-zone-options">
          {zones.map((zone) => (
            <option key={zone} value={zone} />
          ))}
        </datalist>
        <div className="space-y-2 text-sm text-secondary md:col-span-2">
          <p id="tenant-time-preview" className="flex items-center gap-2" aria-live="polite">
            <Globe01 className="size-4 shrink-0" aria-hidden />
            {preview ? <span>Current time there: <span className="inline-block">{preview}</span></span> : 'Not a known time zone name.'}
          </p>
          <p id="tenant-schedule-note" className="text-tertiary">
            Hourly and daily digest windows use UTC. New report schedules start in your browser’s time zone.
            Saved schedules keep their own time zone when this setting changes.
          </p>
        </div>
        {saveError && (
          <div className="md:col-span-2">
            <ErrorState message={saveError} />
          </div>
        )}
        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-secondary pt-4 md:col-span-2">
          {current.updatedAt && (
            <span className="mr-auto text-xs text-tertiary">
              Last changed {new Date(current.updatedAt).toLocaleString()} (browser time)
            </span>
          )}
          <Button type="submit" loading={saving} disabled={!canAdmin || !dirty}>
            Save
          </Button>
        </div>
      </form>
    </Card>
  )
}
