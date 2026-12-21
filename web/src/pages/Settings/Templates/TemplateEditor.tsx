import { ArrowLeft, BellRinging01, CheckCircle, FileCode02, RefreshCw01, Archive } from '@untitledui/icons'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useNavigate, useNavigationType, useParams } from 'react-router-dom'
import { TextArea } from '../../../components/base/textarea/textarea'
import { Button, Card, EmptyState, ErrorState, Field, InfoNote, Input, Select, Spinner } from '../../../components/ui'
import {
  api,
  ApiError,
  TEMPLATE_FAMILIES,
  TEMPLATE_FAMILY_FIELDS,
  TEMPLATE_FIELD_MAX_BYTES,
  TEMPLATE_LOCALES,
  TEMPLATE_VERSION_PAGE,
  templateValidationError,
  type NotificationEventSpec,
  type NotificationTemplateDetail,
  type NotificationTemplateFamily,
  type NotificationTemplateLocale,
  type NotificationTemplateValidationError,
  type NotificationTemplateVersion,
} from '../../../lib/api'
import type { TemplateCloneState } from './TemplateLibrary'
import { VariablePicker } from './VariablePicker'
import { VersionHistory } from './VersionHistory'
import { PreviewPanel } from './PreviewPanel'
import {
  ANY_EVENT,
  FAMILY_INFO,
  FAMILY_LABEL,
  FIELD_LABEL,
  LOCALE_LABEL,
  PermissionDenied,
  SELECT_WIDTH,
  StatusBadge,
  errorMessage,
  eventLabel,
  isForbidden,
  renderingVersion,
  templateVariables,
  useTemplateAccess,
  versionSummary,
} from './shared'

type FieldErrors = Record<string, string | NotificationTemplateValidationError>

interface EditorLocationState extends Partial<TemplateCloneState> {
  notice?: string
}

export const STALE_MESSAGE =
  'This template changed since you opened it: someone else saved, activated or archived it. The latest state has been reloaded and your unsaved text is kept; review it and try again.'

/** Settings → Templates → a template: create a draft, save versions, activate, roll back, archive. */
export function TemplateEditor() {
  const access = useTemplateAccess()
  const { id } = useParams()

  if (access.state === 'loading') return <Spinner label="Loading message templates…" />
  if (access.state === 'error') {
    return (
      <div className="space-y-3">
        <ErrorState message={`Could not load your permissions: ${access.message}`} />
        <Button variant="secondary" onClick={access.retry}>
          <RefreshCw01 className="size-4" /> Retry
        </Button>
      </div>
    )
  }
  if (access.state === 'denied') return <PermissionDenied />
  if (access.state === 'off') return <EmptyState icon={BellRinging01} title="Notifications are off" hint={access.hint} />
  // Keyed by the template so moving from "new" to the created template starts a fresh form.
  return <Editor key={id ?? 'new'} id={id} />
}

function familyFields(family: NotificationTemplateFamily, source: Record<string, string> | undefined): Record<string, string> {
  return Object.fromEntries(TEMPLATE_FAMILY_FIELDS[family].map((field) => [field, source?.[field] ?? '']))
}

function byteLength(value: string): number {
  return new TextEncoder().encode(value).length
}

/**
 * The inline text of an engine rejection: the line or the JSON path of a custom webhook body (#1376)
 * first, then the stable code, then the message.
 */
export function formatValidation(error: { error: string; code?: string; line?: number; path?: string }): string {
  const prefix = [error.line ? `Line ${error.line}` : '', error.path ?? '', error.code ?? ''].filter(Boolean).join(' · ')
  return prefix ? `${prefix}: ${error.error}` : error.error
}

function fieldMessage(error: string | NotificationTemplateValidationError, eventType: string) {
  if (typeof error === 'string') return error
  const location = [error.line && `Line ${error.line}`, error.path].filter(Boolean).join(' · ')
  let message: string
  switch (error.code) {
    case 'unknown_variable':
      message = eventType === ANY_EVENT
        ? 'This variable is unavailable for some events. Use a shared variable or plain text.'
        : 'This variable is unavailable for this event. Choose one from Variables.'
      break
    case 'source_too_large':
      message = 'Shorten this field to 16 KiB or less in UTF-8.'
      break
    case 'parse_error':
      message = 'Check the template syntax and close any unfinished expressions.'
      break
    default:
      return error.error
  }
  return location ? `${location} · ${message}` : message
}

function Editor({ id }: { id: string | undefined }) {
  const creating = id === undefined
  const navigate = useNavigate()
  const location = useLocation()
  const navigation = useNavigationType()
  const locationState = (location.state ?? null) as EditorLocationState | null
  const clone = creating ? locationState?.clone : undefined

  const [catalog, setCatalog] = useState<NotificationEventSpec[] | undefined>(undefined)
  const [catalogError, setCatalogError] = useState<string | null>(null)
  const [catalogRequest, setCatalogRequest] = useState(0)
  const [detail, setDetail] = useState<NotificationTemplateDetail | undefined>(undefined)
  const [versions, setVersions] = useState<NotificationTemplateVersion[]>([])
  const [hasOlder, setHasOlder] = useState(false)
  const [loadingOlder, setLoadingOlder] = useState(false)
  const [olderError, setOlderError] = useState<string | null>(null)
  const [historyError, setHistoryError] = useState(false)
  const [loadError, setLoadError] = useState<{ message: string; status: number } | null>(null)
  const [forbidden, setForbidden] = useState(false)
  const [generation, setGeneration] = useState(0)

  const initialFamily = clone?.family ?? 'chat'
  const [name, setName] = useState(clone ? `Custom ${clone.event_type} ${clone.family} (${clone.locale})` : '')
  const [eventType, setEventType] = useState(clone?.event_type ?? ANY_EVENT)
  const [family, setFamily] = useState<NotificationTemplateFamily>(initialFamily)
  const [locale, setLocale] = useState<NotificationTemplateLocale>(clone?.locale ?? 'en')
  const [fields, setFields] = useState<Record<string, string>>(() => familyFields(initialFamily, clone?.fields))
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({})
  const [formError, setFormError] = useState<string | null>(null)
  // History retains location state across reloads. Only announce creation on the redirect from Save.
  const [notice, setNotice] = useState<string | null>(
    clone ? 'Cloned from the built-in default. Save to create your draft.' : navigation === 'REPLACE' ? locationState?.notice ?? null : null,
  )
  const [busy, setBusy] = useState<string | null>(null)

  const fieldRefs = useRef<Record<string, HTMLTextAreaElement | null>>({})
  const invalidField = useRef<string | undefined>(undefined)
  const [focusedField, setFocusedField] = useState<string | null>(null)
  const historyGeneration = useRef(0)

  useEffect(() => {
    let live = true
    setCatalogError(null)
    setCatalog(undefined)
    api.listNotificationEventTypes().then(
      (items) => live && setCatalog(items),
      (caught) => {
        if (!live) return
        setCatalogError(errorMessage(caught))
        setCatalog([])
      },
    )
    return () => {
      live = false
    }
  }, [catalogRequest])

  /** Loads the template and its versions. `keepText` leaves the text being edited alone (a 409). */
  const load = useCallback(
    async (keepText: boolean) => {
      if (id === undefined) return
      try {
        const [loaded, history] = await Promise.all([api.getNotificationTemplate(id), api.listNotificationTemplateVersions(id)])
        setDetail(loaded)
        showVersions(history)
        setLoadError(null)
        if (keepText) setFormError(STALE_MESSAGE)
        if (!keepText) {
          setName(loaded.name)
          setEventType(loaded.event_type)
          setFamily(loaded.family)
          setLocale(loaded.locale)
          setFields(familyFields(loaded.family, loaded.latest?.fields))
        }
      } catch (caught) {
        if (isForbidden(caught)) return setForbidden(true)
        setLoadError({ message: errorMessage(caught), status: caught instanceof ApiError ? caught.status : 0 })
      }
    },
    [id],
  )

  useEffect(() => {
    void load(false)
  }, [load, generation])

  /**
   * Replaces the history with its newest page; older pages load on demand. Replacing the history
   * starts a new generation, so an older page requested for the previous history is dropped when it
   * answers instead of being appended to the new one.
   */
  function showVersions(page: NotificationTemplateVersion[]) {
    setHistoryError(false)
    historyGeneration.current += 1
    setVersions(page)
    setHasOlder(page.length === TEMPLATE_VERSION_PAGE)
    setOlderError(null)
    setLoadingOlder(false)
  }

  async function refreshVersions(templateId: string) {
    const generation = ++historyGeneration.current
    setLoadingOlder(false)
    try {
      const page = await api.listNotificationTemplateVersions(templateId)
      if (generation === historyGeneration.current) showVersions(page)
    } catch {
      if (generation === historyGeneration.current) setHistoryError(true)
    }
  }

  async function loadOlder() {
    if (!detail || versions.length === 0) return
    const generation = historyGeneration.current
    setLoadingOlder(true)
    setOlderError(null)
    try {
      const page = await api.listNotificationTemplateVersions(detail.id, versions[versions.length - 1].version)
      if (generation !== historyGeneration.current) return
      setVersions((current) => [...current, ...page.filter((v) => !current.some((known) => known.version === v.version))])
      setHasOlder(page.length === TEMPLATE_VERSION_PAGE)
    } catch (caught) {
      if (generation === historyGeneration.current) setOlderError(errorMessage(caught))
    } finally {
      if (generation === historyGeneration.current) setLoadingOlder(false)
    }
  }

  const variables = useMemo(() => templateVariables(catalog ?? [], eventType), [catalog, eventType])
  const fieldNames = TEMPLATE_FAMILY_FIELDS[family]
  const insertionField = focusedField && fieldNames.includes(focusedField) ? focusedField : fieldNames[0]
  const savedFields = detail ? familyFields(detail.family, detail.latest?.fields) : undefined
  const dirty = creating || !detail || name.trim() !== detail.name || fieldNames.some((field) => (fields[field] ?? '') !== (savedFields?.[field] ?? ''))

  function showErrors(errors: FieldErrors) {
    invalidField.current = Object.keys(errors)[0]
    setFieldErrors(errors)
  }

  // Focus after React has attached the error description to the input.
  useEffect(() => {
    const first = invalidField.current
    invalidField.current = undefined
    if (first === 'name') document.getElementById('template-name')?.focus()
    else if (first) fieldRefs.current[first]?.focus()
  }, [fieldErrors])

  if (forbidden) return <PermissionDenied />
  if (!creating && loadError && !detail) {
    if (loadError.status === 404) {
      return (
        <EmptyState
          icon={FileCode02}
          title="Template not found"
          hint="It may belong to another tenant or the link is wrong."
          action={<BackLink />}
        />
      )
    }
    return (
      <div className="space-y-3">
        <BackLink />
        <ErrorState message={`Could not load the template: ${loadError.message}`} />
        <Button variant="secondary" onClick={() => setGeneration((value) => value + 1)}>
          <RefreshCw01 className="size-4" /> Retry
        </Button>
      </div>
    )
  }
  if (!creating && !detail) return <Spinner label="Loading template…" />

  function changeFamily(next: NotificationTemplateFamily) {
    setFamily(next)
    setFocusedField(null)
    setFields((current) => familyFields(next, current))
    setFieldErrors({})
  }

  function changeField(field: string, value: string) {
    setFields((current) => ({ ...current, [field]: value }))
    setFieldErrors((current) => {
      if (!(field in current)) return current
      const rest = { ...current }
      delete rest[field]
      return rest
    })
  }

  function insertVariable(token: string) {
    const target = insertionField
    const element = fieldRefs.current[target]
    const current = fields[target] ?? ''
    // Before any field was focused the cursor position means nothing, so the token goes at the end.
    const focused = focusedField === target && element
    const start = focused ? element.selectionStart ?? current.length : current.length
    const end = focused ? element.selectionEnd ?? start : start
    const next = current.slice(0, start) + token + current.slice(end)
    changeField(target, next)
    const caret = start + token.length
    window.setTimeout(() => {
      element?.focus()
      element?.setSelectionRange(caret, caret)
    }, 0)
  }

  function validateLocally(): boolean {
    const errors: FieldErrors = {}
    if (name.trim() === '') errors.name = 'Enter a name.'
    for (const field of fieldNames) {
      if (byteLength(fields[field] ?? '') > TEMPLATE_FIELD_MAX_BYTES) errors[field] = `Shorten this field to ${TEMPLATE_FIELD_MAX_BYTES / 1024} KiB or less in UTF-8.`
    }
    const blank = fieldNames.every((field) => (fields[field] ?? '').trim() === '')
    if (blank && !errors[fieldNames[0]]) errors[fieldNames[0]] = 'Write at least one field.'
    showErrors(errors)
    setFormError(null)
    return Object.keys(errors).length === 0
  }

  /** Routes a failed mutation to the field it names, the stale-revision reload, or the form. */
  async function handleError(caught: unknown) {
    const validation = templateValidationError(caught)
    if (validation) {
      if (validation.field && fieldNames.includes(validation.field)) {
        showErrors({ [validation.field]: validation })
        setFormError(null)
      } else {
        setFormError(formatValidation(validation))
      }
      return
    }
    if (caught instanceof ApiError && caught.status === 409) {
      await load(true)
      return
    }
    if (isForbidden(caught)) return setForbidden(true)
    setFormError(errorMessage(caught))
  }

  async function retryLoad() {
    setBusy('reload')
    try {
      await load(true)
    } finally {
      setBusy(null)
    }
  }

  function sentFields(): Record<string, string> {
    return Object.fromEntries(fieldNames.filter((field) => (fields[field] ?? '') !== '').map((field) => [field, fields[field]]))
  }

  async function save() {
    if (busy) return
    setNotice(null)
    if (!validateLocally()) return
    setBusy('save')
    try {
      if (creating) {
        const created = await api.createNotificationTemplate({ name: name.trim(), event_type: eventType, family, locale, fields: sentFields() })
        const state: EditorLocationState = { notice: 'Draft created as version 1. Activate it to make it render.' }
        navigate(`/settings/templates/${encodeURIComponent(created.id)}`, { replace: true, state })
        return
      }
      if (!detail) return
      const trimmed = name.trim()
      const updated = await api.updateNotificationTemplate(detail.id, {
        name: trimmed !== detail.name ? trimmed : undefined,
        fields: sentFields(),
        revision: detail.revision,
      })
      setDetail(updated)
      setName(updated.name)
      await refreshVersions(detail.id)
      setNotice(`Saved version ${updated.latest_version}. What renders does not change until you activate it.`)
    } catch (caught) {
      await handleError(caught)
    } finally {
      setBusy(null)
    }
  }

  async function change(action: 'activate' | 'rollback' | 'archive', version?: number) {
    if (!detail || busy) return
    setNotice(null)
    setFormError(null)
    setFieldErrors({})
    setBusy(action === 'rollback' ? `rollback-${version}` : action)
    try {
      const updated =
        action === 'activate'
          ? await api.activateNotificationTemplate(detail.id, { revision: detail.revision, version: detail.latest_version })
          : action === 'rollback'
            ? await api.rollbackNotificationTemplate(detail.id, { revision: detail.revision, version: version ?? 0 })
            : await api.archiveNotificationTemplate(detail.id, { revision: detail.revision })
      setDetail(updated)
      await refreshVersions(detail.id)
      const archivedOther = updated.archived_template_id
        ? ' The template that was active for the same event, family and language has been archived.'
        : ''
      setNotice(
        action === 'archive'
          ? 'Archived. Saved versions remain available in version history.'
          : `Version ${updated.active_version} now renders.${archivedOther}`,
      )
    } catch (caught) {
      await handleError(caught)
    } finally {
      setBusy(null)
    }
  }

  const eventOptions = [
    { value: ANY_EVENT, label: 'Any event (*)' },
    ...(catalog ?? []).map((spec) => ({ value: spec.type, label: spec.label || spec.type })),
    // A cloned key shows while the catalog loads, and when the catalog no longer lists its event.
    ...(eventType !== ANY_EVENT && !(catalog ?? []).some((spec) => spec.type === eventType) ? [{ value: eventType, label: eventType }] : []),
  ]
  const latestRenders = detail && renderingVersion(detail) === detail.latest_version

  return (
    <div className="space-y-6">
      <BackLink />
      <header className="flex flex-wrap items-center gap-3">
        <h2 className="wrap-anywhere text-lg font-semibold text-primary">{creating ? 'New template' : detail?.name}</h2>
        {detail && <StatusBadge status={detail.status} />}
        {detail && <span className="text-sm text-secondary">{versionSummary(detail)}</span>}
      </header>
      {detail?.status === 'archived' && (
        <p className="text-sm text-secondary">
          Delivery skips this template. Synapse looks for another active template for the channel, event or all events, then checks the built-in defaults.
        </p>
      )}

      {notice && (
        <p role="status" className="rounded-lg border border-success/30 bg-success/10 px-4 py-2 text-sm text-success-primary">
          {notice}
        </p>
      )}
      {formError && <ErrorState message={formError} />}
      {detail && loadError && (
        <div className="space-y-2">
          <ErrorState message={`Could not reload this template. Your edits are still here. ${loadError.message}`} />
          <Button variant="secondary" loading={busy === 'reload'} disabled={busy !== null} onClick={() => void retryLoad()}>Reload template</Button>
        </div>
      )}

      <div className="grid grid-cols-1 items-start gap-6 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Card title="Template" bodyClass="max-sm:p-4">
          <form
            className="@container space-y-5"
            onSubmit={(event) => {
              event.preventDefault()
              void save()
            }}
          >
            <div className="space-y-1.5">
              <Field label="Name" htmlFor="template-name">
                <Input
                  id="template-name"
                  readOnly={busy !== null}
                  value={name}
                  maxLength={200}
                  aria-invalid={fieldErrors.name ? true : undefined}
                  aria-describedby={fieldErrors.name ? 'template-name-error' : undefined}
                  onChange={(event) => {
                    setName(event.target.value)
                    setFieldErrors(({ name: _drop, ...rest }) => rest)
                  }}
                />
              </Field>
              {fieldErrors.name && (
                <p id="template-name-error" className="text-sm text-error-primary">
                  {fieldMessage(fieldErrors.name, eventType)}
                </p>
              )}
            </div>

            {creating ? (
              <div className="grid grid-cols-1 gap-4 @xl:grid-cols-3">
                <Field label="Event" htmlFor="template-event" hint="A template for any event (*) is used when no event-specific template matches.">
                  <Select
                    id="template-event"
                    className={SELECT_WIDTH}
                    ariaLabel="Event"
                    ariaDescribedBy="template-event-hint"
                    disabled={busy !== null}
                    value={eventType}
                    onValueChange={(value) => {
                      setEventType(value)
                      setFieldErrors({})
                    }}
                    options={eventOptions}
                  />
                </Field>
                <Field label="Channel family" htmlFor="template-family" hint="Channels of one family render the same fields.">
                  <Select
                    id="template-family"
                    className={SELECT_WIDTH}
                    ariaDescribedBy="template-family-hint"
                    disabled={busy !== null}
                    ariaLabel="Channel family"
                    value={family}
                    onValueChange={(value) => changeFamily(value as NotificationTemplateFamily)}
                    options={TEMPLATE_FAMILIES.map((value) => ({ value, label: FAMILY_LABEL[value] }))}
                  />
                </Field>
                <Field label="Language" htmlFor="template-locale" hint="Any language (*) is used when no template for the channel's language exists.">
                  <Select
                    id="template-locale"
                    className={SELECT_WIDTH}
                    ariaDescribedBy="template-locale-hint"
                    disabled={busy !== null}
                    ariaLabel="Language"
                    value={locale}
                    onValueChange={(value) => setLocale(value as NotificationTemplateLocale)}
                    options={TEMPLATE_LOCALES.map((value) => ({ value, label: LOCALE_LABEL[value] }))}
                  />
                </Field>
              </div>
            ) : (
              <div className="space-y-2">
                <dl className="grid grid-cols-1 gap-4 text-sm @xl:grid-cols-3">
                  <KeyFact label="Event" value={eventLabel(catalog ?? [], eventType)} />
                  <KeyFact label="Channel family" value={FAMILY_LABEL[family]} info={FAMILY_INFO[family]} />
                  <KeyFact label="Language" value={LOCALE_LABEL[locale] ?? locale} />
                </dl>
                <p className="text-xs text-tertiary">The event, family and language are fixed after creation.</p>
              </div>
            )}
            {catalogError && (
              <div className="flex flex-wrap items-center gap-2">
                <p role="alert" className="text-sm text-warning-primary">Could not load the event catalog: {catalogError}</p>
                <Button type="button" variant="secondary" onClick={() => setCatalogRequest((v) => v + 1)}>Retry catalog</Button>
              </div>
            )}

            {fieldNames.map((field) => {
              const issue = fieldErrors[field]
              return (
                <div key={field} className="space-y-1 wrap-anywhere">
                  <TextArea
                    label={FIELD_LABEL[field] ?? field}
                    isReadOnly={busy !== null}
                    rows={field === 'body' || field === 'description' ? 8 : 2}
                    value={fields[field] ?? ''}
                    onChange={(value) => changeField(field, value)}
                    onFocus={() => setFocusedField(field)}
                    isInvalid={Boolean(issue)}
                    hint={issue && fieldMessage(issue, eventType)}
                    textAreaRef={(element) => {
                      fieldRefs.current[field] = element
                    }}
                    textAreaClassName="font-mono"
                  />
                  {typeof issue === 'object' && issue.code && (
                    <details className="text-xs text-secondary">
                      <summary className="cursor-pointer font-medium">Validation details</summary>
                      <p>{issue.code}{issue.event_type && ` · Checked against ${issue.event_type}`}</p>
                    </details>
                  )}
                </div>
              )
            })}

            <div className="flex flex-wrap items-center justify-end gap-2 border-t border-secondary pt-4">
              <Button type="submit" loading={busy === 'save'} disabled={busy !== null || !dirty}>
                {creating ? 'Create draft' : 'Save new version'}
              </Button>
              {!creating && detail && (
                <>
                  <Button
                    type="button"
                    variant="secondary-color"
                    loading={busy === 'activate'}
                    disabled={busy !== null || dirty || latestRenders}
                    title={dirty ? 'Save your changes first; activation renders a saved version.' : latestRenders ? 'The latest version already renders.' : undefined}
                    onClick={() => void change('activate')}
                  >
                    <CheckCircle className="size-4" /> Activate v{detail.latest_version}
                  </Button>
                  {detail.status !== 'archived' && (
                    <Button type="button" variant="ghost" loading={busy === 'archive'} disabled={busy !== null} onClick={() => void change('archive')}>
                      <Archive className="size-4" /> Archive
                    </Button>
                  )}
                </>
              )}
            </div>
          </form>
        </Card>

        <div className="min-w-0 space-y-6">
          {catalog === undefined ? <Spinner label="Loading variables…" /> : !catalogError && (
            <Card bodyClass="max-sm:p-4">
              <VariablePicker key={eventType} eventType={eventType} variables={variables} target={FIELD_LABEL[insertionField] ?? insertionField} disabled={busy !== null} onInsert={insertVariable} />
            </Card>
          )}
          <PreviewPanel templateId={detail?.id} templateEventType={eventType} family={family} locale={locale} fields={fields} catalog={catalog ?? []} />
        </div>
      </div>

      {!creating && detail && (
        <Card
          title={
            <span className="inline-flex items-center gap-1.5">
              Version history
              <InfoNote label="About versions">
                Versions are append-only. Rolling back activates an earlier version; it never rewrites one.
              </InfoNote>
            </span>
          }
        >
          {historyError && (
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <p role="alert" className="text-sm text-warning-primary">The change was saved, but version history may be out of date.</p>
              <Button variant="secondary" disabled={busy !== null} onClick={() => void refreshVersions(detail.id)}>Retry history</Button>
            </div>
          )}
          <VersionHistory
            detail={detail}
            versions={versions}
            fieldNames={TEMPLATE_FAMILY_FIELDS[detail.family]}
            busy={busy}
            hasOlder={hasOlder}
            loadingOlder={loadingOlder}
            olderError={olderError}
            onLoadOlder={() => void loadOlder()}
            loadVersion={(version) => api.getNotificationTemplateVersion(detail.id, version)}
            onRollback={(version) => change('rollback', version)}
          />
        </Card>
      )}
    </div>
  )
}

function KeyFact({ label, value, info }: { label: string; value: string; info?: string }) {
  return (
    <div>
      <dt className="flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-tertiary">
        {label}
        {info && <InfoNote label={`About ${label.toLowerCase()}`}>{info}</InfoNote>}
      </dt>
      <dd className="mt-1 text-primary wrap-anywhere">{value}</dd>
    </div>
  )
}

function BackLink() {
  return (
    <Link to="/settings/templates" className="inline-flex items-center gap-1.5 text-sm font-semibold text-brand-secondary hover:underline">
      <ArrowLeft className="size-4" /> All templates
    </Link>
  )
}

export default TemplateEditor
