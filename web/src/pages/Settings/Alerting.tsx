import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { BellRinging01, Plus, Send01, Trash01 } from '@untitledui/icons'
import { api, ApiError } from '../../lib/api'
import type {
  NotificationChannel,
  NotificationChannelType,
  NotificationDelivery,
  NotificationSourceFailure,
  NotificationEventSpec,
  NotificationEventType,
  NotificationDataClass,
  NotificationLocale,
  NotificationRule,
  NotificationRuleFilter,
} from '../../lib/api'
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  Field,
  Input,
  Pill,
  Select,
  Spinner,
} from '../../components/ui'
import { useToast } from '../../components/synapse/Toast'
import { ConfirmDialog } from '../../components/synapse/ConfirmDialog'
import { TextAreaBase } from '@/components/base/textarea/textarea'
import {
  capabilityActionBlocked, capabilityHint, disabledCapability, disabledChannelTypeReason,
  loadCapabilities, notificationChannelTypes, PROVIDERS_DISABLED_SWITCH, resetCapabilityCache, type CapabilityIndex,
} from '../../lib/capabilities'
import { useFetch } from '../../hooks'
import { canManageIntegrations, isAdminRole } from '../../lib/roles'
import { RuleTargetPicker } from './RuleTargetPicker'
import {
  CHANNEL_DESTINATIONS,
  CHANNEL_TYPE_ORDER,
  TELEGRAM_CHAT_PATTERN,
  channelTypeLabel,
  replaceDestinationHint,
} from './channelDestinations'
import { ChannelTemplateFields, RuleTemplatePreview } from './ChannelTemplateBinding'
import { SlackBotDestinationFields, slackBotDestinationValid } from './SlackBotDestination'
import { PersonalDelivery } from './PersonalDelivery'
import { MultiSelect } from '../../components/base/select/multi-select'

// A new rule starts on the most common subscription when the catalog offers it.
const DEFAULT_RULE_EVENT = 'vulnerability_action.created'
function ruleFilterValues(value: string): string[] {
  return value
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
}
// eventLabel names an event type from the server catalog, falling back to the raw type for one the
// catalog no longer declares.
function eventLabel(eventTypes: NotificationEventSpec[], type: string) {
  return eventTypes.find((e) => e.type === type)?.label ?? type
}

function selectedRuleEventTypes(rule: Pick<NotificationRule, 'event_type' | 'event_types'>): string[] {
  return rule.event_types && rule.event_types.length > 0 ? rule.event_types : [rule.event_type]
}
const stateTone: Record<string, string> = {
  delivered: 'text-success-primary',
  pending: 'text-tertiary',
  retrying: 'text-warning-primary',
  dead_letter: 'text-error-primary',
  cancelled: 'text-tertiary',
}

function redriveDestination(channel?: NotificationChannel, recipient?: string): string | undefined {
  if (!channel) return undefined
  if (channel.type !== 'email') return channel.destination
  const at = recipient?.lastIndexOf('@') ?? -1
  return recipient && at > 0 && at < recipient.length - 1
    ? recipient.slice(at + 1).toLowerCase()
    : 'Email recipient'
}

export function Alerting() {
  const { notify } = useToast()
  const { data: me } = useFetch(() => api.me(), { deps: [] })
  // manage_integrations runs channels, rules and history; only administer adds a channel or
  // changes where one delivers (#1358).
  const canAdmin = isAdminRole(me?.role)
  const canManage = canManageIntegrations(me?.role)
  const [channels, setChannels] = useState<
    NotificationChannel[] | null | undefined
  >(undefined)
  const [editingChannel, setEditingChannel] = useState<
    NotificationChannel | undefined
  >()
  const [editingRule, setEditingRule] = useState<NotificationRule | undefined>()
  const [historyVersion, setHistoryVersion] = useState(0)
  const [hasSeenChannels, setHasSeenChannels] = useState(false)
  const [rules, setRules] = useState<NotificationRule[]>([])
  const [rulesError, setRulesError] = useState<string | null>(null)
  const [eventTypes, setEventTypes] = useState<NotificationEventSpec[]>()
  const [catalogError, setCatalogError] = useState<string | null>(null)
  const [capabilities, setCapabilities] = useState<CapabilityIndex>()
  const disabled = disabledCapability(capabilities, 'notifications')
  const [channelTypes, setChannelTypes] = useState<string[] | null>(null)
  const [checking, setChecking] = useState(false)
  const notifications = capabilities?.get('notifications')
  const [channelsError, setChannelsError] = useState<string | null>(null)
  const channelRequest = useRef(0)
  const canEditChannels = canManage && channelsError === null
  const testBlocked = checking ? 'Checking notification readiness…'
    : channelsError ? 'Retry loading channels before sending a test.' : capabilityActionBlocked(capabilities, 'notifications')
  // The catalog loads on its own so a failure there leaves channels and rules usable.
  const loadCatalog = useCallback(async () => {
    setCatalogError(null)
    try {
      setEventTypes(await api.listNotificationEventTypes())
    } catch (e) {
      setCatalogError(
        e instanceof Error ? e.message : 'Could not load notification event types',
      )
    }
  }, [])
  const loadRules = useCallback(async () => {
    setRulesError(null)
    try {
      setRules(await api.listNotificationRules())
    } catch (e) {
      setRules([])
      setRulesError(e instanceof Error ? e.message : 'Could not load routing rules')
    }
  }, [])
  const load = useCallback(async (source: 'settings' | 'history' = 'settings') => {
    const request = ++channelRequest.current
    setChecking(true)
    if (source === 'history') resetCapabilityCache()
    const index = await loadCapabilities()
    if (request !== channelRequest.current) return { index, channels: null }
    setCapabilities(index)
    // A failed read invalidates readiness but cannot lift the last confirmed provider restrictions.
    if (index !== undefined) setChannelTypes(notificationChannelTypes(index))
    const off = disabledCapability(index, 'notifications')
    if (!off && source === 'settings') {
      void loadCatalog()
      void loadRules()
    }
    try {
      const current = off ? [] : await api.listNotificationChannels()
      if (request !== channelRequest.current) return { index, channels: null }
      setChannels(current)
      // A later empty list must not unmount a draft that started with channels.
      if (current.length > 0) setHasSeenChannels(true)
      setChannelsError(null)
      if (source === 'settings') setHistoryVersion((v) => v + 1)
      return { index, channels: current }
    } catch (e) {
      if (request === channelRequest.current) {
        // Keep the editor mounted with the last channel names until a retry succeeds.
        setChannels((previous) => previous ?? null)
        setChannelsError(e instanceof Error && e.message ? e.message : 'Could not load notification channels')
      }
      return { index, channels: null }
    } finally {
      if (request === channelRequest.current) setChecking(false)
    }
  }, [loadCatalog, loadRules])
  useEffect(() => {
    if (canManage) void load()
  }, [load, canManage])
  const hasChannels = channels != null && channels.length > 0
  const readinessShownInList = channels?.some((channel) =>
    channel.enabled && channel.health?.state !== 'paused' && !disabledChannelTypeReason(channel.type, channelTypes),
  )
  const hasRoutableEvents = eventTypes !== undefined && eventTypes.some((event) => !event.operator_only)
  const ruleEditorReady = hasChannels && hasRoutableEvents
  return (
    <div className="space-y-6">
      {!me ? (
        <Spinner label="Loading permissions…" />
      ) : !canManage ? (
        <EmptyState
          icon={BellRinging01}
          title="Administrator access required"
          hint="Only tenant administrators and integration administrators can manage notification settings and delivery history."
        />
      ) : disabled ? (
        <EmptyState
          icon={BellRinging01}
          title="Notification framework is not enabled"
          hint={capabilityHint(disabled)}
        />
      ) : (
        <>
          {notifications?.readiness?.state === 'available' && (
            <p className="break-words text-sm text-tertiary">{capabilityHint(notifications)}</p>
          )}
          {channels !== undefined && testBlocked && !readinessShownInList && (
            <p className="break-words text-sm text-warning-primary">{testBlocked}</p>
          )}
          {channels !== undefined && (
            <ChannelCreate
              key={editingChannel ? `${editingChannel.id}:${editingChannel.type}:${editingChannel.revision}` : 'new-channel'}
              initial={editingChannel}
              current={editingChannel && channels?.find((item) => item.id === editingChannel.id)}
              onCancel={() => setEditingChannel(undefined)}
              canAdmin={canAdmin}
              canManage={canEditChannels}
              types={channelTypes}
              onCreated={() => {
                setEditingChannel(undefined)
                void load()
              }}
            />
          )}
          {channelsError ? (
            <Card title="Channels">
              <ErrorState message={channelsError} />
              <Button variant="secondary" className="mt-3" onClick={() => void load('history')}>
                Retry channels
              </Button>
            </Card>
          ) : !channels && (
            <Spinner label="Loading notification settings…" />
          )}
          {channels && (
            <ChannelList
              channels={channels}
              types={channelTypes}
              canAdmin={canEditChannels}
              testBlocked={testBlocked}
              refresh={load}
              notify={notify}
              onEdit={setEditingChannel}
            />
          )}
          {hasChannels && catalogError && (
            <Card title="Add routing rule">
              <ErrorState message={catalogError} />
              <div className="mt-3">
                <Button variant="secondary" onClick={() => void loadCatalog()}>
                  Retry
                </Button>
              </div>
            </Card>
          )}
          {hasChannels && !eventTypes &&
            !catalogError && <Spinner label="Loading event types…" />}
          {hasChannels && eventTypes && !hasRoutableEvents && (
              <EmptyState
                icon={BellRinging01}
                title="No routable event types"
                hint="This deployment declares no event types that routing rules can match."
              />
            )}
          {hasSeenChannels && channels && hasRoutableEvents && (
            <RuleCreate
              channels={channels}
              eventTypes={eventTypes}
              canAdmin={canEditChannels}
              key={editingRule?.id ?? 'new-rule'}
              initial={editingRule}
              onCancel={() => setEditingRule(undefined)}
              onCreated={() => {
                setEditingRule(undefined)
                void load()
              }}
            />
          )}
          {rulesError ? (
            <Card title="Routing rules">
              <ErrorState message={rulesError} />
              <Button variant="secondary" className="mt-3" onClick={() => void loadRules()}>
                Retry routing rules
              </Button>
            </Card>
          ) : (
            <RuleList
              onEdit={ruleEditorReady && canEditChannels ? setEditingRule : undefined}
              rules={rules}
              channels={channels ?? []}
              eventTypes={eventTypes ?? []}
              canAdmin={canManage}
              refresh={load}
            />
          )}
          {canManage && channels !== undefined && (
            <PersonalDelivery canManage={canManage} eventTypes={eventTypes ?? []} />
          )}
          {canManage && channels !== undefined && (
            <DeliveryHistory
              key={historyVersion}
              capabilities={capabilities}
              checking={checking}
              refreshReadiness={() => load('history')}
              canAdmin={canAdmin}
              channels={channelsError ? null : channels}
              eventTypes={eventTypes ?? []}
            />
          )}
        </>
      )}
    </div>
  )
}

const CHANNEL_TYPES: { value: NotificationChannelType; label: string }[] =
  CHANNEL_TYPE_ORDER.map((value) => ({
    value,
    label: CHANNEL_DESTINATIONS[value].label,
  }))

const DATA_CLASS_OPTIONS: { value: NotificationDataClass; label: string }[] = [
  { value: 'signal', label: 'Signal — event, severity, counts and link' },
  { value: 'summary', label: 'Summary — signal plus titles and names' },
  { value: 'detail', label: 'Detail — full declared event details' },
]

function defaultDataClass(type: NotificationChannelType): NotificationDataClass {
  return type === 'email' || type === 'webhook' ? 'summary' : 'signal'
}

function dataClassRank(value: NotificationDataClass): number {
  return DATA_CLASS_OPTIONS.findIndex((option) => option.value === value)
}

function ChannelCreate({
  initial,
  current,
  canAdmin,
  canManage,
  types,
  onCreated,
  onCancel,
}: {
  initial?: NotificationChannel
  current?: NotificationChannel
  /** Holds administer: may add a channel and change a destination. */
  canAdmin: boolean
  /** Holds manage_integrations: may rename, enable or disable an existing channel. */
  canManage: boolean
  /** Channel types the server advertises; null means it does not say, so offer every known type. */
  types: string[] | null
  onCreated: () => void
  onCancel: () => void
}) {
  const disabledReason = initial && disabledChannelTypeReason(initial.type, types)
  // An existing channel keeps its type in the list even if the server no longer offers it.
  const typeOptions = CHANNEL_TYPES.filter(
    (option) =>
      !types || types.includes(option.value) || option.value === initial?.type,
  )
  const [type, setType] = useState<NotificationChannelType>(
    initial?.type ?? typeOptions[0]?.value ?? 'webhook',
  )
  const draftBlocked = !initial && !!types && !types.includes(type)
  const editConflict = !initial || !canManage ? null
    : !current ? 'This channel is no longer listed. Refresh delivery history to check again or cancel this edit.'
    : current.revision == null || current.revision !== initial.revision || current.type !== initial.type
      ? 'This channel changed. Select Edit channel to open the latest version and discard this draft, or cancel this edit.'
      : null
  const saveBlocked = draftBlocked || !!editConflict || !(initial ? canManage : canAdmin)
  const [name, setName] = useState(initial?.name ?? '')
  const [url, setURL] = useState('')
  const [secret, setSecret] = useState('')
  // Telegram: the bot token is `secret`; the chat and optional forum topic sit beside it.
  const [chatId, setChatId] = useState('')
  const [threadId, setThreadId] = useState('')
  // Slack bot: the bot token is `secret`; the conversation and the shared switch sit beside it.
  const [conversationId, setConversationId] = useState('')
  const [allowShared, setAllowShared] = useState(false)
  const [recipients, setRecipients] = useState(
    initial?.recipients?.join(', ') ?? '',
  )
  // The template binding (#1371) is not a destination, so manage_integrations may change it.
  const [templateId, setTemplateId] = useState(initial?.template_id ?? '')
  const [locale, setLocale] = useState<NotificationLocale | ''>(initial?.locale ?? '')
  const [customBody, setCustomBody] = useState(initial?.custom_body ?? false)
  const [rawEvent, setRawEvent] = useState(initial?.raw_event ?? false)
  const initialDataClass = initial?.data_class ?? defaultDataClass(type)
  const [dataClass, setDataClass] = useState<NotificationDataClass>(initialDataClass)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // Without administer the destination is read-only: the server refuses a new URL, secret or
  // recipient list from an integration_admin with 403, so the form never sends one.
  const destinationLocked = !canAdmin
  const spec = CHANNEL_DESTINATIONS[type]
  // A Telegram destination is all or nothing: a new chat or topic needs the token again, and the
  // server refuses a partial one. A rename of an existing channel sends none of the three.
  const telegramTouched = !!(secret.trim() || chatId.trim() || threadId.trim())
  const telegramValid =
    (!!initial && !telegramTouched) ||
    (!!secret.trim() &&
      TELEGRAM_CHAT_PATTERN.test(chatId.trim()) &&
      (!threadId.trim() || /^\d{1,10}$/.test(threadId.trim())))
  const slackBotValid = slackBotDestinationValid(!!initial, secret, conversationId, allowShared)
  // A Slack bot destination is sent only when the administrator entered one; a rename sends none.
  const slackBotTouched = !!(secret.trim() || conversationId.trim() || allowShared)
  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (saveBlocked) return
    setBusy(true)
    setError(null)
    try {
      const input = {
        name: name.trim(),
        type,
        enabled: initial?.enabled ?? true,
        revision: initial?.revision,
        url:
          spec.kind === 'recipients' ||
          spec.kind === 'telegram' ||
          spec.kind === 'slack_bot' ||
          destinationLocked
            ? undefined
            : url.trim(),
        secret:
          spec.kind === 'slack_bot'
            ? !destinationLocked && slackBotTouched
              ? secret.trim()
              : undefined
            : (spec.kind === 'signed_url' || spec.kind === 'telegram') &&
                !destinationLocked
              ? spec.kind === 'telegram'
                ? secret.trim()
                : secret
              : undefined,
        conversation_id:
          spec.kind === 'slack_bot' && !destinationLocked && slackBotTouched
            ? conversationId.trim()
            : undefined,
        allow_shared_conversation:
          spec.kind === 'slack_bot' && !destinationLocked && slackBotTouched && allowShared
            ? true
            : undefined,
        chat_id:
          spec.kind === 'telegram' && !destinationLocked && chatId.trim()
            ? chatId.trim()
            : undefined,
        thread_id:
          spec.kind === 'telegram' && !destinationLocked && threadId.trim()
            ? Number(threadId.trim())
            : undefined,
        recipients:
          type !== 'email'
            ? undefined
            : destinationLocked
              ? initial?.recipients
              : recipients
                  .split(',')
                  .map((x) => x.trim())
                  .filter(Boolean),
        // Sent only when changed, so saving a rename never revalidates an existing binding.
        template_id:
          templateId !== (initial?.template_id ?? '') ? templateId : undefined,
        locale: locale !== (initial?.locale ?? '') ? locale : undefined,
        custom_body:
          type === 'webhook' && customBody !== (initial?.custom_body ?? false)
            ? customBody
            : undefined,
        // New channels omit the type's default so the server remains the authority for defaults.
        data_class:
          dataClass !== (initial?.data_class ?? defaultDataClass(type))
            ? dataClass
            : undefined,
        // A manager can turn an existing raw webhook off, but can never opt it back in.
        raw_event:
          type === 'webhook' &&
          (canAdmin || initial?.raw_event === true) &&
          rawEvent !== (initial?.raw_event ?? false)
            ? rawEvent
            : undefined,
      }
      if (initial) await api.updateNotificationChannel(initial.id, input)
      else await api.createNotificationChannel(input)
      setName('')
      setURL('')
      setSecret('')
      setChatId('')
      setThreadId('')
      setConversationId('')
      setAllowShared(false)
      setRecipients('')
      onCreated()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Failed to create channel')
    } finally {
      setBusy(false)
    }
  }
  if (!initial && !canAdmin)
    return (
      <Card title="Add notification channel">
        <p className="text-sm text-tertiary">
          Only tenant administrators can add a channel or change where one
          delivers. You can rename, test, switch on or off, resume and delete
          existing channels, and edit routing rules.
        </p>
      </Card>
    )
  if (!initial && typeOptions.length === 0)
    return (
      <Card title="Add notification channel">
        <p className="text-sm text-tertiary">
          The operator has disabled every notification channel type with{' '}
          <code>{PROVIDERS_DISABLED_SWITCH}</code>, so no channel can be added.
        </p>
      </Card>
    )
  return (
    <Card
      title={initial ? 'Edit notification channel' : 'Add notification channel'}
    >
      {draftBlocked && (
        <p id="channel-type-disabled" role="alert" className="mb-4 text-sm text-warning-primary">
          {channelTypeLabel(type)} is disabled. Choose an enabled type before adding this channel.
        </p>
      )}
      {editConflict && (
        <p id="channel-edit-conflict" role="alert" className="mb-4 text-sm text-warning-primary">
          {editConflict}
        </p>
      )}
      {disabledReason && (
        <p className="mb-4 text-sm text-warning-primary">
          {disabledReason} You can rename it or switch it
          off, but not switch it on or change its destination.
        </p>
      )}
      {initial && !destinationLocked && (
        <p className="mb-4 text-sm text-tertiary">
          {replaceDestinationHint(initial.type)}
        </p>
      )}
      {initial && destinationLocked && (
        <p className="mb-4 text-sm text-tertiary">
          Only tenant administrators can change this channel&apos;s
          destination. You can rename it here.
        </p>
      )}
      <form className="grid grid-cols-1 gap-4 md:grid-cols-2" onSubmit={submit}>
        <Field label="Type" htmlFor="notification-type">
          <Select
            id="notification-type"
            ariaDescribedBy={draftBlocked ? 'channel-type-disabled' : undefined}
            disabled={!!initial}
            value={type}
            onValueChange={(v) => {
              const next = v as NotificationChannelType
              setType(next)
              if (!initial && next !== type) {
                setURL('')
                setSecret('')
                setChatId('')
                setThreadId('')
                setConversationId('')
                setAllowShared(false)
                setRecipients('')
                setError(null)
                setDataClass(defaultDataClass(next))
                setRawEvent(false)
              }
            }}
            options={typeOptions}
          />
        </Field>
        <Field label="Name" htmlFor="notification-name">
          <Input
            id="notification-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Security operations"
          />
        </Field>
        {type === 'email' ? (
          <Field
            label="Recipients"
            htmlFor="notification-recipients"
            hint="Comma-separated; each recipient is delivered independently."
          >
            <Input
              id="notification-recipients"
              disabled={destinationLocked}
              value={recipients}
              onChange={(e) => setRecipients(e.target.value)}
              placeholder="security@example.com"
            />
          </Field>
        ) : spec.kind === 'telegram' ? (
          <>
            <Field
              label="Bot token"
              htmlFor="notification-bot-token"
              hint={
                initial
                  ? 'Write-only. Enter it again to change the bot, chat or topic.'
                  : 'Write-only after save.'
              }
            >
              <Input
                id="notification-bot-token"
                type="password"
                disabled={destinationLocked}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="123456789:AA…"
                autoComplete="new-password"
              />
            </Field>
            <Field
              label="Chat ID"
              htmlFor="notification-chat-id"
              hint="A numeric chat ID (groups start with -100) or an @channel username."
            >
              <Input
                id="notification-chat-id"
                disabled={destinationLocked}
                value={chatId}
                onChange={(e) => setChatId(e.target.value)}
                placeholder={initial ? 'Unchanged' : '-1001234567890'}
                autoComplete="off"
              />
            </Field>
            <Field
              label="Topic ID (optional)"
              htmlFor="notification-thread-id"
              hint="Posts into one topic of a forum supergroup."
            >
              <Input
                id="notification-thread-id"
                inputMode="numeric"
                disabled={destinationLocked}
                value={threadId}
                onChange={(e) => setThreadId(e.target.value)}
                autoComplete="off"
              />
            </Field>
          </>
        ) : spec.kind === 'slack_bot' ? (
          <SlackBotDestinationFields
            channelId={initial?.id}
            token={secret}
            onTokenChange={setSecret}
            conversationId={conversationId}
            onConversationChange={setConversationId}
            allowShared={allowShared}
            onAllowSharedChange={setAllowShared}
            disabled={destinationLocked}
          />
        ) : (
          <Field
            label={spec.urlLabel ?? 'Webhook URL'}
            htmlFor="notification-url"
            hint={spec.hint}
          >
            <Input
              id="notification-url"
              aria-describedby="notification-url-hint"
              type="password"
              disabled={destinationLocked}
              value={url}
              onChange={(e) => setURL(e.target.value)}
              placeholder={spec.placeholder ?? 'https://…'}
              autoComplete="off"
            />
          </Field>
        )}
        {(spec.kind === 'telegram' || spec.kind === 'slack_bot') && spec.hint && (
          <p className="text-sm text-tertiary md:col-span-2">{spec.hint}</p>
        )}
        {spec.kind === 'signed_url' && (
          <Field
            label={type === 'pagerduty' ? 'Routing key' : type === 'jsm' ? 'Integration API key' : 'HMAC secret'}
            htmlFor="notification-secret"
            hint={type === 'webhook' ? 'At least 16 characters; write-only after save.' : 'Write-only after save. Re-enter the full key to replace it.'}
          >
            <Input
              id="notification-secret"
              aria-describedby="notification-secret-hint"
              type="password"
              disabled={destinationLocked}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              autoComplete="new-password"
            />
          </Field>
        )}
        <ChannelTemplateFields
          type={type}
          templateId={templateId}
          locale={locale}
          onTemplateChange={(id) => {
            setTemplateId(id)
            // A custom body needs a bound template, so unbinding also opts out.
            if (!id) setCustomBody(false)
          }}
          onLocaleChange={setLocale}
          customBody={customBody}
          onCustomBodyChange={(on) => {
            setCustomBody(on)
            if (on) setRawEvent(false)
          }}
          rawEvent={rawEvent}
          onRawEventChange={(on) => {
            setRawEvent(on)
            if (on) {
              setCustomBody(false)
              setDataClass('detail')
            }
          }}
          canChangeRawEvent={canAdmin || rawEvent}
          disabled={!(initial ? canManage : canAdmin)}
        />
        <Field
          label="Data class"
          htmlFor="notification-data-class"
          hint={
            rawEvent
              ? 'Raw event delivery requires detail class.'
              : canAdmin
                ? 'Sets the most sensitive declared event data this destination can receive.'
                : 'You can lower this destination’s data class. Raising it requires a tenant administrator.'
          }
        >
          <Select
            id="notification-data-class"
            ariaDescribedBy="notification-data-class-hint"
            value={dataClass}
            disabled={rawEvent || !(initial ? canManage : canAdmin)}
            onValueChange={(value) => setDataClass(value as NotificationDataClass)}
            options={DATA_CLASS_OPTIONS.filter(
              (option) =>
                canAdmin || dataClassRank(option.value) <= dataClassRank(initialDataClass),
            )}
          />
        </Field>
        <div className="flex items-end md:col-span-2">
          <div className="flex-1">
            {error && <ErrorState message={error} />}
          </div>
          <Button
            type="submit"
            loading={busy}
            aria-describedby={editConflict ? 'channel-edit-conflict' : draftBlocked ? 'channel-type-disabled' : undefined}
            disabled={
              saveBlocked ||
              !name.trim() ||
              (spec.kind === 'recipients'
                ? !recipients.trim()
                : spec.kind === 'telegram'
                  ? !telegramValid
                  : spec.kind === 'slack_bot'
                    ? !slackBotValid
                    : !initial && !url.trim()) ||
              (spec.kind === 'signed_url' &&
                (!initial || !!url || !!secret) &&
                ((type === 'webhook' ? secret.length < 16 : !secret.trim()) || !url.trim()))
            }
          >
            <Plus className="size-4" />
            {initial ? 'Save channel' : 'Add channel'}
          </Button>
          {initial && (
            <Button type="button" variant="secondary" onClick={onCancel}>
              Cancel
            </Button>
          )}
        </div>
      </form>
    </Card>
  )
}

const PAUSE_REASONS: Record<string, string> = {
  consecutive_permanent_failures: 'consecutive permanent failures',
}

function failureCount(n: number) {
  return `${n} consecutive permanent failure${n === 1 ? '' : 's'}`
}

/** Explains a channel's delivery health (#1464) in one line; nothing for a healthy channel. */
function ChannelHealthLine({ channel }: { channel: NotificationChannel }) {
  const health = channel.health
  if (!health) return null
  const last = health.last_failure_code ? (
    <>
      {' '}
      (last: <code>{health.last_failure_code}</code>)
    </>
  ) : null
  if (health.state === 'paused')
    return (
      <p className="text-sm text-error-primary">
        Paused
        {health.paused_at
          ? ` since ${new Date(health.paused_at).toLocaleString()}`
          : ''}{' '}
        after {failureCount(health.consecutive_failures)}
        {last}. Nothing is sent until an administrator resumes it; fix the
        destination first.
      </p>
    )
  if (health.consecutive_failures > 0)
    return (
      <p className="text-sm text-warning-primary">
        {failureCount(health.consecutive_failures)}
        {last}. A delivered message resets this.
      </p>
    )
  return null
}

/** The channel's append-only pause and resume history, loaded on demand. */
function ChannelHealthHistory({ channelId }: { channelId: string }) {
  const { data, error, loading } = useFetch(
    () => api.listNotificationChannelHealthEvents(channelId),
    { deps: [channelId] },
  )
  if (loading) return <Spinner label="Loading pause history…" />
  if (error) return <ErrorState message={error} />
  if (!data || data.length === 0)
    return <p className="text-sm text-tertiary">This channel has never been paused.</p>
  return (
    <ul className="space-y-1 text-sm text-secondary" aria-label="Pause history">
      {data.map((e) => (
        <li key={e.id}>
          {new Date(e.occurred_at).toLocaleString()} ·{' '}
          {e.action === 'paused'
            ? `Paused by the worker after ${failureCount(e.failures)}`
            : `Resumed by ${e.actor}`}
          {e.failure_code ? (
            <>
              {' '}
              (<code>{e.failure_code}</code>)
            </>
          ) : null}
        </li>
      ))}
    </ul>
  )
}

export function ChannelList({
  onEdit,
  channels,
  types,
  canAdmin,
  testBlocked = null,
  refresh,
  notify,
}: {
  onEdit: (channel: NotificationChannel) => void
  channels: NotificationChannel[]
  /** Channel types the server advertises; null means it does not say. */
  types: string[] | null
  canAdmin: boolean
  /** Why a test send is not offered (readiness not reported available); null offers it. */
  testBlocked?: string | null
  refresh: () => void
  notify: (message: string, tone?: 'success' | 'error' | 'info') => void
}) {
  const [historyFor, setHistoryFor] = useState<string | null>(null)
  const listId = useId()
  async function action(fn: () => Promise<void>) {
    try {
      await fn()
    } catch (e) {
      notify(e instanceof ApiError && e.code ? `${e.message} (${e.code})` : e instanceof Error ? e.message : 'Channel action failed', 'error')
    }
  }
  if (channels.length === 0)
    return (
      <EmptyState
        icon={BellRinging01}
        title="No notification channels"
        hint="Add a chat, email, pager or signed webhook destination."
      />
    )
  async function toggle(c: NotificationChannel) {
    await api.updateNotificationChannel(c.id, {
      name: c.name,
      type: c.type,
      enabled: !c.enabled,
      recipients: c.recipients,
      revision: c.revision,
    })
    refresh()
  }
  return (
    <Card title="Channels" bodyClass="p-0">
      <ul className="divide-y divide-secondary">
        {channels.map((c) => {
          const paused = c.health?.state === 'paused'
          // A channel of a type the operator switched off keeps its settings but delivers nothing,
          // and the server refuses to test it or switch it on, so say why instead of failing.
          const offByOperator = disabledChannelTypeReason(c.type, types)
          const testReason = offByOperator ?? (!c.enabled ? 'Enable the channel before sending a test.'
            : paused ? 'Resume the channel before sending a test.' : testBlocked)
          const reasonId = `${listId}-test-${c.id}`
          return (
          <li
            key={c.id}
            className="flex flex-wrap items-center gap-3 px-5 py-4"
          >
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-semibold text-primary">{c.name}</span>
                <Pill
                  className={
                    c.enabled ? 'text-success-primary' : 'text-tertiary'
                  }
                >
                  {c.enabled ? 'Enabled' : 'Disabled'}
                </Pill>
                {paused && (
                  <Pill className="text-error-primary">
                    Paused:{' '}
                    {PAUSE_REASONS[c.health?.paused_reason ?? ''] ??
                      c.health?.paused_reason ??
                      'unknown reason'}
                  </Pill>
                )}
                <Pill>{channelTypeLabel(c.type)}</Pill>
                <Pill>Data: {c.data_class ?? defaultDataClass(c.type)}</Pill>
                {c.raw_event && <Pill className="text-warning-primary">Raw event</Pill>}
                {offByOperator && (
                  <Pill className="text-warning-primary">
                    Disabled by operator
                  </Pill>
                )}
              </div>
              <p className="truncate text-sm text-tertiary">{c.destination}</p>
              {testReason && (
                <p id={reasonId} className="break-words text-sm text-warning-primary">
                  {testReason}
                </p>
              )}
              <ChannelHealthLine channel={c} />
              {historyFor === c.id && (
                <div className="mt-2">
                  <ChannelHealthHistory channelId={c.id} />
                </div>
              )}
            </div>
            {paused && canAdmin && (
              <Button
                onClick={async () => {
                  await action(async () => {
                    await api.resumeNotificationChannel(c.id, c.revision)
                    notify(`${c.name} resumed. Deliveries start again from the next event.`, 'success')
                    refresh()
                  })
                }}
              >
                Resume
              </Button>
            )}
            <Button
              variant="secondary"
              aria-expanded={historyFor === c.id}
              onClick={() => setHistoryFor(historyFor === c.id ? null : c.id)}
            >
              History
            </Button>
            <Button
              variant="secondary"
              disabled={!canAdmin || !!testReason}
              aria-describedby={testReason ? reasonId : undefined}
              title={testReason ?? undefined}
              onClick={async () => {
                await action(async () => {
                  const r = await api.testNotificationChannel(c.id)
                  notify(`Test queued as ${r.delivery_id}.`, 'success')
                  refresh()
                })
              }}
            >
              <Send01 className="size-4" />
              Test
            </Button>
            <Button
              variant="secondary"
              disabled={!canAdmin || (!!offByOperator && !c.enabled)}
              aria-describedby={offByOperator && !c.enabled ? reasonId : undefined}
              onClick={() => void action(() => toggle(c))}
            >
              {c.enabled ? 'Disable' : 'Enable'}
            </Button>
            <Button
              variant="secondary"
              disabled={!canAdmin}
              onClick={() => onEdit(c)}
            >
              Edit channel
            </Button>
            <Button
              variant="secondary"
              disabled={!canAdmin}
              aria-label={`Delete ${c.name}`}
              onClick={async () => {
                await action(async () => {
                  await api.deleteNotificationChannel(c.id, c.revision)
                  refresh()
                })
              }}
            >
              <Trash01 className="size-4" />
            </Button>
          </li>
          )
        })}
      </ul>
    </Card>
  )
}

function teamCursor(cursor?: string): { offset: number; apiCursor?: string } {
  if (!cursor) return { offset: 0 }
  try {
    if (cursor.startsWith('api:')) return { offset: 0, apiCursor: cursor.slice(4) }
    if (cursor.startsWith('local:')) {
      const parsed = JSON.parse(cursor.slice(6)) as { offset?: number; apiCursor?: string }
      return { offset: Number(parsed.offset) || 0, apiCursor: parsed.apiCursor || undefined }
    }
  } catch {
    return { offset: 0 }
  }
  return { offset: 0, apiCursor: cursor }
}

/**
 * The recipient roles (#1415) a rule for this event may name. It mirrors
 * notification.RuleRoleSupported: assignee and team come from a finding the event is about, the
 * engagement lead from the event's engagement.
 */
function recipientRolesFor(
  event: string,
  spec: NotificationEventSpec | undefined,
): { value: string; label: string }[] {
  if (event === 'finding.mentioned') return [{ value: 'mentioned_user', label: 'The mentioned user' }]
  const out: { value: string; label: string }[] = []
  if (['approval.requested', 'approval.decided', 'approval.timed_out'].includes(event)) out.push({ value: 'approver', label: 'Eligible approvers' })
  const findingSubject = [
    'finding.commented', 'finding.created', 'finding.status_changed', 'finding.retest_completed',
    'sla.breached', 'risk_acceptance.created', 'risk_acceptance.expiring',
    'risk_acceptance.expired',
  ].includes(event)
  if (event === 'finding.ownership_changed' || event === 'sla.approaching_deadline' || findingSubject)
    out.push({ value: 'assignee', label: "The finding's assignee" })
  if (event === 'finding.ownership_changed' || findingSubject)
    out.push({ value: 'team_member', label: "Members of the finding's team" })
  if (spec?.has_engagement)
    out.push({ value: 'engagement_lead', label: 'The engagement lead' })
  return out
}

function RuleCreate({
  initial,
  channels,
  eventTypes,
  canAdmin,
  onCreated,
  onCancel,
}: {
  initial?: NotificationRule
  channels: NotificationChannel[]
  eventTypes: NotificationEventSpec[]
  canAdmin: boolean
  onCreated: () => void
  onCancel: () => void
}) {
  // Operator-only events are sent on demand and never matched by rules, so the form omits them.
  const ruleEvents = eventTypes.filter((e) => !e.operator_only)
  const [name, setName] = useState(initial?.name ?? '')
  const [event, setEvent] = useState<NotificationEventType>(
    initial?.event_type ??
      (ruleEvents.find((e) => e.type === DEFAULT_RULE_EVENT) ?? ruleEvents[0])
        ?.type ??
      '',
  )
  // The primary event stays first for legacy callers. Additional subscriptions retain their
  // saved order; the API receives the complete ordered set whenever it is multi-event.
  const [additionalEvents, setAdditionalEvents] = useState<NotificationEventType[]>(() =>
    (initial?.event_types ?? []).filter((type) => type !== initial?.event_type),
  )
  const [eventSelectionError, setEventSelectionError] = useState<string | null>(null)
  const selectedEvents = [event, ...additionalEvents.filter((type) => type !== event)]
  const selectedEventTypesForSave = additionalEvents.length > 0
    ? selectedEvents
    : initial?.event_types === undefined
      ? undefined
      : initial.event_types.length > 1
        ? []
        : initial.event_types.length === 1
          ? [event]
          : []
  const selectedSpecs = selectedEvents.map((type) => eventTypes.find((item) => item.type === type))
  // Each field below renders only when the catalog says this event type accepts its filter, so the
  // form cannot build a rule the server would reject or that could never match.
  const spec = eventTypes.find((e) => e.type === event)
  const allows = (filter: NotificationRuleFilter) =>
    selectedSpecs.length === selectedEvents.length &&
    selectedSpecs.every((item) => item?.filters.includes(filter))
  const [selected, setSelected] = useState<string[]>(
    event === 'finding.mentioned' ? [] : initial?.channel_ids ?? [channels[0]?.id].filter(Boolean),
  )
  const [cadence, setCadence] = useState<'immediate' | 'hourly' | 'daily'>(initial?.cadence ?? 'immediate')
  const [users, setUsers] = useState<string[]>(initial?.recipient_user_ids ?? [])
  const searchUsers = useCallback(async (query: string, cursor: string | undefined, signal: AbortSignal) => {
    const page = await api.notificationUserChoices(query, cursor, signal)
    return { items: (page.items ?? []).map((item) => ({ id: item.id, label: item.name || item.id })), next: page.next }
  }, [])
  const [engagements, setEngagements] = useState<string[]>(initial?.engagement_ids ?? [])
  const [teams, setTeams] = useState<string[]>(initial?.team_ids ?? [])
  const [allTeams, setAllTeams] = useState(initial?.all_teams ?? false)
  // Recipient roles (#1415) address people by their relation to the event, besides the channels.
  const [roles, setRoles] = useState<string[]>(initial?.recipient_roles ?? (event === 'finding.mentioned' ? ['mentioned_user'] : []))
  const availableRoles = recipientRolesFor(event, spec).filter((role) =>
    selectedSpecs.every((item, index) =>
      recipientRolesFor(selectedEvents[index], item).some((candidate) => candidate.value === role.value),
    ),
  )
  const chosenRoles = roles.filter((role) => availableRoles.some((r) => r.value === role))
  const missingChannels = selected.filter((id) => !channels.some((channel) => channel.id === id))
  const invalidRecipients = missingChannels.length > 0 ||
    (selected.length === 0 && chosenRoles.length === 0 && users.length === 0)
  const engagementCache = useRef<Promise<Array<{ id: string; name: string; client: string }>> | null>(null)
  const searchEngagements = useCallback(async (query: string, cursor: string | undefined, signal: AbortSignal) => {
    if (!engagementCache.current) {
      engagementCache.current = api.listEngagements().catch((err: unknown) => {
        engagementCache.current = null
        throw err
      })
    }
    const all = await engagementCache.current
    if (signal.aborted) throw new DOMException('The search was cancelled.', 'AbortError')
    const needle = query.trim().toLowerCase()
    const matches = all.filter((item) => {
      const haystack = `${item.name} ${item.id} ${item.client}`.toLowerCase()
      return needle === '' || haystack.includes(needle)
    })
    const start = cursor ? Number(cursor) || 0 : 0
    const page = matches.slice(start, start + 25)
    const next = start + 25 < matches.length ? String(start + 25) : undefined
    return { items: page.map((item) => ({ id: item.id, label: item.name || item.id })), next }
  }, [])
  const searchTeams = useCallback(async (query: string, cursor: string | undefined, signal: AbortSignal) => {
    const parsed = teamCursor(cursor)
    const page = await api.ownershipTeams(parsed.apiCursor, signal)
    if (signal.aborted) throw new DOMException('The search was cancelled.', 'AbortError')
    const needle = query.trim().toLowerCase()
    const matches = (page.items ?? [])
      .filter((team) => {
        const haystack = `${team.name} ${team.slug} ${team.id}`.toLowerCase()
        return needle === '' || haystack.includes(needle)
      })
      .map((team) => ({ id: team.id, label: team.name || team.slug || team.id, archived: team.archived }))
    const slice = matches.slice(parsed.offset, parsed.offset + 25)
    const nextOffset = parsed.offset + 25
    const next = nextOffset < matches.length
      ? `local:${JSON.stringify({ offset: nextOffset, apiCursor: parsed.apiCursor ?? '' })}`
      : page.next
        ? `api:${page.next}`
        : undefined
    return { items: slice, next }
  }, [])
  const [actions, setActions] = useState(
    initial?.action_types?.join(', ') ?? '',
  )
  const [findingKinds, setFindingKinds] = useState(initial?.finding_kinds?.join(', ') ?? '')
  const [fromStatuses, setFromStatuses] = useState(initial?.from_statuses?.join(', ') ?? '')
  const [toStatuses, setToStatuses] = useState(initial?.to_statuses?.join(', ') ?? '')
  const [retestResults, setRetestResults] = useState(initial?.retest_results?.join(', ') ?? '')
  const [scanKinds, setScanKinds] = useState(initial?.scan_kinds?.join(', ') ?? '')
  const [kinds, setKinds] = useState(initial?.kinds?.join(', ') ?? '')
  const [outcomes, setOutcomes] = useState(initial?.outcomes?.join(', ') ?? '')
  const [providers, setProviders] = useState(initial?.providers?.join(', ') ?? '')
  const [error, setError] = useState<string | null>(null)
  const [severity, setSeverity] = useState(
    initial ? initial.min_severity || 'any' : 'high',
  )
  const [leadHours, setLeadHours] = useState(
    String((initial?.lead_time_seconds ?? 86400) / 3600),
  )
  const [busy, setBusy] = useState(false)
  const incompatibleFilters = [
    ['engagement scopes', 'engagement_ids', engagements.length > 0],
    ['team scopes', 'team_ids', allTeams || teams.length > 0],
    ['action types', 'action_types', ruleFilterValues(actions).length > 0],
    ['finding kinds', 'finding_kinds', ruleFilterValues(findingKinds).length > 0],
    ['from statuses', 'from_statuses', ruleFilterValues(fromStatuses).length > 0],
    ['to statuses', 'to_statuses', ruleFilterValues(toStatuses).length > 0],
    ['retest results', 'retest_results', ruleFilterValues(retestResults).length > 0],
    ['scan kinds', 'scan_kinds', ruleFilterValues(scanKinds).length > 0],
    ['approval kinds', 'kinds', ruleFilterValues(kinds).length > 0],
    ['outcomes', 'outcomes', ruleFilterValues(outcomes).length > 0],
    ['providers', 'providers', ruleFilterValues(providers).length > 0],
    ['minimum severity', 'min_severity', severity !== 'any'],
    // The server applies the catalog lead-time default before validating every selected type.
    ['lead time', 'lead_time_seconds', selectedSpecs.some((item) => item?.has_lead_time)],
  ] as const
  const incompatibleFilterNames = selectedEvents.length > 1
    ? incompatibleFilters
      .filter(([, filter, present]) => present && !allows(filter))
      .map(([label]) => label)
    : []
  const incompatibleRoles = selectedEvents.length > 1
    ? roles.filter((role) => !availableRoles.some((item) => item.value === role))
    : []
  const mixedMention = selectedEvents.includes('finding.mentioned') && selectedEvents.length > 1
  const anyTeamScopedEvent = selectedSpecs.some((item) => item?.filters.includes('team_ids'))
  const incompatibleTeamSelection = selectedEvents.length > 1 && anyTeamScopedEvent && !allows('team_ids')
  const missingTeamScope = anyTeamScopedEvent && !incompatibleTeamSelection && !allTeams && teams.length === 0
  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!canAdmin || invalidRecipients) return
    setBusy(true)
    setError(null)
    try {
      if (eventSelectionError) throw new Error(eventSelectionError)
      if (mixedMention) {
        throw new Error('A mention event cannot share a rule with channel-routed events.')
      }
      if (incompatibleFilterNames.length > 0) {
        throw new Error(`Every selected event must support ${incompatibleFilterNames.join(', ')}. Change the event selection before saving.`)
      }
      if (incompatibleRoles.length > 0) {
        throw new Error('Every selected event must support the selected people recipients. Change the event selection before saving.')
      }
      if (incompatibleTeamSelection) {
        throw new Error('Every selected event must support the required team scope. Change the event selection before saving.')
      }
      if (missingTeamScope) {
        throw new Error('Choose at least one team or select all teams.')
      }
      const input = {
        name: name.trim(),
        enabled: initial?.enabled ?? true,
        event_type: event,
        // Omit legacy singles. A changed multi-rule explicitly sends [] to return it to one event.
        event_types: selectedEventTypesForSave,
        channel_ids: selectedEvents.includes('finding.mentioned') ? [] : selected,
        recipient_roles: selectedEvents.length > 1 ? roles : chosenRoles,
        recipient_user_ids: selectedEvents.includes('finding.mentioned') ? [] : users,
        cadence,
        // A saved engagement scope on an event without engagements is cleared rather than resent.
        engagement_ids: allows('engagement_ids') ? engagements : [],
        team_ids: allows('team_ids') && !allTeams ? teams : undefined,
        all_teams: allows('team_ids') ? allTeams : undefined,
        action_types: allows('action_types')
          ? ruleFilterValues(actions)
          : undefined,
        finding_kinds: allows('finding_kinds') ? ruleFilterValues(findingKinds) : undefined,
        from_statuses: allows('from_statuses') ? ruleFilterValues(fromStatuses) : undefined,
        to_statuses: allows('to_statuses') ? ruleFilterValues(toStatuses) : undefined,
        retest_results: allows('retest_results') ? ruleFilterValues(retestResults) : undefined,
        scan_kinds: allows('scan_kinds') ? ruleFilterValues(scanKinds) : undefined,
        kinds: allows('kinds') ? ruleFilterValues(kinds) : undefined,
        outcomes: allows('outcomes') ? ruleFilterValues(outcomes) : undefined,
        providers: allows('providers') ? ruleFilterValues(providers) : undefined,
        min_severity:
          allows('min_severity') && severity !== 'any' ? severity : undefined,
        lead_time_seconds: allows('lead_time_seconds')
          ? Number(leadHours) * 3600
          : undefined,
      }
      if (initial)
        await api.updateNotificationRule(initial.id, {
          ...input,
          revision: initial.revision,
        })
      else await api.createNotificationRule(input)
      setName('')
      onCreated()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not save rule')
    } finally {
      setBusy(false)
    }
  }
  function clearFiltersUnsupportedBy(nextEvent: string) {
    const nextFilters = eventTypes.find((item) => item.type === nextEvent)?.filters ?? []
    if (!nextFilters.includes('engagement_ids')) setEngagements([])
    if (!nextFilters.includes('team_ids')) {
      setTeams([])
      setAllTeams(false)
    }
    if (!nextFilters.includes('action_types')) setActions('')
    if (!nextFilters.includes('min_severity')) setSeverity('any')
    if (!nextFilters.includes('lead_time_seconds')) setLeadHours('24')
    if (!nextFilters.includes('finding_kinds')) setFindingKinds('')
    if (!nextFilters.includes('from_statuses')) setFromStatuses('')
    if (!nextFilters.includes('to_statuses')) setToStatuses('')
    if (!nextFilters.includes('retest_results')) setRetestResults('')
    if (!nextFilters.includes('scan_kinds')) setScanKinds('')
    if (!nextFilters.includes('kinds')) setKinds('')
    if (!nextFilters.includes('outcomes')) setOutcomes('')
    if (!nextFilters.includes('providers')) setProviders('')
  }
  function choosePrimaryEvent(nextEvent: string) {
    if (nextEvent === event) return
    if (additionalEvents.length === 0) {
      setEvent(nextEvent)
      setEventSelectionError(null)
      if (nextEvent === 'finding.mentioned') { setSelected([]); setRoles(['mentioned_user']); setUsers([]) }
      clearFiltersUnsupportedBy(nextEvent)
      return
    }
    const nextAdditional = [event, ...additionalEvents.filter((item) => item !== nextEvent && item !== event)]
    if (nextAdditional.length > 7) {
      setEventSelectionError('A routing rule can select at most eight event types.')
      return
    }
    setEvent(nextEvent)
    setAdditionalEvents(nextAdditional)
    setEventSelectionError(null)
  }
  function chooseAdditionalEvents(keys: Set<React.Key> | 'all') {
    if (keys === 'all') return
    const requested = [...keys].map(String).filter((type) => type !== event)
    const ordered = [
      ...additionalEvents.filter((type) => requested.includes(type)),
      ...requested.filter((type) => !additionalEvents.includes(type)),
    ]
    if (ordered.length > 7) {
      setEventSelectionError('A routing rule can select at most eight event types.')
      return
    }
    setAdditionalEvents(ordered)
    setEventSelectionError(null)
  }
  const additionalEventOptions = [
    ...ruleEvents.filter((item) => item.type !== event).map((item) => ({ id: item.type, label: item.label })),
    // A catalog change must not erase an event a rule already retains. It stays removable and is
    // resubmitted verbatim, while operator-only catalog entries are never new choices.
    ...additionalEvents
      .filter((type) => !ruleEvents.some((item) => item.type === type))
      .map((type) => ({ id: type, label: `${type} (not available for new rules)` })),
  ]
  return (
    <Card title={initial ? 'Edit routing rule' : 'Add routing rule'}>
      <form className="grid grid-cols-1 gap-4 md:grid-cols-2" onSubmit={submit}>
        <Field label="Name" htmlFor="notification-rule-name">
          <Input
            id="notification-rule-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="High risk to security team"
          />
        </Field>
        <Field label="Event" htmlFor="notification-event">
          <Select
            id="notification-event"
            value={event}
            onValueChange={choosePrimaryEvent}
            options={[
              ...ruleEvents.map((e) => ({ value: e.type, label: e.label })),
              // Keep a saved rule's type selectable even if the catalog stopped offering it.
              ...(event && !ruleEvents.some((e) => e.type === event)
                ? [{ value: event, label: eventLabel(eventTypes, event) }]
                : []),
            ]}
          />
        </Field>
        <MultiSelect
          label="Additional events"
          hint="Add up to seven events. The primary event stays first, so an existing single-event rule keeps its legacy behavior until you add another event."
          placeholder="No additional events"
          items={additionalEventOptions}
          selectedKeys={new Set(additionalEvents)}
          onSelectionChange={chooseAdditionalEvents}
          onReset={() => { setAdditionalEvents([]); setEventSelectionError(null) }}
          showFooter={false}
          selectedCountFormatter={(count) => `${count} additional event${count === 1 ? '' : 's'} selected`}
          isDisabled={!canAdmin || busy}
        >
          {(item) => <MultiSelect.Item {...item} selectionIndicator="checkbox" />}
        </MultiSelect>
        {eventSelectionError && <ErrorState message={eventSelectionError} />}
        {(mixedMention || incompatibleFilterNames.length > 0 || incompatibleRoles.length > 0 || incompatibleTeamSelection || missingTeamScope) && (
          <div role="alert" className="space-y-1 rounded-lg border border-warning-primary bg-warning-primary p-3 text-sm text-secondary md:col-span-2">
            {mixedMention && <p>Finding mentions use personal routing and cannot be mixed with channel-routed events.</p>}
            {incompatibleFilterNames.length > 0 && <p>These saved filters are not shared by every selected event: {incompatibleFilterNames.join(', ')}. They remain unchanged until the event selection supports them.</p>}
            {incompatibleRoles.length > 0 && <p>These saved people recipients are not supported by every selected event. They remain unchanged until the event selection supports them.</p>}
            {incompatibleTeamSelection && <p>Every selected event must support the required team scope. Choose only events that support team scopes together.</p>}
            {missingTeamScope && <p>Choose at least one team or select all teams.</p>}
          </div>
        )}
        {!selectedEvents.includes('finding.mentioned') && <fieldset className="space-y-2">
          <legend className="text-sm font-medium text-secondary">
            Channels
          </legend>
          {missingChannels.length > 0 && (
            <div className="space-y-2">
              <p id="notification-rule-missing-channels" role="alert" className="text-sm text-warning-primary">
                Remove missing channels or refresh delivery history to check again before saving.
              </p>
              {missingChannels.map((id) => (
                <Button
                  key={id}
                  type="button"
                  variant="secondary"
                  className="max-w-full break-all"
                  disabled={!canAdmin || busy}
                  onClick={() => setSelected(selected.filter((item) => item !== id))}
                >
                  Remove missing channel {id}
                </Button>
              ))}
            </div>
          )}
          {channels.map((c) => (
            <label key={c.id} className="flex gap-2 text-sm text-secondary">
              <input
                type="checkbox"
                checked={selected.includes(c.id)}
                onChange={(e) =>
                  setSelected(
                    e.target.checked
                      ? [...selected, c.id]
                      : selected.filter((id) => id !== c.id),
                  )
                }
              />
              {c.name}
            </label>
          ))}
        </fieldset>}
        <Field label="Delivery cadence" htmlFor="notification-cadence" hint="UTC hourly or daily digests batch channel messages. Critical and mandatory events, and personal inbox notices, are delivered immediately.">
          <Select id="notification-cadence" ariaDescribedBy="notification-cadence-hint" value={cadence} onValueChange={(value) => setCadence(value as typeof cadence)} options={[
            { value: 'immediate', label: 'Immediate' }, { value: 'hourly', label: 'Hourly digest' }, { value: 'daily', label: 'Daily digest' },
          ]} />
        </Field>
        {!selectedEvents.includes('finding.mentioned') && <RuleTargetPicker label="People (optional)" hint="Choose people in this tenant. Missing saved IDs stay selected; disabled or missing users receive no notification." selected={users} onChange={setUsers} search={searchUsers} disabled={!canAdmin || busy} />}
        <RuleTemplatePreview
          channels={channels.filter((c) => selected.includes(c.id))}
          eventType={event}
        />
        {availableRoles.length > 0 && (
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium text-secondary">
              Also notify people
            </legend>
            <p className="text-xs text-tertiary">
              They get an inbox notice, plus email, Slack or Teams as their own
              preferences and the tenant defaults allow.
            </p>
            {availableRoles.map((role) => (
              <label key={role.value} className="flex gap-2 text-sm text-secondary">
                <input
                  type="checkbox"
                  checked={chosenRoles.includes(role.value)}
                  disabled={!canAdmin}
                  onChange={(e) =>
                    setRoles(
                      e.target.checked
                        ? [...roles, role.value]
                        : roles.filter((r) => r !== role.value),
                    )
                  }
                />
                {role.label}
              </label>
            ))}
          </fieldset>
        )}
        {allows('engagement_ids') && (
          <RuleTargetPicker
            label="Engagements (optional)"
            hint="Leave unselected to match every engagement. A saved engagement that is missing from this directory stays on the rule until you remove it."
            selected={engagements}
            onChange={setEngagements}
            disabled={!canAdmin}
            search={searchEngagements}
          />
        )}
        {allows('action_types') && (
          <Field
            label="Action types (optional)"
            htmlFor="notification-actions"
            hint="new_exposure, escalation, withdrawal, reexposure, retest_required, risk_review"
          >
            <Input
              id="notification-actions"
              value={actions}
              onChange={(e) => setActions(e.target.value)}
            />
          </Field>
        )}
        {allows('kinds') && (
          <Field label="Approval kinds (optional)" htmlFor="notification-kinds" hint="agent, response">
            <Input id="notification-kinds" aria-describedby="notification-kinds-hint" value={kinds} onChange={(e) => setKinds(e.target.value)} />
          </Field>
        )}
        {allows('finding_kinds') && (
          <Field label="Finding kinds (optional)" htmlFor="notification-finding-kinds" hint="Comma-separated finding kinds">
            <Input id="notification-finding-kinds" aria-describedby="notification-finding-kinds-hint" value={findingKinds} onChange={(e) => setFindingKinds(e.target.value)} />
          </Field>
        )}
        {allows('from_statuses') && (
          <Field label="From statuses (optional)" htmlFor="notification-from-statuses" hint="Comma-separated statuses before the transition">
            <Input id="notification-from-statuses" aria-describedby="notification-from-statuses-hint" value={fromStatuses} onChange={(e) => setFromStatuses(e.target.value)} />
          </Field>
        )}
        {allows('to_statuses') && (
          <Field label="To statuses (optional)" htmlFor="notification-to-statuses" hint="Comma-separated statuses after the transition">
            <Input id="notification-to-statuses" aria-describedby="notification-to-statuses-hint" value={toStatuses} onChange={(e) => setToStatuses(e.target.value)} />
          </Field>
        )}
        {allows('retest_results') && (
          <Field label="Retest results (optional)" htmlFor="notification-retest-results" hint="Comma-separated retest results">
            <Input id="notification-retest-results" aria-describedby="notification-retest-results-hint" value={retestResults} onChange={(e) => setRetestResults(e.target.value)} />
          </Field>
        )}
        {allows('scan_kinds') && (
          <Field label="Scan kinds (optional)" htmlFor="notification-scan-kinds" hint="Comma-separated scan kinds">
            <Input id="notification-scan-kinds" aria-describedby="notification-scan-kinds-hint" value={scanKinds} onChange={(e) => setScanKinds(e.target.value)} />
          </Field>
        )}
        {allows('outcomes') && (
          <Field label="Outcomes (optional)" htmlFor="notification-outcomes" hint="Comma-separated outcomes">
            <Input id="notification-outcomes" aria-describedby="notification-outcomes-hint" value={outcomes} onChange={(e) => setOutcomes(e.target.value)} />
          </Field>
        )}
        {allows('providers') && (
          <Field label="Providers (optional)" htmlFor="notification-providers" hint="Comma-separated cloud providers">
            <Input id="notification-providers" aria-describedby="notification-providers-hint" value={providers} onChange={(e) => setProviders(e.target.value)} />
          </Field>
        )}
        {allows('team_ids') && (
          <fieldset className="space-y-3 md:col-span-2">
            <legend className="text-sm font-medium text-secondary">Affected teams</legend>
            <label className="flex gap-2 text-sm text-secondary">
              <input
                type="checkbox"
                checked={allTeams}
                onChange={(e) => setAllTeams(e.target.checked)}
              />
              All teams in this tenant
            </label>
            <RuleTargetPicker
              label="Team IDs"
              hint="Notify when any listed team gains or loses ownership, or its finding's assignee changes. Archived teams stay selected until you remove them."
              selected={teams}
              onChange={setTeams}
              disabled={!canAdmin || allTeams}
              search={searchTeams}
            />
          </fieldset>
        )}
        {allows('min_severity') && (
          <Field label="Minimum severity" htmlFor="notification-severity">
            <Select
              id="notification-severity"
              value={severity}
              onValueChange={setSeverity}
              options={[
                { value: 'any', label: 'Any severity (including unknown)' },
                ...['critical', 'high', 'medium', 'low', 'info'].map((v) => ({
                  value: v,
                  label: v,
                })),
              ]}
            />
          </Field>
        )}
        {allows('lead_time_seconds') && (
          <Field label="Lead time (hours)" htmlFor="notification-lead">
            <Input
              id="notification-lead"
              type="number"
              min="1"
              max="720"
              value={leadHours}
              onChange={(e) => setLeadHours(e.target.value)}
            />
          </Field>
        )}
        {error && <ErrorState message={error} />}
        <div className="flex justify-end gap-2 md:col-span-2">
          <Button
            type="submit"
            loading={busy}
            aria-describedby={missingChannels.length > 0 ? 'notification-rule-missing-channels' : undefined}
            disabled={
              !canAdmin ||
              !name.trim() ||
              !event ||
              !!eventSelectionError ||
              mixedMention ||
              incompatibleFilterNames.length > 0 ||
              incompatibleRoles.length > 0 ||
              incompatibleTeamSelection ||
              missingTeamScope ||
              invalidRecipients ||
              (allows('lead_time_seconds') &&
                (!Number.isFinite(Number(leadHours)) ||
                  Number(leadHours) < 1 ||
                  Number(leadHours) > 720))
            }
          >
            <Plus className="size-4" />
            {initial ? 'Save rule' : 'Add rule'}
          </Button>
          {initial && (
            <Button type="button" variant="secondary" onClick={onCancel}>
              Cancel
            </Button>
          )}
        </div>
      </form>
    </Card>
  )
}

function RuleList({
  onEdit,
  rules,
  channels,
  eventTypes,
  canAdmin,
  refresh,
}: {
  onEdit?: (rule: NotificationRule) => void
  rules: NotificationRule[]
  channels: NotificationChannel[]
  eventTypes: NotificationEventSpec[]
  canAdmin: boolean
  refresh: () => void
}) {
  const { notify } = useToast()
  async function action(fn: () => Promise<void>) {
    try {
      await fn()
    } catch (e) {
      notify(e instanceof Error ? e.message : 'Rule action failed', 'error')
    }
  }
  if (rules.length === 0) return null
  const channelName = (id: string) =>
    channels.find((c) => c.id === id)?.name ?? id
  return (
    <Card title="Routing rules" bodyClass="p-0">
      <ul className="divide-y divide-secondary">
        {rules.map((r) => (
          <li
            key={r.id}
            className="flex flex-wrap items-center gap-3 px-5 py-4"
          >
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="font-semibold text-primary">{r.name}</span>
                <Pill
                  className={
                    r.enabled ? 'text-success-primary' : 'text-tertiary'
                  }
                >
                  {r.enabled ? 'Enabled' : 'Disabled'}
                </Pill>
              </div>
              <p className="text-sm text-tertiary">
                {selectedRuleEventTypes(r).map((type) => eventLabel(eventTypes, type)).join(', ')} →{' '}
                {r.channel_ids.map(channelName).join(', ')}
                {r.cadence && r.cadence !== 'immediate' && ` · ${r.cadence} digest`}
                {r.recipient_user_ids && r.recipient_user_ids.length > 0 && ` · ${r.recipient_user_ids.length} selected people`}
                {r.recipient_roles && r.recipient_roles.length > 0 &&
                  `${r.channel_ids.length > 0 ? ' · ' : ''}People: ${r.recipient_roles.map((role) => role.replaceAll('_', ' ')).join(', ')}`}
              </p>
              {r.engagement_ids && r.engagement_ids.length > 0 && (
                <p className="text-sm text-tertiary">Engagements: {r.engagement_ids.join(', ')}</p>
              )}
              {selectedRuleEventTypes(r).includes('finding.ownership_changed') && (
                <p className="text-sm text-tertiary">
                  {r.all_teams ? 'All teams in this tenant' : `Teams: ${r.team_ids?.join(', ') ?? ''}`}
                </p>
              )}
            </div>
            <Button
              variant="secondary"
              disabled={!canAdmin}
              onClick={async () => {
                await action(async () => {
                  await api.updateNotificationRule(r.id, {
                    ...r,
                    enabled: !r.enabled,
                  })
                  refresh()
                })
              }}
            >
              {r.enabled ? 'Disable' : 'Enable'}
            </Button>
            <Button
              variant="secondary"
              disabled={!canAdmin || !onEdit}
              onClick={() => onEdit?.(r)}
            >
              Edit rule
            </Button>
            <Button
              variant="secondary"
              disabled={!canAdmin}
              aria-label={`Delete rule ${r.name}`}
              onClick={async () => {
                await action(async () => {
                  await api.deleteNotificationRule(r.id, r.revision)
                  refresh()
                })
              }}
            >
              <Trash01 className="size-4" />
            </Button>
          </li>
        ))}
      </ul>
    </Card>
  )
}

function redriveBlocked(index: CapabilityIndex, channels: NotificationChannel[] | null, delivery: NotificationDelivery) {
  const blocked = disabledChannelTypeReason(delivery.channel_type, notificationChannelTypes(index)) ?? capabilityActionBlocked(index, 'notifications')
  if (blocked) return blocked
  if (!channels) return 'Could not verify the original channel. Refresh to check again.'
  const channel = channels.find((item) => item.id === delivery.channel_id)
  if (!channel) return 'The original channel is missing. This delivery cannot be redriven.'
  if (channel.type !== delivery.channel_type) return 'The channel type has changed. This delivery cannot be redriven.'
  if (!channel.enabled) return 'Enable the channel before redriving this delivery.'
  if (channel.health?.state === 'paused') return 'Resume the channel before redriving this delivery.'
  if (channel.type === 'email' && !channel.recipients?.some((recipient) => recipient.toLowerCase() === delivery.recipient?.toLowerCase())) {
    return 'The original recipient is no longer configured for this channel.'
  }
  return null
}

function DeliveryHistory({
  canAdmin,
  channels,
  eventTypes,
  capabilities,
  checking,
  refreshReadiness,
}: {
  checking: boolean
  capabilities: CapabilityIndex
  refreshReadiness: () => Promise<{ index: CapabilityIndex; channels: NotificationChannel[] | null }>
  canAdmin: boolean
  channels: NotificationChannel[] | null
  eventTypes: NotificationEventSpec[]
}) {
  const { notify } = useToast()
  const redriveHintId = useId()
  const historyRequest = useRef(0)
  const attemptRequest = useRef(0)
  const redriveInFlight = useRef(false)
  const mounted = useRef(true)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])
  const [items, setItems] = useState<NotificationDelivery[]>([])
  const [next, setNext] = useState<string>()
  const [channel, setChannel] = useState('all')
  const [event, setEvent] = useState('all')
  const [state, setState] = useState('all')
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [attemptsBusy, setAttemptsBusy] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<NotificationDelivery>()
  const [redriveTarget, setRedriveTarget] = useState<NotificationDelivery>()
  const [redriveReason, setRedriveReason] = useState('')
  const [redriveBusy, setRedriveBusy] = useState(false)
  const [redriveError, setRedriveError] = useState<string | null>(null)
  const [attempts, setAttempts] = useState<
    import('../../lib/api').NotificationAttempt[]
  >([])
  const load = useCallback(
    async (cursor?: string) => {
      const request = ++historyRequest.current
      setBusy(true)
      setError(null)
      try {
        if (state === 'quarantined') {
          setItems([])
          setNext(undefined)
          return
        }
        const page = await api.notificationDeliveryPage({
          channel_id: channel === 'all' ? undefined : channel,
          event_type: event === 'all' ? undefined : event,
          state: state === 'all' ? undefined : state,
          from: from ? new Date(from).toISOString() : undefined,
          to: to ? new Date(to).toISOString() : undefined,
          cursor,
        })
        if (!mounted.current || request !== historyRequest.current) return
        setItems((old) => (cursor ? [...old, ...page.items] : page.items))
        setNext(page.next)
      } catch (e) {
        if (!mounted.current || request !== historyRequest.current) return
        setError(
          e instanceof Error ? e.message : 'Could not load delivery history',
        )
      } finally {
        if (mounted.current && request === historyRequest.current) setBusy(false)
      }
    },
    [channel, event, state, from, to],
  )
  const reloadHistory = useRef(load)
  useEffect(() => {
    reloadHistory.current = load
    void load()
  }, [load])
  async function inspect(d: NotificationDelivery) {
    const request = ++attemptRequest.current
    setError(null)
    setSelected(d)
    setAttempts([])
    setAttemptsBusy(true)
    try {
      const records = await api.listNotificationAttempts(d.id)
      if (mounted.current && request === attemptRequest.current) setAttempts(records)
    } catch (e) {
      if (mounted.current && request === attemptRequest.current)
        setError(e instanceof Error ? e.message : 'Could not load attempts')
    } finally {
      if (mounted.current && request === attemptRequest.current) setAttemptsBusy(false)
    }
  }
  async function confirmRedrive() {
    if (!canAdmin || checking || !redriveTarget || redriveInFlight.current) return
    if (redriveBlocked(capabilities, channels, redriveTarget)) return
    const reason = redriveReason.trim()
    if (!reason || Array.from(reason).length > 500) {
      setRedriveError('Enter a reason of 1 to 500 characters.')
      return
    }
    redriveInFlight.current = true
    const selectionRequest = attemptRequest.current
    setRedriveBusy(true)
    setRedriveError(null)
    try {
      // Channel eligibility and worker readiness can both change while the dialog is open.
      const latest = await refreshReadiness()
      if (!mounted.current) return
      const blocked = redriveBlocked(latest.index, latest.channels, redriveTarget)
      if (blocked) {
        setRedriveTarget(undefined)
        notify(`Redrive was not queued. ${blocked}`, 'error')
        return
      }
      const updated = await api.redriveNotificationDelivery(
        redriveTarget.id,
        reason,
        redriveTarget.redrive_fence,
      )
      if (!mounted.current) return
      setRedriveTarget(undefined)
      setRedriveReason('')
      await reloadHistory.current()
      if (!mounted.current) return
      if (selectionRequest === attemptRequest.current && selected?.id === updated.id) await inspect(updated)
      if (mounted.current) notify('Redrive queued. Delivery will run asynchronously.', 'success')
    } catch (e) {
      if (!mounted.current) return
      setRedriveError(
        e instanceof Error ? e.message : 'Could not queue this delivery for redrive',
      )
      if (e instanceof ApiError && e.status === 409) void reloadHistory.current()
    } finally {
      redriveInFlight.current = false
      if (mounted.current) setRedriveBusy(false)
    }
  }
  function redriveButton(delivery: NotificationDelivery) {
    const reason = checking ? 'Checking notification readiness…' : redriveBlocked(capabilities, channels, delivery)
    const hintId = `${redriveHintId}-${delivery.id}`
    return (
      <>
        <Button
          variant="secondary"
          disabled={!!reason}
          aria-describedby={reason ? hintId : undefined}
          onClick={() => {
            setRedriveTarget(delivery)
            setRedriveReason('')
            setRedriveError(null)
          }}
        >
          Redrive
        </Button>
        {reason && <p id={hintId} className="max-w-sm break-words text-sm text-warning-primary">{reason}</p>}
      </>
    )
  }
  const redriveChannel = redriveTarget
    ? channels?.find((channel) => channel.id === redriveTarget.channel_id)
    : undefined
  const safeRedriveDestination = redriveDestination(redriveChannel, redriveTarget?.recipient)
  return (
    <Card
      title="Delivery history"
      actions={
        <Button variant="secondary" aria-label="Refresh delivery history and readiness" disabled={checking} onClick={() => {
          void refreshReadiness()
          if (!busy) void load()
        }}>
          Refresh
        </Button>
      }
    >
      <div className="mb-4 grid gap-3 md:grid-cols-3">
        <Field label="Channel filter" htmlFor="history-channel">
          <Select
            id="history-channel"
            value={channel}
            onValueChange={setChannel}
            options={[
              { value: 'all', label: 'All channels' },
              ...(channel !== 'all' && !channels?.some((item) => item.id === channel)
                ? [{ value: channel, label: 'Unavailable channel' }]
                : []),
              ...(channels ?? []).map((c) => ({ value: c.id, label: c.name })),
            ]}
          />
        </Field>
        <Field label="Event filter" htmlFor="history-event">
          <Select
            id="history-event"
            value={event}
            onValueChange={setEvent}
            options={[
              { value: 'all', label: 'All events' },
              // Operator-only events such as channel tests also leave deliveries, so all are listed.
              ...eventTypes.map((e) => ({ value: e.type, label: e.label })),
            ]}
          />
        </Field>
        <Field label="State filter" htmlFor="history-state">
          <Select
            id="history-state"
            value={state}
            onValueChange={setState}
            options={[
              { value: 'all', label: 'All states' },
              ...Object.keys(stateTone).map((s) => ({ value: s, label: s })),
              { value: 'quarantined', label: 'Quarantined sources' },
            ]}
          />
        </Field>
        <Field label="Created from" htmlFor="history-from">
          <Input
            id="history-from"
            type="datetime-local"
            value={from}
            onChange={(e) => setFrom(e.target.value)}
          />
        </Field>
        <Field label="Created until" htmlFor="history-to">
          <Input
            id="history-to"
            type="datetime-local"
            value={to}
            onChange={(e) => setTo(e.target.value)}
          />
        </Field>
      </div>
      {error && <ErrorState message={error} />}
      {busy && <Spinner label="Loading deliveries…" />}
      {!busy && state !== 'quarantined' && items.length === 0 && (
        <p className="text-sm text-tertiary">
          No deliveries match these filters.
        </p>
      )}
      {state !== 'quarantined' && items.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-secondary text-tertiary">
              <tr>
                <th className="p-3">Created</th>
                <th className="p-3">Channel / recipient</th>
                <th className="p-3">State</th>
                <th className="p-3">Attempts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-secondary">
              {items.map((d) => (
                <tr key={d.id}>
                  <td className="p-3 text-secondary">
                    {new Date(d.created_at).toLocaleString()}
                  </td>
                  <td className="p-3 text-secondary">
                    {channels?.find((c) => c.id === d.channel_id)?.name ??
                      d.channel_type}
                    {d.recipient && <p>{d.recipient}</p>}
                    <p className="text-xs text-tertiary">{d.id}</p>
                  </td>
                  <td className="p-3">
                    <Pill className={stateTone[d.state]}>{d.state}</Pill>
                    {d.last_error && (
                      <p className="text-xs text-error-primary">
                        {d.last_error}
                      </p>
                    )}
                    {d.next_attempt_at && (
                      <p className="text-xs text-tertiary">
                        Next: {new Date(d.next_attempt_at).toLocaleString()}
                      </p>
                    )}
                  </td>
                  <td className="p-3">
                    {canAdmin && d.state === 'dead_letter' && redriveButton(d)}
                    <Button variant="secondary" onClick={() => void inspect(d)}>
                      View {d.attempts} attempts
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {next && (
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => void load(next)}
        >
          Load more
        </Button>
      )}
      {(state === 'all' || state === 'quarantined') && channel === 'all' && (
        <QuarantinedSources event={event} from={from} to={to} />
      )}
      {state === 'quarantined' && channel !== 'all' && (
        <p className="text-sm text-tertiary">Quarantined sources have no channel. Select All channels to view them.</p>
      )}
      {selected && (
        <div className="mt-5 space-y-2 border-t border-secondary pt-4">
          <p className="text-sm font-semibold text-primary">
            Attempts for {selected.id}
          </p>
          {attemptsBusy ? (
            <Spinner label="Loading attempts…" />
          ) : attempts.length === 0 ? (
            <p className="text-sm text-tertiary">No attempt has started.</p>
          ) : (
            attempts.map((a) => (
              <p key={a.id} className="text-sm text-secondary">
                #{a.number} ·{' '}
                {a.outcome === 'started'
                  ? 'Outcome unknown (worker may have stopped)'
                  : a.outcome}{' '}
                · {a.response_code ?? ''} {a.error_code ?? ''} ·{' '}
                {new Date(a.started_at).toLocaleString()}
              </p>
            ))
          )}
        </div>
      )}
      <ConfirmDialog
        open={redriveTarget !== undefined}
        title="Redrive notification delivery?"
        confirmLabel="Queue redrive"
        tone="brand"
        busy={redriveBusy}
        error={redriveError}
        onCancel={() => {
          if (redriveBusy) return
          setRedriveTarget(undefined)
          setRedriveError(null)
        }}
        onConfirm={() => void confirmRedrive()}
        description={
          <div className="space-y-3">
            <p>
              {redriveChannel?.name ??
                redriveTarget?.channel_type}{' '}
              · {redriveTarget?.channel_type}
              {safeRedriveDestination && (
                <span>
                  {' '}· destination: {safeRedriveDestination}
                </span>
              )}
            </p>
            <p>
              This retries the same delivery to its original channel configuration
              and keeps the existing attempt history. If the receiver accepted an
              earlier request before its acknowledgement was lost, this may send
              a duplicate.
            </p>
            <label className="block space-y-1.5 text-sm text-secondary">
              <span>Reason for redrive</span>
              <TextAreaBase
                aria-label="Reason for redrive"
                aria-required="true"
                maxLength={1000}
                rows={3}
                value={redriveReason}
                onChange={(event) => setRedriveReason(event.currentTarget.value)}
                placeholder="Describe what changed before retrying"
              />
              <span className="block text-xs text-tertiary">
                {Array.from(redriveReason.trim()).length}/500 characters
              </span>
            </label>
          </div>
        }
      />
    </Card>
  )
}

export function QuarantinedSources({ event, from, to }: { event: string; from: string; to: string }) {
  const requestID = useRef(0)
  const [items, setItems] = useState<NotificationSourceFailure[]>([])
  const [nextOffset, setNextOffset] = useState<number>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const load = useCallback(async (offset = 0) => {
    const request = ++requestID.current
    setBusy(true)
    setError(null)
    try {
      const page = await api.notificationSourceFailurePage({
        event_type: event === 'all' ? undefined : event,
        from: from ? new Date(from).toISOString() : undefined,
        to: to ? new Date(to).toISOString() : undefined,
        offset,
      })
      if (request !== requestID.current) return
      setItems((old) => offset ? [...old, ...page.items] : page.items)
      setNextOffset(page.next_offset)
    } catch (e) {
      if (request === requestID.current)
        setError(e instanceof Error ? e.message : 'Could not load quarantined sources')
    } finally {
      if (request === requestID.current) setBusy(false)
    }
  }, [event, from, to])
  useEffect(() => { void load() }, [load])
  return (
    <section className="mt-6 border-t border-secondary pt-4" aria-label="Quarantined sources">
      <div className="mb-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-primary">Quarantined sources</h3>
        <Button variant="secondary" disabled={busy} onClick={() => void load()}>Refresh</Button>
      </div>
      <p className="mb-3 text-sm text-secondary">These captured events failed validation before any delivery was queued. Their payloads are hidden.</p>
      {error && <ErrorState message={error} />}
      {busy && <Spinner label="Loading quarantined sources…" />}
      {!busy && items.length === 0 && !error && <p className="text-sm text-tertiary">No quarantined sources match these filters.</p>}
      {items.length > 0 && <div className="overflow-x-auto"><table className="w-full text-left text-sm">
        <thead className="border-b border-secondary text-tertiary"><tr><th className="p-3">Quarantined</th><th className="p-3">Event / source</th><th className="p-3">Reason</th></tr></thead>
        <tbody className="divide-y divide-secondary">{items.map((item) => <tr key={`${item.source_kind}:${item.source_id}`}>
          <td className="p-3 text-secondary">{new Date(item.processed_at).toLocaleString()}</td>
          <td className="p-3 text-secondary">{item.event_type}<p className="text-xs text-tertiary">{item.source_kind}: {item.source_id}</p></td>
          <td className="p-3"><Pill className="text-error-primary">Quarantined</Pill><p className="text-xs text-error-primary">{item.failed_reason === 'event_data_too_large' ? 'Event data exceeds 16 KiB' : 'Invalid event'}</p></td>
        </tr>)}</tbody>
      </table></div>}
      {nextOffset !== undefined && <Button variant="secondary" disabled={busy} onClick={() => void load(nextOffset)}>Load more quarantined sources</Button>}
    </section>
  )
}

export default Alerting
