import { getWithTimeout, req } from './client'
// One definition, shared with the template API client (#1373).
import type { NotificationTemplateFamily } from './notification-templates'

export type NotificationChannelType =
  | 'webhook'
  | 'slack'
  | 'email'
  | 'teams'
  | 'telegram'
  | 'google_chat'
  | 'discord'
  | 'mattermost'
  | 'rocket_chat'
  | 'pagerduty'
  | 'jsm'
  | 'slack_bot'
// The server's event catalog is the source of truth for event types, so the console accepts any
// type it declares instead of a hard-coded union.
export type NotificationEventType = string
export type NotificationRuleFilter =
  | 'min_severity'
  | 'action_types'
  | 'engagement_ids'
  | 'team_ids'
  | 'lead_time_seconds'
  | 'finding_kinds'
  | 'from_statuses'
  | 'to_statuses'
  | 'retest_results'
  | 'scan_kinds'
  | 'outcomes'
  | 'providers'
  | 'kinds'
export type NotificationDataClass = 'signal' | 'summary' | 'detail'
export type EngagementExternalNotifications = 'inherit' | 'signal' | 'none'
export type NotificationLocale = 'en' | 'vi'
/** A template a channel can bind: the head fields of the template API (#1370). */
export interface NotificationTemplateOption {
  id: string
  name: string
  event_type: string
  family: NotificationTemplateFamily
  locale: NotificationLocale | '*'
  status: 'draft' | 'active' | 'archived'
  active_version: number
}
export type NotificationResolutionTier =
  | 'channel'
  | 'tenant_event'
  | 'tenant_wildcard'
  | 'builtin'
  | 'fallback'
/** Which template a channel renders an event type with (#1371). Never carries template source. */
export interface NotificationTemplateResolution {
  tier: NotificationResolutionTier
  event_type: string
  family?: NotificationTemplateFamily
  locale: NotificationLocale
  locale_source: 'channel' | 'tenant' | 'default'
  matched_locale?: NotificationLocale | '*'
  template?: NotificationTemplateOption
  version?: number
  builtin_ref?: string
  binding_skipped?:
    | 'template_not_active'
    | 'event_not_covered'
    | 'locale_not_covered'
    | 'family_mismatch'
    | 'template_missing'
}
export interface NotificationEventVariable {
  name: string
  class: NotificationDataClass
  description: string
  list_cap: number
}
export interface NotificationEventSpec {
  type: NotificationEventType
  label: string
  schema_version: number
  subject_kind: string
  has_engagement: boolean
  has_severity: boolean
  has_team: boolean
  has_lead_time: boolean
  filters: NotificationRuleFilter[]
  max_data_class: NotificationDataClass
  mandatory: boolean
  operator_only: boolean
  variables: NotificationEventVariable[]
}
export type NotificationDeliveryState =
  | 'pending'
  | 'retrying'
  | 'delivered'
  | 'dead_letter'
  | 'cancelled'

/**
 * Delivery health the worker keeps on a channel (#1464). A channel pauses after consecutive
 * permanent failures; only an administrator resumes it. Codes are bounded identifiers, never a URL.
 */
export interface NotificationChannelHealth {
  state: 'active' | 'paused'
  paused_at?: string
  paused_reason?: string
  consecutive_failures: number
  last_failure_code?: string
  last_failure_at?: string
}
export interface NotificationChannelHealthEvent {
  id: string
  channel_id: string
  action: 'paused' | 'resumed'
  reason?: string
  failure_code?: string
  failures: number
  delivery_id?: string
  attempt_id?: string
  actor: string
  occurred_at: string
}
export interface NotificationChannel {
  id: string
  name: string
  type: NotificationChannelType
  enabled: boolean
  destination: string
  recipients?: string[]
  revision: number
  secret_version: number
  created_at: string
  updated_at: string
  /** Absent only from a server that predates channel health. */
  health?: NotificationChannelHealth
  /** The bound template of the channel family (#1371); absent when none is bound. */
  template_id?: string
  /** The channel locale; absent when the tenant default applies. */
  locale?: NotificationLocale
  /** A webhook channel sends its template body as a custom JSON body (#1376). */
  custom_body?: boolean
  /** A webhook channel may send the raw event envelope when an administrator enables it. */
  raw_event?: boolean
  /** The most sensitive template data this destination may receive. */
  data_class?: NotificationDataClass
}
export interface NotificationChannelInput {
  name: string
  type: NotificationChannelType
  enabled: boolean
  url?: string
  secret?: string
  recipients?: string[]
  /** Telegram only: a numeric chat ID or an @channel username. The bot token goes in `secret`. */
  chat_id?: string
  /** Telegram only: the forum topic to post into; omitted posts to the main chat. */
  thread_id?: number
  /** Slack bot only: the conversation (C… or G…) to post into. The bot token goes in `secret`. */
  conversation_id?: string
  /** Slack bot only: allow a Slack Connect or organisation-shared conversation. Administrators only. */
  allow_shared_conversation?: boolean
  revision?: number
  /** Omitted keeps the binding; an empty string unbinds. */
  template_id?: string
  /** Omitted keeps the locale; an empty string uses the tenant default. */
  locale?: NotificationLocale | ''
  /** Webhook only; needs a bound template. Omitted keeps the current value. */
  custom_body?: boolean
  /** Webhook only; administrators may opt into a raw event envelope at detail class. */
  raw_event?: boolean
  /** Omitted keeps the channel class on update; new channels use their channel-type default. */
  data_class?: NotificationDataClass
}
/** An engagement's notification settings (#1360, #1415). */
export interface NotificationEngagementSetting {
  engagement_id: string
  external_notifications: EngagementExternalNotifications
  revision: number
  /** The engagement lead rules can notify (#1415). */
  lead_user_id?: string
  updated_at?: string
  updated_by?: string
}
export interface NotificationEngagementSettingInput {
  external_notifications: EngagementExternalNotifications
  revision: number
  /** A user ID, '' to clear, omitted to keep the current lead (#1415). */
  lead_user_id?: string
}
/** A Slack conversation a bot token can post to (#1383). */
export interface SlackConversation {
  id: string
  name: string
  is_private: boolean
  /** Slack Connect, externally shared or organisation-shared. */
  is_shared: boolean
  is_archived: boolean
  /** The app is a member of the conversation. */
  is_member: boolean
}

export interface SlackConversations {
  team_id: string
  team_name: string
  items: SlackConversation[]
  /** The workspace has more conversations than were listed. */
  truncated: boolean
}

export interface NotificationRule {
  cadence?: 'immediate' | 'hourly' | 'daily'
  recipient_user_ids?: string[]
  id: string
  name: string
  enabled: boolean
  event_type: NotificationEventType
  /**
   * Explicit subscriptions in priority order. The first value is always event_type.
   * An omitted value is a legacy single-event rule; an explicit empty value deliberately
   * returns a former multi-event rule to that legacy shape.
   */
  event_types?: NotificationEventType[]
  min_severity?: string
  action_types?: string[]
  finding_kinds?: string[]
  from_statuses?: string[]
  to_statuses?: string[]
  retest_results?: string[]
  scan_kinds?: string[]
  kinds?: string[]
  outcomes?: string[]
  providers?: string[]
  engagement_ids?: string[]
  team_ids?: string[]
  all_teams?: boolean
  channel_ids: string[]
  /** People to notify personally (#1415): assignee, team_member, engagement_lead, mentioned_user or approver. */
  recipient_roles?: string[]
  lead_time_seconds?: number
  revision: number
  created_at: string
  updated_at: string
}
export type NotificationRuleInput = Omit<
  NotificationRule,
  'id' | 'created_at' | 'updated_at'
>
/** A tenant default of one external personal channel (#1418). */
export interface NotificationPersonalDefault {
  event_type: string
  channel: 'email' | 'slack' | 'teams'
  enabled: boolean
  /** The tenant never changed it; revision is then 0. */
  builtin: boolean
  revision: number
}

export interface NotificationDelivery {
  id: string
  event_id: string
  channel_id: string
  channel_type: NotificationChannelType
  redrive_fence: number
  recipient?: string
  matched_rule_ids: string[]
  state: NotificationDeliveryState
  attempts: number
  last_error?: string
  next_attempt_at?: string
  delivered_at?: string
  remote_ref?: string
  created_at: string
  updated_at: string
}
export interface NotificationAttempt {
  id: string
  delivery_id: string
  number: number
  started_at: string
  finished_at?: string
  outcome: string
  response_code?: number
  error_code?: string
}

export interface NotificationDeliveryQuery {
  channel_id?: string
  event_type?: string
  state?: string
  cursor?: string
  from?: string
  to?: string
}
export interface NotificationDeliveryPage {
  items: NotificationDelivery[]
  next?: string
}

export interface NotificationSourceFailure {
  source_kind: string
  source_id: string
  event_type: string
  occurred_at: string
  processed_at: string
  failed_reason: 'invalid_event' | 'event_data_too_large'
}
export interface NotificationSourceFailurePage {
  items: NotificationSourceFailure[]
  next_offset?: number
}

export const notificationsApi = {
  notificationUserChoices: (query: string, cursor: string | undefined, signal: AbortSignal): Promise<{ items: { id: string; name: string }[]; next?: string }> => {
    const params = new URLSearchParams({ q: query, limit: '25' })
    if (cursor) params.set('cursor', cursor)
    return req(`/notifications/rules/user-options?${params}`, { signal })
  },
  listNotificationEventTypes: async (): Promise<NotificationEventSpec[]> =>
    ((await req('/notifications/event-types')) as {
      items?: NotificationEventSpec[]
    }).items ?? [],
  // Whether the framework is on comes from the `notifications` capability, not from a 404 here.
  listNotificationChannels: async (): Promise<NotificationChannel[]> =>
    ((await getWithTimeout('/notifications/channels', 'Notification channel list')) as { items?: NotificationChannel[] })
      .items ?? [],
  createNotificationChannel: (
    input: NotificationChannelInput,
  ): Promise<NotificationChannel> =>
    req('/notifications/channels', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  updateNotificationChannel: (
    id: string,
    input: NotificationChannelInput,
  ): Promise<NotificationChannel> =>
    req(`/notifications/channels/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(input),
    }),
  deleteNotificationChannel: (id: string, revision: number): Promise<void> =>
    req(
      `/notifications/channels/${encodeURIComponent(id)}?revision=${revision}`,
      { method: 'DELETE' },
    ),
  // Tenant defaults of personal email, Slack and Teams delivery (#1418).
  listPersonalDefaults: async (): Promise<NotificationPersonalDefault[]> =>
    ((await req('/notifications/personal-defaults')) as { items?: NotificationPersonalDefault[] }).items ?? [],
  savePersonalDefault: (
    input: Pick<NotificationPersonalDefault, 'event_type' | 'channel' | 'enabled' | 'revision'>,
  ): Promise<NotificationPersonalDefault> =>
    req('/notifications/personal-defaults', { method: 'PUT', body: JSON.stringify(input) }),
  // The Slack bot channel form's conversation picker (#1383): a token being entered, or an existing
  // channel's sealed token. Administrators only; the token is never returned.
  listSlackConversations: (
    input: { bot_token: string } | { channel_id: string },
  ): Promise<SlackConversations> =>
    req('/notifications/slack/conversations', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  testNotificationChannel: (
    id: string,
  ): Promise<{ delivery_id: string; state: 'pending' }> =>
    req(`/notifications/channels/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    }),
  // Resume sends only the revision the administrator saw; the server refuses a stale one.
  resumeNotificationChannel: (
    id: string,
    revision: number,
  ): Promise<NotificationChannel> =>
    req(`/notifications/channels/${encodeURIComponent(id)}/resume`, {
      method: 'POST',
      body: JSON.stringify({ revision }),
    }),
  listNotificationChannelHealthEvents: async (
    id: string,
  ): Promise<NotificationChannelHealthEvent[]> =>
    (
      (await req(
        `/notifications/channels/${encodeURIComponent(id)}/health-events`,
      )) as { items?: NotificationChannelHealthEvent[] }
    ).items ?? [],
  // Active templates of one family, for the channel form's template select (#1371).
  listBindableNotificationTemplates: async (
    family: NotificationTemplateFamily,
  ): Promise<NotificationTemplateOption[]> =>
    (
      (await req(
        `/notifications/templates?family=${encodeURIComponent(family)}&status=active`,
      )) as { items?: NotificationTemplateOption[] }
    ).items ?? [],
  previewNotificationTemplateResolution: (
    channelId: string,
    eventType: string,
  ): Promise<NotificationTemplateResolution> =>
    req(
      `/notifications/channels/${encodeURIComponent(channelId)}/template-resolution?event_type=${encodeURIComponent(eventType)}`,
    ),
  getNotificationEngagementSetting: (
    engagementId: string,
  ): Promise<NotificationEngagementSetting> =>
    req(
      `/notifications/engagements/${encodeURIComponent(engagementId)}/settings`,
    ),
  updateNotificationEngagementSetting: (
    engagementId: string,
    input: NotificationEngagementSettingInput,
  ): Promise<NotificationEngagementSetting> =>
    req(`/notifications/engagements/${encodeURIComponent(engagementId)}/settings`, {
      method: 'PUT',
      body: JSON.stringify(input),
    }),
  listNotificationRules: async (): Promise<NotificationRule[]> =>
    ((await req('/notifications/rules')) as { items?: NotificationRule[] })
      .items ?? [],
  createNotificationRule: (
    input: Omit<NotificationRuleInput, 'revision'>,
  ): Promise<NotificationRule> =>
    req('/notifications/rules', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  updateNotificationRule: (
    id: string,
    input: NotificationRuleInput,
  ): Promise<NotificationRule> =>
    req(`/notifications/rules/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({
        name: input.name,
        enabled: input.enabled,
        event_type: input.event_type,
        ...(input.event_types === undefined ? {} : { event_types: input.event_types }),
        min_severity: input.min_severity,
        action_types: input.action_types,
        finding_kinds: input.finding_kinds,
        from_statuses: input.from_statuses,
        to_statuses: input.to_statuses,
        retest_results: input.retest_results,
        scan_kinds: input.scan_kinds,
        kinds: input.kinds,
        outcomes: input.outcomes,
        providers: input.providers,
        engagement_ids: input.engagement_ids,
        // PATCH replaces the whole rule, so an ownership rule must resend its team scope.
        team_ids: input.team_ids,
        all_teams: input.all_teams,
        channel_ids: input.channel_ids,
        // Omitted would clear them: a toggle or an edit must keep the rule's people (#1415).
        recipient_roles: input.recipient_roles ?? [],
        recipient_user_ids: input.recipient_user_ids ?? [],
        cadence: input.cadence ?? 'immediate',
        lead_time_seconds: input.lead_time_seconds,
        revision: input.revision,
      }),
    }),
  deleteNotificationRule: (id: string, revision: number): Promise<void> =>
    req(`/notifications/rules/${encodeURIComponent(id)}?revision=${revision}`, {
      method: 'DELETE',
    }),
  listNotificationDeliveries: async (): Promise<NotificationDelivery[]> =>
    (
      (await req('/notifications/deliveries?limit=100')) as {
        items?: NotificationDelivery[]
      }
    ).items ?? [],
  listNotificationAttempts: async (
    id: string,
  ): Promise<NotificationAttempt[]> =>
    (await req(`/notifications/deliveries/${encodeURIComponent(id)}/attempts`))
      .items ?? [],
  redriveNotificationDelivery: (
    id: string,
    reason: string,
    expectedFence: number,
  ): Promise<NotificationDelivery> =>
    req(`/notifications/deliveries/${encodeURIComponent(id)}/redrive`, {
      method: 'POST',
      body: JSON.stringify({ reason, expected_fence: expectedFence }),
    }),
  notificationDeliveryPage: async (
    query: NotificationDeliveryQuery = {},
  ): Promise<NotificationDeliveryPage> => {
    const params = new URLSearchParams({ limit: '50' })
    for (const [key, value] of Object.entries(query))
      if (value) params.set(key, value)
    return req('/notifications/deliveries?' + params.toString())
  },
  notificationSourceFailurePage: async (query: {
    event_type?: string
    from?: string
    to?: string
    offset?: number
  } = {}): Promise<NotificationSourceFailurePage> => {
    const params = new URLSearchParams({ limit: '50' })
    for (const [key, value] of Object.entries(query))
      if (value !== undefined && value !== '') params.set(key, String(value))
    return req('/notifications/quarantined-sources?' + params.toString())
  },
}
