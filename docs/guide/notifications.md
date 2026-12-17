# Notifications and webhooks

[Documentation home](README.md)

Synapse can route tenant events to signed HTTP webhooks, Slack incoming webhooks, a Slack app,
Microsoft Teams, Telegram, Google Chat, Discord, Mattermost and Rocket.Chat channels,
PagerDuty and Jira Service Management alerts, and email recipients. Delivery runs in `synapse-worker`; API requests and scans do
not wait for a remote service.

## Personal email contacts

When notifications and SMTP are enabled, every authenticated human user can manage
their own email destinations at **My profile** (`/profile`). Slack and Microsoft Teams
accounts are linked on the same page; see [Slack direct messages](#slack-direct-messages)
and [Microsoft Teams personal delivery](#microsoft-teams-personal-delivery). `GET` and `POST
/api/v1/me/contacts` list/add contacts; `POST
/api/v1/me/contacts/{id}/verification` queues a verification message; `POST
/api/v1/me/contacts/{id}/verify` consumes the eight-digit code; `DELETE
/api/v1/me/contacts/{id}` removes a manually managed contact. These endpoints
derive tenant and user from authentication. The admin user roster and user pickers
do not expose contact addresses or verification metadata.

Verification is a security message addressed only to the requesting user, outside
tenant notification rules and future personal mute preferences. It requires the
existing SMTP relay and a stable vault key on both API and worker. The API returns
`503` when SMTP is unavailable; it never claims that a contact was verified or an
email sent. The code expires in 10 minutes; only five attempts are allowed.
Resends are at least 60 seconds apart, with at most five requests per hour per
user. A replacement challenge, deletion, disable, or email change invalidates
pending delivery. The challenge code is encrypted at rest, and the durable job
contains only its challenge ID. A worker retry can produce a duplicate mail if
the SMTP relay accepted the first one before its acknowledgment was recorded.

A verified `email` and `email_verified: true` claim from the signed OIDC ID token
creates an identity-provider-managed contact for the account already resolved by
issuer and subject. Missing, false, null, and string `"true"` do not confer
verification. A later unverified claim revokes the prior provider-managed contact;
changed email increments its version. Email is never used to merge accounts.

## Enable the framework

Both `synapse-api` and `synapse-worker` need the same PostgreSQL database and the
same 32-byte vault key:

```text
SYNAPSE_NOTIFICATIONS_ENABLED=true
SYNAPSE_DB_DSN=postgres://...
SYNAPSE_VAULT_MASTER_KEY=<64 hexadecimal characters or base64 for 32 bytes>
SYNAPSE_WORKER_PROFILE=all
```

The feature refuses to start without a stable vault key. Full webhook and Slack
URLs are encrypted because their paths may contain credentials. List and history
responses show only redacted destinations.

Email defaults to a relay controlled by the deployment operator. Configure
`SYNAPSE_NOTIFICATION_SMTP_HOST`, `SYNAPSE_NOTIFICATION_SMTP_PORT`,
`SYNAPSE_NOTIFICATION_SMTP_FROM`, and optional username/password. STARTTLS is
required by default. Tenant administrators can set a sealed relay on an exact
operator-approved host and verified TLS port 465 or 587. Email channels accept
active verified same-tenant contacts or addresses in a DNS-proven tenant domain.
See [Notification channel setup](notification-channels.md) for provider credentials,
SMTP OAuth, recipient authorization, subject threading and the five-per-hour test quota.

Use the `all` or `notifications` worker profile; the specialized `lifecycle` and
`integrations` profiles do not consume notifications. The `notifications` profile
requires notifications enabled and the same stable vault key as the API before it
can claim a job. The framework requires PostgreSQL and is disabled by default. The
development memory store does not emulate durable delivery.
`SYNAPSE_NOTIFICATION_SMTP_REQUIRE_TLS=false` is intended only for a controlled
development relay. Production relays must support verified STARTTLS.

In `GET /api/v1/capabilities`, the `notifications` entry can report `enabled: true` and
`readiness.state: unknown` together. The API has no current observation of the delivery worker.
The list in `notifications.channel_types` tells you which types you can configure. It does
not confirm that a worker can deliver a message.

### Disable a channel type deployment-wide

An operator can switch off any channel or provider type for every tenant, for
example while a vendor is compromised or a relay is being replaced:

```text
SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED=slack,email
```

Set the same value on `synapse-api` and `synapse-worker` and restart both. The
list is comma-separated, case-insensitive, and ignores blanks and repeats. Each
entry must name a type in the notification driver registry; an unknown name stops startup, so a typo cannot leave
the type you meant to disable switched on.

While a type is disabled:

- `GET /api/v1/capabilities` leaves it out of `notifications.channel_types`, so
  **Settings → Alerting** no longer offers it for a new channel.
- Creating or testing a channel of that type answers `400` with a message naming
  the type and the variable. An existing channel of that type cannot be switched
  on or pointed at a new destination; it can still be renamed, switched off or
  deleted. The console marks it **Disabled by operator** and hides its test and
  enable actions.
- The worker cancels each queued delivery for it with `provider_disabled` before
  any connection is made. The cancellation is not a failure: it is not retried,
  does not dead-letter, and is never counted against the channel's own health,
  because the operator, not the channel, caused it.

Existing channels and their sealed configuration are kept. Removing the type
from the variable and restarting restores them; deliveries cancelled in the
meantime are not replayed. The switch covers tenant channels only; personal
inbox email and contact verification email use the SMTP relay directly.

## Configure routing

Open **Settings → Alerting** and create a channel. The console enables **Test** only when
`notifications` reports `readiness.state: available`, the operator allows the channel type
and the channel is not paused. Without a current delivery worker observation, readiness is
`unknown` and **Test** stays disabled. You can still configure rules for these events.

- `vulnerability_action.created`
- `scan.completed`
- `quality_gate.failed`
- `sla.approaching_deadline`
- `fleet.agent.offline`
- `incident.created`
- `finding.ownership_changed` (requires explicit `team_ids` or `all_teams` scope)
- `finding.created`, `finding.status_changed`, `finding.retest_completed`
- `scan.failed`, `dast.run_finished`, `recon.run_finished`, `cspm.run_finished`
- `sla.breached`, `risk_acceptance.created`, `risk_acceptance.expiring`, `risk_acceptance.expired`

Each event type accepts only the rule filters its producer can satisfy, and a rule
with any other filter is rejected when it is saved:

| Event | Filters |
| --- | --- |
| `vulnerability_action.created` | severity floor, action types, engagements |
| `scan.completed` | engagements |
| `quality_gate.failed` | none |
| `sla.approaching_deadline` | engagements, lead time (24 hours by default) |
| `fleet.agent.offline` | none |
| `incident.created` | severity floor, engagements (when the incident has one) |
| `finding.ownership_changed` | engagements, teams (required) |
| `finding.created` | severity floor, finding kinds, engagements |
| `finding.status_changed` | severity floor, finding kinds, previous and new statuses, engagements |
| `finding.retest_completed` | severity floor, finding kinds, retest results, engagements |
| `scan.failed`, `dast.run_finished`, `recon.run_finished` | scan kinds, outcomes, engagements |
| `cspm.run_finished` | provider, outcome, engagements |
| `sla.breached`, `risk_acceptance.created`, `risk_acceptance.expired` | severity floor, engagements, teams (required) |
| `risk_acceptance.expiring` | severity floor, engagements, teams (required), lead time (24 hours by default) |
| `notification.destination_changed` | none; operator-driven, and a rule cannot target it |
| `notification.channel_paused` | none; sent in-app to tenant administrators when a channel pauses, and a rule cannot target it |

The severity floor is inclusive. Quality gate and fleet events carry no engagement,
so an engagement scope on them could never match. Rules of that shape saved before
this check were disabled on upgrade with `disabled_reason: engagement_filter_unsupported`;
their engagement list is kept so you can see what was intended. Remove the engagement
scope and save the rule to enable it again.

`GET /api/v1/notifications/event-types` returns this catalog to any signed-in member:
each type's label, accepted filters, maximum data class, template variables and whether
it is mandatory or operator-only. The rule form in **Settings → Alerting** is built from
it, so it offers only rule-eligible types and shows only the filters the selected type
accepts.

Finding and run events keep the committed source facts, including presentation names
and validated user identities, in a transactional outbox. Editing a finding or renaming
an engagement later does not rewrite an older notification. Bulk imports do not emit a
separate `finding.created` notification for every imported item. `finding.status_changed`
captures explicit changes through the findings service. Bulk VEX application updates
finding statuses directly and does not emit a separate status notification per item.
Terminal run replay
keeps the first captured outcome; a failed run includes a stable error code rather than
the tool's raw error text. Built-in templates cover chat, email, pager and webhook
families in English and Vietnamese.

The worker checks SLA and acceptance thresholds each minute. A remediation deadline
is breached at the deadline itself. The initial breach is followed by reminders at
1, 2, 4 and 8 days by default; set `SYNAPSE_NOTIFICATION_SLA_BREACH_MAX_REMINDERS`
to cap or disable those reminders. A delayed worker emits the latest due reminder
instead of sending all missed reminders together. Resolution or risk acceptance stops
the breach episode. Reassessment with the same deadline preserves the episode.

An acceptance warning is due when the remaining time is at most the rule's lead time
and greater than zero. At the exact expiry instant, only `risk_acceptance.expired`
is due. Acceptance identity stays stable when the finding's assessment refreshes.
Activation suppresses thresholds that already passed, while future thresholds remain
eligible. Creating or enabling a rule after activation can warn immediately for an
acceptance already within its lead-time window, provided that threshold was not
suppressed at activation. The rule's creation time is not a new activation boundary.
Instants are stored in UTC; human-readable templates use the tenant's time
zone, including daylight-saving offsets. See the [event capture design](https://github.com/KKloudTarus/synapse-ce/blob/4c851d90902a7db8925351d1f579b70064258fa3/docs/architecture/notification-events.md)
for transaction, recovery and rollback behavior.

An incident carries the engagement its fleet correlation was scoped to. Incidents recorded
before correlation was scoped to an engagement may carry none, and an engagement-scoped
incident rule does not see them. Leave the scope empty to receive every incident.

Engagement and team scope use searchable pickers over the existing engagement
list and ownership team pages. Each choice keeps its stable ID beside the
display name, including when two records share a name. A saved ID that the
directory no longer returns stays on the rule, with a warning, until an
administrator removes it. Removing it is the only way the rule becomes broader.
Archived teams can remain selected and are marked archived. Personal recipient
roles are not offered here: the event catalog that decides which roles an event
supports is still open (#1339), and a rule must not grow a recipient filter
ahead of that contract.

The engagement list endpoint returns the tenant's engagements in one response,
and the picker requests that list once, then shows 25 matches at a time. Team
search walks the existing cursor pages and does not download a user directory.
The picker does not include email addresses or contact verification state.

## Language and time zone

**Settings → Language & time zone** sets the language (`en` or `vi`) and the IANA
time zone that this tenant's messages and digests use. A tenant that never saves
them uses English and `UTC`. The zone is stored as a name such as
`Asia/Ho_Chi_Minh`, not an offset, so daylight saving is applied at render time.
`Local` and offsets such as `+07:00` are refused.

Any role can read the settings through `GET /api/v1/tenant/settings`. Only
tenant administrators can change them with `PUT /api/v1/tenant/settings`, which
takes the `revision` the caller read and answers `409` when another
administrator saved first. Each change is written to the audit log.

## Custom message templates

A tenant can replace the wording of a message with its own template. Templates
are managed in the console under **Settings → Templates** (`/settings/templates`,
also linked from the Messaging group of **Settings → Integrations**) or over the
API. The console lists custom templates by event type and channel family, and its
editor offers a variable picker (each variable's description, data class and list
cap), shows an engine rejection under the field it names with its line, and
saves, activates, rolls back and archives versions. Built-in defaults are listed
there read-only; clone one to begin a tenant draft with its exact fields. Every route needs
`manage_integrations` (`admin` or `integration_admin`), takes the
tenant from the session, and is registered only when notifications are enabled.

| Route | Purpose |
| --- | --- |
| `GET /api/v1/notifications/templates/builtins` | List the running build's read-only defaults; clone one to start a tenant draft |
| `GET /api/v1/notifications/templates` | List templates; filter by `event_type`, `family`, `locale`, `status`; page with `after` and `limit` |
| `POST /api/v1/notifications/templates` | Create a draft with version 1 |
| `GET /api/v1/notifications/templates/{id}` | The template, its newest version (`latest`) and the version that renders (`active`) |
| `PATCH /api/v1/notifications/templates/{id}` | Save a new version (and optionally rename); what renders does not change |
| `GET /api/v1/notifications/templates/{id}/versions` | Versions, newest first; page with `before` and `limit` |
| `POST /api/v1/notifications/templates/{id}/activate` | Make a version render (`version` omitted or `0` means the newest) |
| `POST /api/v1/notifications/templates/{id}/rollback` | Activate an earlier `version` |
| `POST /api/v1/notifications/templates/{id}/archive` | Retire the template |
| `POST /api/v1/notifications/templates/preview` | Render a preview for a channel and event type without sending (see below) |
| `GET /api/v1/notifications/templates/preview/events` | The tenant's 20 newest events of an `event_type` a preview can use; also needs `view` |

A template is keyed by event type (a catalog type or `*`), channel family and
locale (`en`, `vi` or `*`); the key never changes. Each family has fixed
content fields: `chat` has `title` and `body`, `email` has `subject` and
`body`, `pager` has `summary`, `ticket` has `summary` and `description`, and
`webhook` has `body`. At most one template per key is active: activating one
archives the key's previous active template in the same transaction and returns
its ID as `archived_template_id`. Versions are append-only, so a rollback
activates an earlier version instead of rewriting one. Every mutation takes the
`revision` the caller read and answers `409` when it is stale.

Every non-empty field is compiled when it is saved, and again when a version is
activated, by the template engine against the variables the event type declares
in the event catalog (`GET /api/v1/notifications/event-types`). A `*` template
is compiled against every catalog event type, so it can only use variables all
of them declare. A rejected field answers `400` with the field, the event type,
the engine code (for example `unknown_variable`, `forbidden_function`,
`parse_error` or `iteration_bound_exceeded`) and the line. The message ends with
the engine's short detail, such as the unknown name or the parser's message, capped
at 200 characters; the response never repeats the template source:

```json
{"error": "template field \"body\" is invalid for event type incident.created: unknown_variable at line 2: nope",
 "field": "body", "event_type": "incident.created", "code": "unknown_variable", "line": 2}
```

Every event type declares its template variables in the catalog. Five are
common to all of them, so a `*` template can use these: `event_type`,
`event_label` and `occurred_at` (signal class), and `title` and `summary`
(summary class). The others are per type:

| Event type | Signal | Summary | Detail |
|---|---|---|---|
| `vulnerability_action.created` | `severity`, `action_type` | `engagement_name` | |
| `scan.completed` | `scan_kind`, severity counts, total and delta counts, `delta_available` | `engagement_name`, `target` | `findings` (at most 50 items) |
| `quality_gate.failed` | `failed_conditions` | `project_name` | |
| `sla.approaching_deadline` | `tier`, `deadline`, `lead_time_hours` | `engagement_name`, `finding_title` | |
| `fleet.agent.offline` | `last_seen_at` | `agent_name` | |
| `incident.created` | `severity` | `engagement_name` | `asset_name` |
| `finding.ownership_changed` | | `engagement_name`, `finding_title`, `old_team`, `new_team`, `old_assignee`, `new_assignee`, `actor`, `reason` | |

When an event is recorded, its builder takes a snapshot of these values and
stores it with the event. The snapshot keeps only declared variables up to the
event type's maximum data class, with invisible and direction-changing
characters removed, line breaks turned into spaces, and each value capped at
1,000 characters. Secrets are removed from every value first: keyed assignments
such as `password=` or `api_key:`, bearer tokens, AWS access key IDs, PEM private
keys and URL credentials become `[redacted]` (or `***` for URL user info), so a
secret a scanner put in a finding title never reaches a message. Each value is
scrubbed both before and after invisible characters are removed, so a key split
by one (`pass`, a zero-width space, `word=`) is still caught. Times are RFC 3339 in UTC.
The default webhook includes the context filtered to its effective class. Names (engagement, project, finding,
team, assignee, agent, asset) are read from the source records when the event
is recorded, so a later rename does not change a message already queued.
`target` is the scan target without its credentials, query or fragment.
A template reads a variable that has no value, for example the asset of an
incident without one, as an empty string.

Captured sources (scan jobs, quality gates, incidents) are recorded by a database
trigger. Go builders hydrate identity records and atomically store the scrubbed
context with events and deliveries. Capture stays legacy until the operator
completes the [identity rollout](notification-content.md#identity-capture-rollout).
Templates can range over the bounded `scan.completed` findings list; its fields
are `id`, `severity`, `title`, and `status`. Custom webhook JSON is validated when
saved. Saving a template does not yet warn about bound channels whose
data class is below a variable the template uses (see
[Data classes](#data-classes)); such a variable renders empty on that channel.

### Template preview

`POST /api/v1/notifications/templates/preview` takes a `channel_id` and a
catalog `event_type` and prepares a preview without sending or storing
anything:

- **Sample event.** By default the event type's published fixture
  ([event schemas](schemas/events/README.md)), with its illustrative engagement
  dropped. With `event_id`, one of the tenant's stored events of that type, as
  listed by `GET /api/v1/notifications/templates/preview/events?event_type=`
  (newest first, at most 20). A stored event also needs `view`, because it
  describes engagement data; another tenant's event is not found.
- **Template text.** By default what resolution would pick for the channel
  (the `resolution` field, as for the rule form). With `template_id`, a saved
  version of that template (`version`, or the latest); the template must be of
  the channel's family and cover the event type. With `fields`, unsaved text:
  alone for a new template, with `template_id` for an unsaved edit. Unsaved
  text goes through the same engine checks as a save and answers the same `400`.

The response names the channel, the sample and the template; it never carries
the event's data, its template context or template source, and it is never
logged. Preview uses the send-time renderer and carries the message at the channel's
effective class, or the suppressed state when the engagement's override is `none`.

The template editor shows a debounced preview for each enabled channel in the selected
family. Email HTML is isolated in a sandboxed iframe with a `default-src 'none'` policy;
chat content uses the element-only Markdown renderer. Email text and HTML include the
same typed severity palette as chat, independent of editable template fields. Stored samples are restricted to
the twenty newest readable events. Raw-event webhooks bypass templates, so template
preview/test requests for that mode are refused.

You can preview a template without a delivery worker. **Send fixture test** also requires
an allowed channel type and `notifications` readiness of `available`. With no worker
observation, the console keeps the send button disabled.

`POST /api/v1/notifications/templates/preview/send-test` accepts the same template input,
but only the published fixture (`event_id` is refused). It snapshots the selected fields
on the test event and queues ordinary channel delivery. Retries reuse that snapshot even
if the draft or active template changes. The five-tests-per-channel rolling-hour quota is
shared with the channel test button. Response metadata and event IDs identify each test;
template fields, class filtering, safe fallback and formatters are shared with preview.
Tests never create personal inbox or direct-message projections.

### Digests and explicit recipients

A rule keeps its required `event_type` as the primary event. The optional `event_types`
array selects up to eight distinct catalog types in order, with the primary first. Omitted
or empty selections retain single-event behavior; selections never subscribe to future
catalog additions. The form's searchable additional-event picker preserves saved missing
IDs until removal. Shared filters, team scope, recipient roles and template bindings must
be valid for every selected type. Mention events cannot be combined with other types.
An update to a saved explicit selection must include `event_types`; an explicit empty
array deliberately returns it to the primary event only. This protects saved selections
from older clients that do not know the field.

Rules accept `cadence: immediate | hourly | daily`, defaulting to `immediate`. Hourly and
daily windows use UTC publication time, while rendered times use the tenant time zone.
Updates to a saved digest rule must include `cadence`; send `immediate` explicitly to stop
batching. Updates to a rule with explicit recipients must include `recipient_user_ids`;
send an empty array to remove those people. Omitted or null recipient lists cannot silently
clear saved targets. Legacy immediate rules without explicit recipients still accept both
fields omitted.
Membership is recorded atomically when the rule matches; source timestamps cannot place a
late event into a window already sent. The maintenance worker closes windows under the
tenant scheduler lock. Each durable chunk contains at most 200 members and publishes one
synthetic `notification.digest` through the targeted channel path. Overflow continues in
another chunk of the same window. The source identity includes tenant, rule, channel,
cadence, window and chunk; replay/failover reuses the same event and delivery.

Critical events and mandatory notices bypass batching. Personal inbox/email/Slack/Teams
routing stays immediate. Every member is filtered at the lower of the destination and its
own engagement policy; `none` members are dropped and excluded from counts. An empty window
creates no delivery. The rendered list shows up to fifty bounded rows and an omitted count;
membership retains the original events. State-sensitive members keep the same send-time
relevance checks as immediate delivery: recovered fleet agents, superseded SLA reminders
and other expired alerts are removed before count, severity, links or payload are built.
Historical event types without a relevance guard remain included. Source-read errors retry
rather than releasing unchecked content. Current policies are loaded for every send/retry
and checked again under the engagement locks at admission, so a queued digest follows a
later class reduction or suppression. Channel disable, pause and destination/secret
replacement cancel pending digest chunks with ordinary delivery backlog. Inactive channels
admit no new members. Valid events after resume start a fresh chunk, including within the
same UTC window. Missing or disabled rules suppress pending chunks. A cadence change also
suppresses pending chunks of the old cadence; it does not move them to the new cadence.
Removing a channel from a rule stops new membership for that channel, while membership
already captured for it remains eligible under the current channel and engagement policies.
Deleting a rule keeps already published digest authority readable.

The rule form offers searchable engagement, team and personal-recipient pickers. A saved ID
missing from a directory stays selected until explicitly removed. `recipient_user_ids`
adds explicit people to the existing recipient roles; enabled same-tenant human recipients
are deduplicated, and their current preferences, contacts and permissions are rechecked
before external delivery. Mention events remain limited to their captured mentioned user.
`GET /api/v1/notifications/rules/user-options` needs `manage_integrations` and returns only
a bounded page of user IDs and names, without roles or contact data.

Apply migration `0240`, then upgrade every API/source publisher and worker before enabling
multi-event rules. Scheduled lead discovery and channel matching both use the complete
selection. An older publisher encountering an enabled matching multi-event rule is refused
before event insertion; the source transaction can retry after upgrade instead of silently
losing the secondary subscription. The capability marker is transaction-local and does
not grant authorization. For an application rollback that preserves queued windows, stop
source and materialization workers before disabling multi-event rules, and retain the schema,
history and pending work for a forward fix. Keep older workers stopped while they could
claim digest/test aggregates. If a current materializer runs while a rule is disabled, it
finalizes pending windows as suppressed; re-enabling the rule does not replay those windows.
Schema Down refuses retained multi-event selections, including disabled ones; intentionally
retire those selections before considering a schema downgrade.

Apply migration `0239` before upgrading all notification workers and then the API. Keep it
applied for rollback; stop current workers and stop new digest/test producers before any
downgrade, and drain or retain pending digest and template-test work for re-upgrade. Older
workers do not understand these aggregates or immutable test snapshots. Do not downgrade
while they can claim those jobs. After the first immutable template-test snapshot is stored,
draining jobs cannot make schema downgrade safe: retain migration `0239` for an application
rollback or apply a forward fix. Do not delete immutable notification history to force Down.

### How a message renders

The worker renders a delivery when it sends it, not when the event is recorded:

1. It takes the snapshot stored with the event and keeps only the variables at or below
   the effective data class (see [Data classes](#data-classes)). Time variables
   (`occurred_at`, `deadline`, `last_seen_at`) are shown in the tenant's time zone, for
   example `2026-10-01 15:00 +07`. A custom webhook body is read by programs, so there
   they stay the stored RFC 3339 UTC instant, for example `2026-10-01T08:00:00Z`.
2. On the first attempt it resolves the template (channel binding, tenant template for
   the event, tenant `*` template, built-in, fallback) and pins it on the delivery as
   `template_ref`: `tenant:<template>@<version>`, a built-in's
   `builtin:<event>:<family>:<locale>@<build>`, or `fallback`.
3. A retry renders with the pinned template, so activating a new version does not
   change a message halfway through its retries. Every attempt records the
   `template_ref` it rendered with (`GET .../deliveries/{id}/attempts`).
4. The rendered fields go through the channel's formatter (Slack Block Kit, email text and HTML)
   and the driver sends that payload. A webhook channel with `custom_body` sends its
   rendered JSON body; the default webhook sends the versioned, class-filtered
   envelope. Audited `raw_event` opt-in sends the original event only at effective `detail`.
5. The attempt starts only if the channel class and engagement setting committed at
   that moment still allow the class the message was rendered at. If either was
   lowered in between, the attempt is refused and retried, and the retry renders again
   at the lower class; under `none` the delivery is cancelled.

If the template no longer renders, for example because it names a variable the
catalog has since removed, the delivery falls back to the channel's built-in content,
records `template_ref: fallback`, and is still sent. The same happens when the template
renders nothing at the effective class: an engagement capped at `signal` leaves out every
`summary` variable, and a template made only of those would otherwise send an empty
message that chat providers refuse. The worker's built-in content fallback metric (#1465) counts it. A channel with no template that applies sends
its built-in content as before.

Every create, update, activation, rollback and archive is written to the audit
log (`notification.template.created`, `.updated`, `.activated`, `.rolled_back`,
`.archived`) with the actor, the key, the status, the versions involved, the new
version's checksum, and a diff summary. The summary lists each changed field as
`field:+added/-removed`, counting lines added and removed (for example
`body:+2/-1,title:+1/-0`), or `none`. It never quotes template source.

## Data classes

Every channel has a data class, the most sensitive content its messages may carry:

| Class | Carries |
| --- | --- |
| `signal` | The event type, severity, counts and a link |
| `summary` | Adds titles, engagement, project and finding names, and target hosts |
| `detail` | Adds advisories, assets, file paths and item lists |

A new chat or pager channel is `signal`, and a new email or webhook channel is `summary`;
channels that existed before data classes got the same defaults. Set `data_class` on
`POST` or `PATCH /api/v1/notifications/channels`. Each template variable declares its
class in the event catalog, and a message renders only the variables at or below the
class that applies.

An engagement can lower that class for every message about it with
`PUT /api/v1/notifications/engagements/{id}/settings`:

```json
{"external_notifications": "signal", "revision": 0}
```

`inherit` (the default) keeps each channel's class, `signal` caps every channel at
`signal`, and `none` keeps every notification about the engagement inside Synapse. The
lower of the channel class and the engagement setting wins. Setting an engagement to
`none` cancels its queued deliveries with `engagement_suppressed` in the same
transaction; a delivery whose attempt has already started is left to finish. The worker
also checks the committed setting when it starts each attempt, serialized with setting
writes, so a delivery it loaded just before the change is not sent either. Personal
email follows the same setting: no email job is queued for an engagement set to `none`,
and a queued one is checked again, under the same lock, before it sends. The in-app
inbox is inside Synapse, so its notices are kept. `GET` on the same path returns the setting, `inherit` at revision 0 when none is
stored. Every change is audited as `notification.engagement_setting.updated` with the
previous and new values.

Lowering a class or an override needs `manage_integrations`. Raising either one lets
more data leave Synapse, so it needs `administer` and answers `403` otherwise.

Classes apply to templates, built-ins, fallback text and the default webhook envelope.
A variable above the class renders empty and a list above the class is absent.
See [notification content and rollout](notification-content.md) for scan snapshots,
the versioned webhook contract, raw mode, and safe capture cutover.

## Personal inbox

When notifications are enabled, each human user has an inbox at `/inbox` and a bell in the application header. `GET /api/v1/me/inbox` and `GET /api/v1/me/inbox/unread` are scoped to the signed-in user. Machine roles are denied. The bell polls at most every 30 seconds and pauses while the tab is hidden. A deployment without the inbox returns 404 and the bell stops asking.

Inbox rows are written in the same database transaction as the notification event. In-app delivery does not create a channel delivery or a job. Replaying an event after retention does not recreate a deleted row. Mark-all-read uses the server time of that request, so a message that arrives while the request is running stays unread.

Personal recipients come from structured IDs already on the event: the canonical finding assignee and active ownership team members. A legacy assignee label, an email address, or a display name is never resolved into a recipient. A routing rule can add people by role (see [Recipient roles](#recipient-roles-and-engagement-leads)); mentioned users and approvers stay unsupported until a producer records a verified identity. `notification.destination_changed` is mandatory in-app for enabled tenant admins. It is not a routing rule and cannot be muted. One notice is stored per channel revision: repeating that save is a no-op, and changing only the secret or the URL path is not a host change. Changing back to an earlier host writes a new notice. The payload contains the actor, the action, the channel class, and the scheme plus host. It does not contain a URL path, query, port secret, or credential. Email destinations also produce a mandatory notice on create or recipient-domain-set change. Their v2 notice contains only sorted domains (`mailto`), never full recipient addresses. Same-domain address edits, metadata edits and secret rotations create no notice. The v1 HTTP notice schema remains published. `notification.channel_paused` is mandatory in-app for enabled tenant admins in the same way, once per automatic pause (see [Channel health and automatic pause](#channel-health-and-automatic-pause)).

`PUT /api/v1/me/notification-preferences` stores `inherit`, `enabled`, or `disabled` per event type and personal channel (`in_app`, `email`, `slack`, `teams`) for the signed-in user. Precedence is mandatory > the person's choice > the tenant default > the built-in default (in-app on, everything else off); `inherit` follows the tenant default, which each preference reports as `default`. Every personal message is sent from its inbox row, so muting in-app also mutes email, Slack and Teams for that event. A personal message leaves Synapse only to the verified contact version captured when the event was projected; when the job runs it is checked again (the person is enabled with a human role, the inbox is not muted, the preference and tenant default still allow it, the engagement still lets messages out, the contact version is unchanged) and a stale job ends without sending. It is never retargeted. Slack can be chosen once the tenant has an enabled Slack app channel, and Teams once the operator configured the Teams bot.

### Tenant defaults

`GET /api/v1/notifications/personal-defaults` lists, for every event type a person can configure, whether email, Slack and Teams are on by default; `PUT` changes one (`manage_integrations`, audited as `notification.personal_default.updated`, guarded by `revision`). They are off until changed. The inbox has no tenant default. In the console they are under **Settings → Alerting → Personal delivery defaults**.

### Recipient roles and engagement leads

A routing rule can name `recipient_roles` besides (or instead of) channels:

| Role | Who | Events |
|---|---|---|
| `assignee` | The finding's canonical assignee | `finding.ownership_changed`, `sla.approaching_deadline` |
| `team_member` | Active members of the finding's owning team | `finding.ownership_changed` |
| `engagement_lead` | The lead set on the event's engagement | Every event with an engagement |

Each role has its own resolver. They keep only enabled users of the tenant whose role can view, and the send-time reload checks that again. A person selected by several roles gets one inbox row. Roles add people to those the event already names; they never remove anyone. For an event that names nobody itself, the inbox row uses the event's own title and summary and links to its engagement. `mentioned_user` and `approver` are refused until a producer records a verified identity.

The engagement lead is part of the engagement's notification settings: `PUT /api/v1/notifications/engagements/{id}/settings` with `lead_user_id` (an enabled user of the tenant whose role can view; `""` clears it). It is audited with the previous lead. The console sets it under **Settings → Alerting → Engagement leads**.

### Slack direct messages

A person links a Slack account in **My profile → Slack**: they choose a workspace in which the tenant has an enabled Slack app channel ([Slack app channels](#slack-app-channels-bot-token)) and paste their own member ID (Slack profile, **More**, **Copy member ID**). The API checks with that workspace's app (`users.info`) that the member is an active person, then stores the contact as `team_id:member_id`, unverified. **Send code in Slack** sends the eight-digit verification code as the app's direct message, with the same expiry, attempt and resend limits as email; entering it verifies the contact. Synapse never looks a person up in Slack by email or name, and the contact holds only the workspace and member IDs.

A personal Slack message is the app's direct message (`conversations.open`, then `chat.postMessage`) with the inbox title, the escaped summary and, when `SYNAPSE_PUBLIC_BASE_URL` is set, an **Open in Synapse** link. It is sent with the bot token of an enabled, unpaused Slack app channel of the same workspace, chosen by channel name; when none remains the job ends with `slack_workspace_unavailable`. Rate limits are retried with Slack's `Retry-After`.

Direct messages need more of the app than channel posts. Besides the channel scopes, add the bot scopes `users:read` (linking) and `im:write` (opening the direct message), reinstall the app, and in the app's **App Home** turn on **Messages Tab**. Without the tab Slack refuses every direct message, so the verification code never arrives and the job ends with `slack_messages_tab_disabled`; a missing scope ends with `slack_missing_scope`. **Send code in Slack** only queues the message: the profile page reports it sent, and the failure is recorded only on the worker's job and in its log.

### Microsoft Teams personal delivery

Teams Workflows webhooks cannot reach one person, so the operator registers one Azure Bot for the deployment (`SYNAPSE_TEAMS_BOT_APP_ID`, `SYNAPSE_TEAMS_BOT_APP_PASSWORD`, optional `SYNAPSE_TEAMS_BOT_TENANT_ID` for a single-tenant bot; see [Configuration](configuration.md)) with the messaging endpoint `https://<synapse>/api/v1/teams/messages`, and publishes a Teams app for it with the personal scope.

1. A person opens a chat with the app and sends any message.
2. The bot answers with a ten-character link code (for example `ABCDE-FGHJK`), valid once for 10 minutes. At most three codes are live per conversation.
3. In **My profile → Microsoft Teams** they enter the code (`POST /api/v1/me/contacts/teams`). Every attempt counts against the five verification requests per user per hour; a wrong, used or expired code gets one `403`.

The bot does not know the tenant: the code is stored only as a keyed digest, in a global owner-only table reached through two `SECURITY DEFINER` functions, next to the sealed conversation reference. Claiming it creates a verified `teams` contact (the person's Microsoft Entra object ID) and moves the conversation into the tenant, sealed again under the tenant and contact. Linking the same Teams account again replaces it.

The messaging endpoint sits outside the human authentication chain. The only credential is the Bot Framework JWT: its signature against the Bot Framework keys, the issuer `https://api.botframework.com`, the bot's app ID as audience, and a `serviceurl` claim equal to the activity's service URL. Service URLs outside the Teams Bot Connector hosts are never stored or called. Every refusal is the same `401`. Only a message in a 1:1 chat is answered.

A personal Teams message is an Adaptive Card (the same formatter as the `teams` channel) posted into that conversation with a Bot Connector token from `login.microsoftonline.com`. A removed bot or deleted conversation ends the job with `teams_conversation_gone`; the person links again.

### Rolling out personal Slack and Teams delivery

Workers send; an older worker does not know the new channels. It never claims a `personal.slack` or
`personal.teams` job, but it does claim the `user_contact_verification` job of a Slack contact, and
its email-only loader then ends that job without sending the code. Upgrade in this order:

1. Apply migration `0229`.
2. Upgrade every `synapse-worker`, and set `SYNAPSE_TEAMS_BOT_*` on the workers first if Teams is
   used.
3. Upgrade the API, and only then set `SYNAPSE_TEAMS_BOT_*` on it, which registers the bot endpoint
   and the Teams link route.

Until all workers run this release, keep `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED=slack_bot` on the
API (see [Slack app channels](#slack-app-channels-bot-token)): with the type switched off no
workspace is offered for linking and no personal Slack message is queued. A Slack code an older
worker swallowed is not lost for good; the person asks for a new code.

To roll back without losing queued personal messages, stop this release's workers before changing
any configuration:

1. Stop every `synapse-worker` of this release (scale it to zero). From here nothing claims a
   `personal.slack` or `personal.teams` job; the API can still queue them.
2. Downgrade the API.
3. Start the older workers. They never register the personal Slack and Teams job kinds, so those
   jobs stay `queued` and run, with their send-time checks, after a later upgrade.
4. Keep migration `0229` applied. Its down step deletes Slack and Teams contacts and preferences.

Do not switch `slack_bot` off or unset `SYNAPSE_TEAMS_BOT_*` on workers of this release while they
run: such a worker still claims personal jobs, and a claimed job then ends for good with
`slack_workspace_unavailable` or `teams_not_configured` instead of waiting. To see what is waiting:

```sql
SELECT kind, status, count(*) FROM jobs
WHERE kind IN ('personal.slack', 'personal.teams') GROUP BY kind, status;
```

Events created before the framework first
activates for a tenant are not replayed automatically.

### Who can manage notifications

Two roles hold the `manage_integrations` permission: `admin` and `integration_admin`.
It lets a user read, test, rename, enable, disable, resume and delete channels, create
and edit routing rules, manage message templates, and read delivery history and
quarantined sources. Actions that point Synapse at a new destination still require
`administer`, which only `admin` holds:

| Action | `integration_admin` | `admin` |
| --- | --- | --- |
| List, read, test, rename, enable, disable, resume or delete a channel | yes | yes |
| Create, edit or delete a routing rule; read delivery history | yes | yes |
| Create a channel | no (`403`) | yes |
| Change a channel's URL, secret or email recipients | no (`403`) | yes |
| Lower a channel's data class or an engagement's override | yes | yes |
| Raise a channel's data class or an engagement's override | no (`403`) | yes |

A `PATCH` that sends the channel's current recipients back is not a change. Machine
roles (`agent`, `mcp`) never hold either permission. Every channel audit entry records
the actor and the destination masked to `scheme://host` (`mailto://` and the recipient
domains for email); an update also records `destination_changed` and, when it is
`true`, the previous masked destination. Every channel audit entry also records the
channel's `data_class`, and an update that changes it records `previous_data_class`.

Channel type is immutable. Editing a URL or
HMAC key creates a new encrypted version; pending deliveries retain their original
version. Leaving both fields blank retains the secret. Email recipients are
snapshotted individually when an event is routed. Rule updates require the current
revision and apply to events that have not yet been routed.

### Source coverage and deduplication

| Event | Persistence boundary and stable source identity |
| --- | --- |
| Vulnerability action | Existing risk notification outbox ID; severity comes from the transition's immutable after-assessment. Requires the existing vulnerability notifications flag and dry-run disabled. This covers risk actions, not every raw scanner finding. |
| Scan completed | Successful persisted `scan_jobs` ID, including synchronous and asynchronous SCA scans with the job store configured. Failed/cancelled jobs and standalone CLI scans without persistence do not emit. |
| Quality gate failed | Finalized project analysis ID with `gate.Passed=false`; an engagement scan without a project analysis does not emit a gate event. |
| SLA approaching deadline | Current assessment ID, deadline and configured lead time. Only open/mitigating lifecycles with a future deadline and a non-exception tier qualify. Each lead time is delivered once. |
| Fleet agent offline | Agent ID and its last successful heartbeat timestamp. The freshness policy is `SYNAPSE_FLEET_STALE_AFTER`; polling is once per minute. Never-seen agents and agents already offline at initial activation do not page. A new heartbeat starts a new episode. |
| Incident created | Persisted correlated incident ID. Further detections attached to that incident do not create another notification. |

Scan, gate and incident records are captured in the same PostgreSQL transaction as
their authoritative write. The worker routes each captured record, creates deliveries
and durable jobs, and marks the record processed in one transaction. Risk outbox
handoff uses the same atomic boundary. Multiple matching rules collapse to one
delivery per channel (per recipient for email), with matched rule revisions retained.
No-match events are recorded and are not replayed when a rule is added later.

If a legacy captured source fails event validation, the worker quarantines that source
and continues with the next one in the same poll. Delivery history shows its
event type, source identity and a fixed reason code; captured payloads are never
returned. An oversized event reports `event_data_too_large`; other validation
failures report `invalid_event`. Quarantined sources are not retried automatically.

Identity capture sources (`capture_version=2`) stay pending on projection errors
and roll back that tenant's projection transaction. Inspect pending identity records
and `notification source poll failed` logs, restore missing source facts or deploy
a capable projector, and let the worker retry. Do not mark these records processed
manually. See [notification content rollout](notification-content.md) for cutover
and recovery.

SLA and fleet relevance is checked again immediately before sending. Resolving an
SLA, changing its assessment/deadline, entering an exception, passing the deadline,
or receiving a new heartbeat cancels the old pending reminder.

The channel test API, `POST /api/v1/notifications/channels/{nid}/test`, returns `202`
with a delivery ID when it queues a test. Check **Delivery history** for the outcome.
Disabling or deleting a channel cancels pending deliveries, and so does an automatic pause (see
[Channel health and automatic pause](#channel-health-and-automatic-pause)).
Existing in-flight requests cannot be recalled.

## Webhook contract

The [versioned event schemas and fixtures](schemas/events/README.md) cover every catalog event type, including operator-only channel tests and destination notices. Each schema validates the complete event envelope and event-specific `data` object. Optional additive fields retain v1; removing or renaming a field requires a new version.

Signed webhooks receive the `synapse.notification.v1` filtered envelope (or the
original event schema in explicit raw mode) and these headers:

```text
X-Synapse-Timestamp: <unix seconds>
X-Synapse-Signature: sha256=<HMAC-SHA256(timestamp + "." + exact body)>
X-Synapse-Event-ID: <stable event id>
X-Synapse-Delivery-ID: <stable destination delivery id>
```

Receivers should reject stale timestamps, compare signatures in constant time,
and deduplicate by delivery ID. A worker can crash after the receiver accepts a
request but before success is persisted, so HTTP delivery is at least once rather
than exactly once. Redirects and private, loopback, link-local, metadata, and
DNS-rebound destinations are blocked by the HTTP transport.

Slack uses a fixed Block Kit message and observes Slack's `429 Retry-After`.
Email creates one delivery per normalized recipient and uses a stable Message-ID.
SMTP acceptance means the relay accepted the message; it does not prove inbox delivery.

## Chat channels: Teams, Telegram, Google Chat and Discord

Four more chat channel types deliver the same events (#1378 to #1381). For each of them the
URL, or the Telegram bot token, is the credential: it is sealed like a webhook secret, the API
and the console show only `https://host/…`, and editing a channel never shows it again. To point a
channel somewhere else, an administrator enters the whole URL (or, for Telegram, the token and chat)
again; a rename or an enable switch keeps it. Validation pins each type to its vendor's hosts, and
`safehttp` still vets every address at dial time, so a chat channel cannot reach an internal host.
A failed request is recorded only as a code (`network_error`, `destination_blocked`, `http_<status>`),
never with the request URL.

| Type | What to paste | Accepted destination |
|---|---|---|
| `teams` | The URL of a Teams **Workflows** "post to a channel when a webhook request is received" flow | `https://*.logic.azure.com/workflows/…`, `https://*.logic.azure.us/workflows/…` or `https://*.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/…`, with its `sig` parameter. Office 365 connector URLs (`*.webhook.office.com`) are retired by Microsoft and refused. |
| `telegram` | A bot token from @BotFather, the chat ID, and optionally a forum topic ID | Bot API `sendMessage` on `api.telegram.org`. The chat is a numeric ID (groups and channels start with `-100`) or an `@channel` username; the bot must be a member of the chat. |
| `google_chat` | The space's incoming-webhook URL | `https://chat.googleapis.com/v1/spaces/<space>/messages?key=…&token=…`, with no other parameters. |
| `discord` | A channel webhook URL | `https://discord.com/api/webhooks/<id>/<token>` (also `discordapp.com`, `ptb.` and `canary.`), optionally with `thread_id`. |

Each message has the event title, the event summary and the event type and ID, rendered by the
channel's formatter so that no value can become formatting, a link or a mention:

- **Teams** posts an Adaptive Card whose text is all `TextRun`s, which Teams shows literally. The
  Workflows trigger answers `202 Accepted` and returns no message handle.
- **Telegram** sends MarkdownV2 text with every special character escaped and link previews off. A
  `429` carries its wait in the body (`parameters.retry_after`), which the worker honours. A group that
  was upgraded to a supergroup fails with `telegram_chat_migrated`; re-enter the channel with the new
  chat ID. The sent `message_id` is kept on the delivery for threading (#1384). A `2xx` whose reply
  says `ok: false` is retried. A `2xx` whose reply cannot be read is final instead, because Telegram
  has already posted the message and a retry would post it again: `telegram_response_too_large` when
  the reply exceeds 1 MiB or the connection drops before it ends, `telegram_response_invalid` when it
  is not a Bot API JSON object with a boolean `ok`. A `message_id` that is missing or not a positive
  integer only leaves the delivery without a reference.
- **Google Chat** posts a `cardsV2` card whose text is HTML with every value escaped, so
  `<users/all>` is text. The created message's resource name is kept on the delivery.
- **Discord** posts one embed with every punctuation character of a value escaped and
  `allowed_mentions.parse` always empty, so `@everyone` and role mentions never ping. The driver adds
  `wait=true` so Discord returns the created message, whose ID is kept on the delivery.

When a tenant chat template applies, these channels send its rendered payload through their
formatter (#1365); otherwise they use the same built-in title and summary as Slack. The formatters are
the ones the template preview uses, so a message is escaped the same way in both. Deep links arrive
with the channel templates (#1367).

All four are `2xx` delivered, `408`, `429` and `5xx` retried with the usual budget, and any other
status final. Each type can be switched off deployment-wide with
`SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED` (for example `telegram,discord`).

## Slack app channels (bot token)

A `slack_bot` channel posts as a Slack app with
[`chat.postMessage`](https://api.slack.com/methods/chat.postMessage) instead of an incoming webhook
(#1383). It sends the same Block Kit message as the `slack` type, plus `unfurl_links: false` and
`unfurl_media: false` so a link in a finding title never expands into a preview. The message `ts` is
kept on the delivery as its remote reference, so follow-ups about the same subject can thread under it
(#1384).

Set up the app once per workspace:

1. Create a Slack app, add the bot scopes `chat:write`, `channels:read` and `groups:read`, and install
   it to the workspace. Copy the **Bot User OAuth Token** (`xoxb-…`). User tokens (`xoxp-`) and
   app-level tokens (`xapp-`) are refused.
2. Invite the app to each private channel it should post to (`/invite @your-app`).
3. In **Settings → Alerting**, add a channel of type **Slack app (bot token)**, enter the token, and
   either press **Load channels** and pick one, or type the channel ID (`C…`) from the channel's
   details in Slack.

The token is the credential: it is sealed like a webhook secret, sent only in the `Authorization`
header to `slack.com`, never returned by the API, and a failed call is recorded only as a code. When
the channel is saved, the API calls `auth.test` and `conversations.info` before the administration
transaction opens: the token must be a bot token, and the conversation must exist, not be archived
and, if private, have the app as a member. The workspace ID is sealed with the token. Re-pointing the
channel (a new token, conversation or shared setting) needs `administer` and both the token and the
conversation again; a rename keeps them.

**Shared conversations.** A Slack Connect, externally shared or organisation-shared conversation can
be read by people outside the workspace, so it is refused unless an administrator ticks **Allow Slack
Connect and organisation-shared conversations** (`allow_shared_conversation`). Before every send the
worker reads the conversation again; one that became shared after the channel was saved is refused
with `slack_conversation_shared` and nothing is posted. The data class still defaults to `signal`.

The conversation picker is `POST /api/v1/notifications/slack/conversations` with either the
`bot_token` being entered or the `channel_id` of an existing Slack app channel. It needs
`administer`, lists public channels and the private channels the app is in (up to 2,000, without
archived ones), marks shared ones, and never echoes the token.

Slack answers most errors with HTTP 200 and `ok: false`; they are recorded as `slack_<error>`.
`slack_ratelimited` (with its `Retry-After`) and Slack's `internal_error`, `fatal_error`,
`service_unavailable` and `request_timeout` are retried. `slack_invalid_auth`, `slack_not_authed`,
`slack_token_revoked`, `slack_token_expired`, `slack_account_inactive`, `slack_missing_scope`,
`slack_not_allowed_token_type`, `slack_channel_not_found`, `slack_not_in_channel`,
`slack_is_archived`, `slack_restricted_action` and `slack_conversation_shared` are final and count
towards the channel's automatic pause. Switch the type off deployment-wide with
`SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED=slack_bot`.

**Rolling out and rolling back.** Workers deliver; the API only saves channels. A worker from an
earlier release has no `slack_bot` driver: if it claims a `notification.deliver` job for a Slack
app channel it ends that delivery with `unsupported_channel` (dead letter), and the message is lost.
Upgrade in this order:

1. Apply migration `0228`.
2. Upgrade every `synapse-worker`.
3. Upgrade the API. Until all workers run this release, keep
   `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED=slack_bot` on the API so no one can create a Slack app
   channel early.
   Do not set it on the older workers: they do not know the type and refuse to start.

To roll back, follow [Rolling out personal Slack and Teams delivery](#rolling-out-personal-slack-and-teams-delivery):
stop this release's workers first, then downgrade the API, then start the older workers. Do not
switch `slack_bot` off on running workers of this release: they also send personal Slack messages,
and with the type off they end those jobs for good with `slack_workspace_unavailable`. Slack app
channel deliveries still queued when the older workers start are dead-lettered with
`unsupported_channel`, which does not count towards a channel pause; after a later upgrade an
administrator can [check redrive eligibility](#redrive-a-delivery). Existing Slack app channels stay
stored. Migration `0228` down only restores the template family guard.

## Retry and cutover behavior

Network errors, HTTP 408/429/5xx, and SMTP 4xx responses retry with exponential
backoff and a one-hour cap. Other HTTP 4xx and SMTP 5xx responses are terminal.
Each attempt is recorded without response bodies or secret-bearing error strings.

The queue allows at most eight attempts, starting at ten seconds with deterministic
±10% jitter; valid `Retry-After` values are capped at one hour. Throttling reschedules
without consuming the attempt budget. An unfinished `started` attempt indicates an
unknown outcome after interruption. Acknowledged success is persisted before queue
completion, so replay of that committed success does not send again. Audit intents
are committed with results and retried independently of transport delivery.

Limits per tenant are 50 channels, 200 rules, and 10,000 pending/retrying deliveries
before another event fan-out is admitted (one admitted fan-out can add up to 2,500).
Sending is limited to ten attempts/second per tenant and one/second per channel,
across workers. Channel tests are limited to five requests per hour per channel. API bodies are
limited to 32 KiB, event data to 16 KiB, email recipients to 50/channel, and history
pages to 200. Queue saturation rolls back source handoff for a later poll.

When API metrics are enabled, `synapse_notification_jobs{state="queued|claimed|failed|done"}`
exposes aggregate backlog and terminal jobs without tenant or destination labels.
`synapse_notification_queue_scrape_error` indicates unavailable statistics.

The **worker** exports delivery health on its own, isolated `/metrics` listener when
`SYNAPSE_NOTIFICATIONS_ENABLED=true` and `SYNAPSE_METRICS_ENABLED=true`.
Use `SYNAPSE_METRICS_ADDR=127.0.0.1:9091` for a worker running beside the API;
the default `9090` port is already used by the API on the same host. The listener
is **unauthenticated**: allow only a loopback or private scrape network.
For `inClusterBroker` Helm installations, set `worker.metrics.enabled=true`,
enable notifications via `extraEnv`, and scrape the worker-only ClusterIP
Service from `worker.metrics.monitoringNamespace`. The chart creates a
matching ingress NetworkPolicy; the default remains disabled. The
`integrations` and `lifecycle` worker profiles do not process channel deliveries
and do not serve these metrics. The `notifications` profile serves the same metrics
while claiming only notification, contact-verification, and personal inbox jobs. The
API never duplicates worker delivery counters.

Worker metric names all start with `synapse_notification_worker_`:
- `sent_total` and `failed_total` count **committed delivery attempts**. Failed
  includes attempts scheduled to retry, not just final delivery failures.
- `dead_lettered_total` counts committed terminal transitions observed by the
  worker, separately from the unsuccessful attempt that caused them.
- `delivery_duration_seconds` is a histogram of attempt processing time; it
  deliberately excludes the time a delivery waits in the durable queue.
- `oldest_pending_age_seconds` shows the oldest pending/retrying delivery age
  across all tenants, computed from tenant-scoped PostgreSQL reads on each scrape.
  An empty family reports 0. On any database read error all age gauges are
  omitted and `pending_scrape_error` reports 1 (0 on a healthy scrape).
- `template_fallback_total` counts committed attempts whose email/Slack
  rendering had to use built-in title or summary fallback content. Generic
  default webhooks send the filtered envelope and do not render that content.

Every per-channel metric has only `channel_type` and `provider` labels.
The fixed combinations are `webhook/generic`, `slack/slack`,
`email/smtp`, and `other/other` for unknown types. No tenant ID,
channel ID, recipient, host, URL, provider credentials or raw error text
can become a metric label. Counters restart with each worker process;
the pending-age gauge reads durable state at scrape time.

### Redrive a delivery

In **Settings → Alerting → Delivery history**, administrators can select **Redrive** for an
eligible dead-lettered channel delivery only when the operator allows the channel type and
`notifications` reports `readiness.state: available`. If the API has no delivery worker
observation, the console keeps **Redrive** disabled.

The redrive API requires `administer` permission. Send
`POST /api/v1/notifications/deliveries/{id}/redrive` with a 1–500 character
`reason` and `expected_fence` set to the delivery's current `redrive_fence`.
Redrive reuses the same event, delivery and queue job, resets the
queue's eight-attempt budget, and preserves the lifetime attempt count and all
attempt records. Its reason and safe destination summary are audited. A stale
fence, non-dead delivery, missing queue job, or changed channel configuration
returns a conflict.

Audit reasons remove URLs and known channel credentials, including common encoded
forms. If the API cannot open the delivery's bound channel configuration to scrub
those credentials, it returns a conflict before queuing work. Email audit and
confirmation destinations name only the original recipient's domain.

Redrive is allowed only while the original channel remains enabled, present,
unpaused and enabled for its channel type. Webhook and Slack deliveries keep
their sealed channel version; an email delivery is eligible only while its
original recipient remains configured. Redrive never retargets an event or
recipient and does not resume a channel. A channel rename or resume does not by
itself invalidate the original destination binding. Retry is still at least
once: if a receiver accepted the earlier request before its acknowledgement was
lost, redrive can send a duplicate. The confirmation asks for an operator reason
and states this risk.

The redrive transition clears only the delivery's current template pin and
keeps attempt-level references. Fresh active-template resolution is part of
#1365; clearing the pin here alone does not implement that renderer or prove a
redrive uses a newer template. Until #1365 lands, this reset does not change the
rendered content.

### Rolling out redrive

Deploy the cycle-aware `synapse-worker` release to every worker before deploying
the API release that exposes redrive. Wait until all older workers have stopped
and their in-flight jobs have drained before administrators use the action. The
new worker records the queue claim fence when it dead-letters a delivery, and
reconciliation uses that fence to avoid applying an old failure to a later
redrive cycle. An older worker callback has no cycle fence and can otherwise
mark a redriven delivery dead-lettered again. If rolling back, first stop
redrives and drain all redriven jobs and callbacks, or restore a worker release
that understands the cycle fence; do not run an older worker against active
redrive cycles.

## Channel health and automatic pause

The worker keeps a failure count on every channel so that a broken destination is
not retried forever. After `SYNAPSE_NOTIFICATION_CHANNEL_PAUSE_THRESHOLD`
(default `5`) consecutive **permanent** failures the channel is paused and every
enabled tenant administrator gets one in-app notice.

What counts:

| Attempt result | Effect on the count |
| --- | --- |
| Delivered | Resets it to zero |
| Final failure the channel owns: `destination_blocked`, `smtp_destination_blocked`, `channel_config_invalid`, `smtp_recipient_invalid`, HTTP 4xx other than 408 and 429 (`http_4xx`), SMTP 5xx (`smtp_5xx`) other than the RFC 4954 AUTH replies 530, 534, 535 and 538, which describe the shared relay credential | Adds one |
| Retryable failure: network errors, HTTP 408, 429 and 5xx, SMTP 4xx, including the eighth one that exhausts a delivery | None: it neither adds nor resets |
| Final failure the operator owns: `smtp_not_configured`, `smtp_sender_invalid`, `smtp_tls_required`, `smtp_auth_unavailable`, `channel_secret_unavailable`, and internal codes such as `encode_failed` | None |

Failures only count while the channel is active. The attempt result, the count and
a pause commit in one transaction, so a crash cannot record a failure without
counting it or pause twice. `0` disables pausing but the count is still kept and shown.

When a channel pauses:

- Pending and retrying deliveries that have not started are **cancelled** with
  `last_error: channel_paused`, the same way disabling a channel cancels them.
  They are not held for later: a backlog of stale alerts released on resume would be
  worse than none. An attempt already in flight finishes; its result no longer
  changes the paused state (a late success does not resume the channel).
- New events do not create deliveries for the channel, and a channel test returns
  `409 Conflict`.
- A `paused` row is appended to the channel's health history with the delivery and
  attempt that tripped it, and the worker writes a `notification.channel.paused`
  audit entry with actor `system`.
- Enabled tenant administrators get a mandatory in-app notice
  ([`notification.channel_paused`](schemas/events/README.md)), once per pause. It
  names the channel, its type, the failure count and the last failure code. It never
  contains the destination URL, a recipient, a response body or error text. Users can
  opt in to an email copy in their inbox preferences. The notice is not a routing
  event: a rule cannot target it and it is never sent to a channel.

Resume a channel from **Settings > Alerting** (the **Resume** button next to the
**Paused** badge) or with `POST /api/v1/notifications/channels/{id}/resume` and the
body `{"revision": <current revision>}`. Resuming needs `manage_integrations`, so an
`admin` or an `integration_admin` can resume. A
resume clears the pause and the count, bumps the channel revision, appends a
`resumed` row naming the user and writes a `notification.channel.resumed`
audit entry. Deliveries cancelled during the pause are not re-sent. Fix the
destination first: if it still fails, the channel pauses again after another
run of permanent failures, and administrators get a new notice.

A pause is health, not configuration, so it does not change the channel revision:
an edit an administrator started before the pause still saves, and it does not
clear the pause. Replacing the URL or secret resets the count of an active channel.

`GET /api/v1/notifications/channels/{id}` returns `health` with `state`
(`active` or `paused`), `paused_at`, `paused_reason`
(`consecutive_permanent_failures`), `consecutive_failures`, `last_failure_code`
and `last_failure_at`. `GET /api/v1/notifications/channels/{id}/health-events`
returns the append-only pause and resume history, newest first. The Integrations
hub shows a paused channel as **Paused** on its Messaging card.

### Removed legacy incident webhook

`SYNAPSE_ALERT_WEBHOOK_URL` was removed in **0.6.0**. It was a single
deployment-wide, best-effort webhook that the API called in-process when
correlation opened an incident. Tenant `incident.created` rules replace it: they
are durable, retried, per tenant, and recorded in delivery history.
`POST /api/v1/alerts/test` and the `legacy_alert_webhook` capability entry are
gone with it.

`synapse-api` and `synapse-worker` refuse to start while
`SYNAPSE_ALERT_WEBHOOK_URL` is still set. The error names the replacement and
never prints the URL, which can embed a credential. The webhook's companion
settings (signing secret, private-network and unsigned opt-ins, severity floor)
are no longer read.

To upgrade:

1. Create a channel for the receiver. When [the test prerequisites](#configure-routing) are
   met, send a test and check its outcome in **Delivery history**.
2. Create an `incident.created` rule under **Settings > Alerting** with the
   severity floor the old webhook used.
3. Unset `SYNAPSE_ALERT_WEBHOOK_URL` and the other legacy alert variables on the
   API and the worker, then restart both.

Initial activation is persisted per tenant. Disabling the framework pauses delivery
but keeps retained records and the activation cutoff.

### Secret rotation and retention

Use channel editing to rotate destinations and signing keys. Keep the previous
receiver key valid until its pending deliveries have completed. Channel deletion is
soft deletion; immutable event, attempt and encrypted version history remains.
This release has no automatic retention purge. Monitor database size and retain
the vault master key with database backups. Replacing the master key directly
makes existing ciphertext unreadable; master-key rotation requires an
operator-controlled offline decrypt/re-encrypt migration of every retained
channel version using the same tenant/channel/version associated data.

### Recovering snapshot sources

A source-projector failure logs `notification source poll failed` with its error and
leaves the source pending for the next worker tick. Delivery-age telemetry covers
already projected jobs; inspect the source backlog separately. With the normal
application database role, run the following in a transaction for the affected
tenant, replacing the tenant ID with the authoritative identity:

```sql
BEGIN;
SELECT set_config('app.current_tenant', '<tenant-id>', true);
SELECT count(*) AS pending_snapshots, min(occurred_at) AS oldest_pending_at
FROM notification_source_records
WHERE tenant_id=current_setting('app.current_tenant')
  AND capture_version=3 AND processed_at IS NULL;
COMMIT;
```

Check that the migrated schema and a capable notification worker are running,
then fix the reported projector/configuration error and allow the next poll to
retry. Do not manually acknowledge, edit or delete snapshot facts. Confirm that
the pending count falls and the expected event/delivery identities appear once.
