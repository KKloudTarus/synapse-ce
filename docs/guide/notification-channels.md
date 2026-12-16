# Channels and routing rules

<a id="notification-channels"></a>

[Notifications and webhooks](notifications.md)

An `admin` or `integration_admin` can open **Settings → Alerting**
(`/settings/alerting`) after the operator [enables notifications](notification-operations.md#enable-the-framework).
Start in **Channels**. Find the destination or ask a tenant administrator to add
one. Test only an approved destination, then check **Delivery history** for
the result. If the channel is paused, [fix the cause before resuming](notification-operations.md#channel-health-and-automatic-pause).
If you want only your own messages, use [My profile and the inbox](notification-personal.md).

## Who can manage notifications

| Action | `integration_admin` | `admin` |
| --- | --- | --- |
| List, test, rename, enable, disable, resume or delete an existing channel | Yes | Yes |
| Manage rules, templates, tenant delivery defaults and engagement leads | Yes | Yes |
| Inspect delivery attempts, pause history and quarantined sources | Yes | Yes |
| Create a channel or change its URL, credentials or email recipients | No | Yes |
| Change the tenant SMTP relay, approved domains or regional settings | No | Yes |
| Lower a data class or engagement limit, or turn off raw webhook mode | Yes | Yes |
| Raise a data class or engagement limit, or enable raw webhook mode | No | Yes |
| Redrive a dead-lettered delivery | No | Yes |

Both roles have `manage_integrations`. Only `admin` has `administer`.
A `readonly` user can read the event catalog and use their personal inbox.
Machine roles hold neither administrative permission. A `403` can also mean
an email recipient lacks authorization. Check [recipient eligibility](#recipient-domain-proof)
before changing permissions.

## Add or change a channel

1. In **Channels**, select **Add channel**, enter a name and pick a type.
   The console offers the types enabled by the deployment. Check
   [capabilities](configuration.md#reading-the-enabled-set-back) if one is missing.
2. Supply the destination below. Review the [data class](notification-content.md#data-classes),
   optional template and language, then save. Treat full webhook URLs like
   passwords. The API seals credentials and never displays them again.
3. Check the state. **Enabled** describes configuration. **Paused** prevents
   sending until someone resumes the channel. **Disabled** requires enabling
   the channel. **Disabled by operator** requires a deployment change.
4. With permission to contact the receiver, choose **Test**. The console
   requires an allowed channel type, an unpaused channel and `notifications`
   with `readiness.state: available`. When readiness is `unknown`, **Test** stays
   disabled. You can still [configure routing](#configure-routing).

The channel test API, `POST /api/v1/notifications/channels/{nid}/test`, returns
`202` with a delivery ID when the API queues the test. Use that ID in
[Delivery history](notification-operations.md#delivery-history) to check the
result. A provider acknowledgement may still precede final delivery.

| Channel type | Destination to supply |
| --- | --- |
| Signed webhook (`webhook`) | Public HTTPS URL and an HMAC secret of at least 16 characters. Configure [signature verification](notification-content.md#webhook-contract) at the receiver. |
| Email (`email`) | Up to 50 approved addresses. Check the [relay and approved domains](#tenant-smtp-relay). Each recipient gets a separate delivery with a stable Message-ID. |
| Slack incoming webhook (`slack`) | Full Slack incoming-webhook URL for the intended channel. Slack uses Block Kit and the worker respects `429 Retry-After`. |
| Slack app (`slack_bot`) | [Bot token and conversation ID](#slack-app-channels-bot-token). Personal Slack also needs this app. |
| Teams, Telegram, Google Chat or Discord | Use the [vendor-specific fields](#chat-channels-teams-telegram-google-chat-and-discord) below. |
| Mattermost (`mattermost`) or Rocket.Chat (`rocket_chat`) | Full incoming-webhook URL on an [operator-approved host](#operator-controls). |
| PagerDuty (`pagerduty`) | US or EU Events API v2 endpoint and integration routing key. |
| Jira Service Management (`jsm`) | JSM Operations Integration Events API endpoint and integration API key. [Jira tickets](jira-ticketing.md) have a separate connection. |

A channel keeps its type. Leave the URL and secret blank to keep them. To
replace a signed endpoint, supply the whole URL and key together. Changing the
destination creates a new sealed version. Check [rotation and retention](notification-operations.md#secret-rotation-and-retention)
before retiring credentials. Email recipients are recorded when the event is
routed. Returning the same recipients in a `PATCH` leaves the destination unchanged.

The audit log records the actor, channel class and masked destination
(`scheme://host` or `mailto://` with recipient domains). Updates include
`destination_changed`, the previous masked destination when changed, and
`previous_data_class` when the class changes.

## Configure routing

1. In **Routing rules**, select **Add rule**. Give the rule a name and choose
   the primary event. Use **Additional events** for up to seven more. Review
   the selected names and remove incompatible events before saving.
2. Choose a channel, recipient role or person. You can create a personal-only
   rule by selecting a person or eligible role even when the tenant has no
   shared channels. The console uses the
   [event catalog](notification-content.md#event-catalog) to offer compatible
   filters. All selected events must support every filter, role and binding.
   If they need different filters, create separate rules.
3. Set the engagement and team scope when available. Select specific teams
   or explicitly include all teams when a team scope is required. Search by
   name and check the ID when names overlap. A missing or archived choice
   stays selected until removed. Removing a scope can broaden a rule.
4. Choose the [cadence](#digests-and-explicit-recipients), check the summary
   and save. Search for the rule by name, event or channel. A revision
   conflict means another edit won. Reload before applying your change.
   The new rule applies to future routing and does not replay past events.

For example, use `scan.completed` and `report.generated` together with an
engagement scope. Only the latter accepts a severity floor. To filter reports
by severity, split the rule. The [event schemas](schemas/events/README.md)
describe stored data. The API catalog determines which filters are available.

### Filter examples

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
| `scan.failed`, `dast.run_finished`, `recon.run_finished` | scan kinds, providers, outcomes, engagements |
| `cspm.run_finished` | provider, outcome, engagements |
| `sla.breached`, `risk_acceptance.created`, `risk_acceptance.expired` | severity floor, engagements, teams (required) |
| `risk_acceptance.expiring` | severity floor, engagements, teams (required), lead time (24 hours by default) |
| `engagement.created`, `engagement.status_changed` | engagements |
| `engagement.window_starting`, `engagement.window_ending` | engagements, lead time |
| `finding.commented`, `finding.mentioned`, `incident.updated`, `report.generated` | severity floor, engagements |
| `approval.requested`, `approval.decided`, `approval.timed_out` | approval kinds, engagements |
| `response.finished` | outcomes, engagements |
| `evidence.chain_broken` | none |

The severity floor is inclusive. Quality gate and fleet events carry no engagement,
so an engagement scope on them could never match. Rules of that shape saved before
this check were disabled on upgrade with `disabled_reason: engagement_filter_unsupported`.
Their engagement list is kept so you can see what was intended. Remove the engagement
scope and save the rule to enable it again.

An incident carries the engagement its fleet correlation was scoped to. Incidents recorded
before correlation was scoped to an engagement may carry none, and an engagement-scoped
incident rule does not see them. Leave the scope empty to receive every incident.

Lead time defaults to 24 hours and cannot exceed 30 days. The worker checks
SLA and acceptance thresholds each minute. A breach starts at the deadline
and normally triggers reminders after 1, 2, 4 and 8 days, subject to the
[reminder limit](configuration.md). A delayed worker sends only the most
recent reminder due. Resolution or acceptance stops the episode. Reassessment
with the same deadline preserves it.

An acceptance warning is due when the remaining time is at most the rule's lead time
and greater than zero. At the exact expiry instant, only `risk_acceptance.expired`
is due. Acceptance identity stays stable when the finding's assessment refreshes.
Activation suppresses thresholds that already passed, while future thresholds remain
eligible. Creating or enabling a rule after activation can warn immediately for an
acceptance already within its lead-time window, provided that threshold was not
suppressed at activation. The rule's creation time does not reset activation.
All instants are UTC.
[Message display](notification-content.md#language-and-time-zone) uses the
tenant's time zone.

### Recipient roles and engagement leads

Select a role to include people related to the event. Only enabled members
of this tenant with the required permissions qualify. Synapse deduplicates
recipients and checks access again before sending.

| Role | When it applies |
| --- | --- |
| `assignee` | The canonical finding assignee for ownership, creation, status, retest, comment, SLA and risk acceptance events |
| `team_member` | Active members of the owning team for the same events except `sla.approaching_deadline` |
| `engagement_lead` | Events that support an engagement, except mentions |
| `mentioned_user` | Only `finding.mentioned`. Select it alone, without other events, shared channels or additional people. |
| `approver` | Eligible reviewers captured for an approval request, decision or timeout. Review permission is checked again before delivery. |

Set the lead under **Settings → Alerting → Personal delivery → Engagement leads**.
Choose an enabled member who can view the engagement. The API uses
`PUT /api/v1/notifications/engagements/{id}/settings` with `lead_user_id`.
An empty string clears the lead. The audit record includes the previous lead.

### Tenant defaults

In **Personal delivery**, set the default for each event and personal email,
Slack or Teams. All three start off. The inbox has no tenant switch.
[Individual preferences](notification-personal.md#personal-inbox) override
these defaults. `GET /api/v1/notifications/personal-defaults` lists them.
`PUT` changes one using the current `revision` and records
`notification.personal_default.updated`.

### Digests and explicit recipients

**Immediate** sends matching events as they are routed. **Hourly digest** and
**Daily digest** batch shared channel messages by UTC publication time. Check
the next window end in UTC and the tenant time zone. For example, a daily
window closes at midnight UTC, or 07:00 in `Asia/Ho_Chi_Minh`. The actual send
can be later. Personal messages, critical events and mandatory notices always
bypass batching.

Use **People** to add up to 200 explicit recipients alongside roles. A saved ID
missing from the directory stays selected until removed. Disabled and missing
users receive nothing. `GET /api/v1/notifications/rules/user-options` requires
`manage_integrations` and returns a bounded page of IDs and names without roles
or contact information.

For API updates, preserve explicit selections unless you mean to clear them.

| Field | Save and clear behavior |
| --- | --- |
| `event_type` and `event_types` | Put the primary event first in an ordered list of up to eight distinct types. Resubmit a saved explicit selection. An empty array returns to the primary event only. New catalog entries never subscribe automatically. |
| `cadence` | Defaults to `immediate`. To stop a saved `hourly` or `daily` digest, explicitly send `immediate`. |
| `recipient_user_ids` | Resubmit saved recipients or send an empty array to remove them. Omitted or null values cannot silently clear them. |

See [digest processing and rollback](notification-operations.md#digests-and-explicit-recipients)
for batching limits, suppressed windows and the effect of changes on pending sends.

## Tenant SMTP relay

A tenant administrator can open **Settings → Email delivery** (`/settings/email`).
With no tenant relay, the deployment's operator relay is selected. That alone
does not establish that SMTP is configured or reachable. Ask the operator to
check it if readiness is unknown. Personal email and verification always require
the operator relay.

1. Check the [approved domains](#recipient-domain-proof). Preserve every
   domain that should remain eligible.
2. To use a different relay, choose **Configure tenant relay** or **Replace
   tenant relay**. Enter the complete credentials, sender and TLS settings.
   To remove a tenant relay, select **Use the operator relay**.
3. Choose **Save email settings**. Check the saved host and mode. On a revision
   conflict, reload settings and re-enter intended changes. A save does not
   send a message. Check an authorized channel test separately.

An administrator manages a tenant relay through `GET` and `PUT
/api/v1/notifications/email-settings`. The write accepts one revisioned relay and
a complete set of approved recipient domains. Relay passwords, OAuth client secrets,
and refresh tokens are sealed immediately and are never returned by the read
endpoint or written to audit records.

Every tenant relay must use a host in
`SYNAPSE_NOTIFICATION_SMTP_ALLOWED_HOSTS`, a normalized `from` address, and port
`465` or `587`. TLS is mandatory. Port 465 uses TLS from connection start and port
587 requires STARTTLS with certificate verification. Supply either an SMTP username
and password or one of the supported OAuth configurations.

Use placeholder values when preparing a request. Put real values only in the
authenticated administrative request path.

```json
{
  "revision": 0,
  "relay": {
    "host": "smtp.example",
    "port": 587,
    "from": "notifications@example.com",
    "username": "<smtp-username>",
    "password": "<smtp-password>"
  },
  "domains": ["example.com"]
}
```

### Recipient-domain proof

Before a domain is added, publish this TXT record, substituting the tenant ID.

```text
_synapse-email.example.com. TXT "synapse-email-verification=<tenant-id>"
```

The service verifies this proof when adding a previously unapproved domain, then
caches the approved domain in tenant settings. It does not re-query DNS for every
send. Replacing `domains` with a set that omits a domain revokes that authorization
for future sends. At delivery time, each recipient must be either a verified
same-tenant contact or belong to an approved domain.

If an address is rejected, have its owner [verify it in My profile](notification-personal.md#personal-email-contacts)
or add its exact domain with DNS proof. Synapse checks recipient eligibility
again when sending.

### Google Workspace / Gmail SMTP OAuth

Set `host` to `smtp.gmail.com`, choose port 465 or 587, and provide the sender in
`username`. The OAuth object requires `provider: "google"`, `client_id`,
`client_secret`, and a `refresh_token`. Synapse exchanges that refresh token at
Google's token endpoint and authenticates to SMTP with XOAUTH2. Configure the Gmail
OAuth consent and refresh-token grant for the mailbox before saving the relay.
Request the `https://mail.google.com/` scope for SMTP, as specified in Google's
[XOAUTH2 protocol](https://developers.google.com/workspace/gmail/imap/xoauth2-protocol).

Google documents the `smtp.gmail.com` host, OAuth2/XOAUTH2, and the supported TLS
ports in its [IMAP and SMTP reference](https://developers.google.com/workspace/gmail/imap/imap-smtp).

```json
{
  "host": "smtp.gmail.com",
  "port": 587,
  "from": "notifications@example.com",
  "username": "notifications@example.com",
  "oauth": {
    "provider": "google",
    "client_id": "<google-client-id>",
    "client_secret": "<google-client-secret>",
    "refresh_token": "<google-refresh-token>"
  }
}
```

### Microsoft 365 SMTP OAuth

Set `host` to `smtp.office365.com`, choose port 587 with STARTTLS, and use the sender
mailbox address as `username`. The OAuth object requires `provider: "microsoft"`,
`client_id`, `client_secret`, and the Entra tenant UUID in `directory_id`. Synapse
uses the client-credentials grant with scope
`https://outlook.office365.com/.default` and authenticates to SMTP with XOAUTH2.

For this client-credentials path, register the Entra application with
`SMTP.SendAsApp`, register the corresponding Exchange service principal, grant the
application mailbox `FullAccess`, and grant it `SendAs` for the sender mailbox.
SMTP AUTH must also be enabled for the organization and mailbox. Microsoft documents
the [OAuth setup and Exchange permissions](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth/)
and the [SMTP AUTH enablement requirements](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission).
The [client SMTP submission guide](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365)
requires STARTTLS. Microsoft 365 does not support port 465 for this path.

Microsoft's [revised SMTP AUTH Basic authentication schedule](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835)
was checked on 2026-10-29. It leaves Basic authentication unchanged through
December 2026, then turns it off by default for existing tenants at month end.
Tenants created after December 2026 use OAuth by default. Microsoft plans to
announce the final Basic authentication removal date in the second half of 2027.
That milestone concerns the announcement only. These milestones
concern Basic authentication, not Synapse's OAuth/XOAUTH2 flow. The mailbox,
Exchange grants and SMTP AUTH policy above still require independent verification.

```json
{
  "host": "smtp.office365.com",
  "port": 587,
  "from": "notifications@example.com",
  "username": "notifications@example.com",
  "oauth": {
    "provider": "microsoft",
    "client_id": "<microsoft-client-id>",
    "client_secret": "<microsoft-client-secret>",
    "directory_id": "<entra-tenant-uuid>"
  }
}
```

## Chat channels: Teams, Telegram, Google Chat and Discord

A webhook URL or bot token is a credential. The console shows a masked
destination after save. Enter the full URL again to change it. For Telegram,
supply the token and chat together when changing the chat or topic. Synapse
checks vendor hosts and dial addresses, and records errors as codes.

| Type | What to paste | Accepted destination |
|---|---|---|
| `teams` | The URL of a Teams **Workflows** "post to a channel when a webhook request is received" flow | `https://*.logic.azure.com/workflows/…`, `https://*.logic.azure.us/workflows/…` or `https://*.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/…`, with its `sig` parameter. Office 365 connector URLs (`*.webhook.office.com`) are retired by Microsoft and refused. |
| `telegram` | A bot token from @BotFather, the chat ID, and optionally a forum topic ID | Bot API `sendMessage` on `api.telegram.org`. The chat is a numeric ID (groups and channels start with `-100`) or an `@channel` username. The bot must be a member of the chat. |
| `google_chat` | The space's incoming-webhook URL | `https://chat.googleapis.com/v1/spaces/<space>/messages?key=…&token=…`, with no other parameters. |
| `discord` | A channel webhook URL | `https://discord.com/api/webhooks/<id>/<token>` (also `discordapp.com`, `ptb.` and `canary.`), optionally with `thread_id`. |

- **Teams** posts an Adaptive Card whose text is all `TextRun`s, which Teams shows literally. The
  Workflows trigger answers `202 Accepted` and returns no message handle.
- **Telegram** sends MarkdownV2 text with every special character escaped and link previews off. A
  `429` carries its wait in the body (`parameters.retry_after`), which the worker honours. A group that
  was upgraded to a supergroup fails with `telegram_chat_migrated`. Re-enter the channel with the new
  chat ID. The sent `message_id` is kept on the delivery for threading. A `2xx` whose reply
  says `ok: false` is retried. A `2xx` whose reply cannot be read is final instead, because Telegram
  has already posted the message and a retry would post it again. Expect `telegram_response_too_large` when
  the reply exceeds 1 MiB or the connection drops before it ends, `telegram_response_invalid` when it
  is not a Bot API JSON object with a boolean `ok`. A `message_id` that is missing or not a positive
  integer only leaves the delivery without a reference.
- **Google Chat** posts a `cardsV2` card whose text is HTML with every value escaped, so
  `<users/all>` is text. The created message's resource name is kept on the delivery.
- **Discord** posts one embed with every punctuation character of a value escaped and
  `allowed_mentions.parse` always empty, so `@everyone` and role mentions never ping. The driver adds
  `wait=true` so Discord returns the created message, whose ID is kept on the delivery.

These channels use the same formatting in [preview](notification-content.md#template-preview)
and delivery. The worker retries network failures and HTTP 408, 429 or 5xx.
See [retry limits](notification-operations.md#retry-and-cutover-behavior).

## Google Chat webhook prerequisites

Google's [incoming webhook quickstart](https://developers.google.com/workspace/chat/quickstart/webhooks)
requires a Business or Enterprise Workspace account whose organization permits
incoming webhooks, plus a destination space. Access to the personal Gmail Chat UI
or the ability to create a personal space does not establish those prerequisites.
Check the authorized account and space before creating a webhook credential.

## Slack app channels (bot token)

A `slack_bot` channel uses [chat.postMessage](https://api.slack.com/methods/chat.postMessage)
with Block Kit and link and media previews disabled. The remote `ts` lets
follow-ups join the same thread. For direct messages, check the additional
[personal delivery requirements](notification-operations.md#personal-delivery-checks).

1. Create a Slack app, add the bot scopes `chat:write`, `channels:read` and `groups:read`, and install
   it to the workspace. Copy the **Bot User OAuth Token** (`xoxb-…`). User tokens (`xoxp-`) and
   app-level tokens (`xapp-`) are refused.
2. Invite the app to each private channel it should post to (`/invite @your-app`).
3. In **Settings → Alerting → Channels**, add a channel of type **Slack app (bot token)**, enter the token, and
   either press **Load channels** and pick one, or type the channel ID (`C…`) from the channel's
   details in Slack.

The token is the credential. It is sealed like a webhook secret, sent only in the `Authorization`
header to `slack.com`, never returned by the API, and a failed call is recorded only as a code. When
the channel is saved, the API calls `auth.test` and `conversations.info` before the administration
transaction opens. The token must be a bot token, and the conversation must exist, not be archived
and, if private, have the app as a member. The workspace ID is sealed with the token. Re-pointing the
channel (a new token, conversation or shared setting) needs `administer` and both the token and the
conversation again. A rename keeps them.

**Shared conversations.** A Slack Connect, externally shared or organisation-shared conversation can
be read by people outside the workspace, so it is refused unless an administrator ticks **Allow Slack
Connect and organisation-shared conversations** (`allow_shared_conversation`). Before every send the
worker reads the conversation again. A channel that became shared after it was saved is refused
with `slack_conversation_shared` and nothing is posted. The data class still defaults to `signal`.

The conversation picker is `POST /api/v1/notifications/slack/conversations` with either the
`bot_token` being entered or the `channel_id` of an existing Slack app channel. It needs
`administer`, lists public channels and the private channels the app is in (up to 2,000, without
archived ones), marks shared ones, and never echoes the token.

Slack answers most errors with HTTP 200 and `ok: false`. They are recorded as `slack_<error>`.
`slack_ratelimited` (with its `Retry-After`) and Slack's `internal_error`, `fatal_error`,
`service_unavailable` and `request_timeout` are retried. `slack_invalid_auth`, `slack_not_authed`,
`slack_token_revoked`, `slack_token_expired`, `slack_account_inactive`, `slack_missing_scope`,
`slack_not_allowed_token_type`, `slack_channel_not_found`, `slack_not_in_channel`,
`slack_is_archived`, `slack_restricted_action` and `slack_conversation_shared` are final and count
towards the channel's automatic pause.

## Threading and tests

Each channel allows five test requests in a rolling hour. Channel and template
tests share this quota. An email test to several recipients counts once. An
SMTP acknowledgement means only that the relay accepted the message.

For a notification with a declared subject, delivery selects the earliest
successfully acknowledged remote reference for the same tenant, channel, pinned
channel-secret version, and subject. It orders by acknowledgement time and then
delivery ID, so later delivery has a deterministic anchor. Concurrent first sends
can both create a top-level message because neither has an earlier acknowledgement
yet. This chat-thread behavior is separate from pager lifecycle admission.

For newly captured finding and incident events, pagers use a source episode and
revision recorded in the business transaction. Findings end an episode at
`remediated` or `false_positive`. Incidents end it at `resolved` or `closed`.
Moving from a terminal state back to an active state starts another episode and
another provider alias. An incident disposition does not close an alert. Historical
events without this metadata retain their legacy behavior. Event JSON and template
text cannot request closure.

Each channel uses one alert alias per episode and serializes the matched updates
sent to that alert. A terminal event closes the admitted alert after submitted
updates have settled, even if the rule only matches creation.
A terminal event received before an unsent trigger suppresses that trigger. JSM
request handles survive worker lease expiry and resume through status reads. A
mutation whose outcome is unknown remains blocked instead of being sent again.
A new episode remains independent. Disabling, pausing or rotating a channel keeps
its outstanding obligation, and prevents follow-up sends using a retired version.
A send already admitted before a configuration change may still finish. Its
receipt is retained.

JSM acknowledges creates and closes asynchronously. A successful HTTP acceptance
stores an internal request handle with the retry transition. Subsequent worker
attempts check the same request. A status that is
not yet visible (`404`) or remains pending is retryable. Only a confirmed success
records the acknowledged alert reference. Quiesce JSM workers before reverting
the provider-request migration. Its rollback drops pending request handles.

Telegram replies to the selected message ID and permits a missing parent to fall
back to a new message. Google Chat derives a stable thread key from the tenant,
channel, secret version, and subject, and asks Google Chat to fall back to a new
thread when necessary. Messages without a subject, including digests, are sent
as standalone messages without a reply option. Google Chat rejects a reply
option without a thread.
Slack app delivery passes the shared subject anchor as `thread_ts` and retries
without it when the parent no longer exists.

## Operator controls

[Configuration](configuration.md) lists the operator SMTP fallback, allowed
hosts and disabled providers. Check the same settings on the API and worker.

Allowlist entries must be lowercase exact DNS names such as `smtp.example` or
`chat.example`. Wildcards, URLs, ports, paths, and IP addresses are rejected at
startup. Removing a host prevents a tenant from saving a new corresponding
destination. Self-hosted chat destinations are checked again at send time. Tenant
SMTP relays are checked when settings are saved and when their sealed settings are
loaded for delivery.

SMTP host approval grants network authority to that exact hostname, including
its private or loopback DNS addresses for a corporate relay. Metadata and other
special-purpose addresses remain blocked. TLS verifies the approved hostname.
Operators must approve only relay hosts they trust. Self-hosted chat uses the
public-only tenant HTTP policy even when its hostname is allowlisted.

## Operating and rolling back

For provider disablement, migration order and rollback constraints, follow
[Notification operations and recovery](notification-operations.md#channel-rollout).
Disabling a provider cancels queued channel deliveries and does not replay
them when restored.

## Acceptance evidence

Use the [delivery acceptance ledger](notification-delivery-acceptance.md#acceptance-ledger)
for the tested environments and limits. The [functional follow-up](notification-events-e2e.md#functional-follow-up)
includes the restored Gmail run. See [provider prerequisites](https://github.com/KKloudTarus/synapse-ce/issues/1576)
for the original follow-up scope.

The [historical channel ledger](https://github.com/KKloudTarus/synapse-ce/blob/4c851d90902a7db8925351d1f579b70064258fa3/docs/guide/notification-channels.md#acceptance-evidence)
records the original captures, provider retests, rollback rehearsals and limits. The
[provider retest receipt](assets/ui/notification-channels/live/provider-retest-receipt.json)
and [follow-up receipt](assets/ui/notification-channels/live/ready-review-receipt.json)
keep the tested revisions and fixture boundaries.

The JSM sandbox rehearsal on 2026-10-29 exercised a source-created finding,
worker restart with a persisted accepted request, two same-episode comments,
automatic close, reopen with a distinct alias, and a second automatic close.
All six operations reached provider-confirmed success. Native JSM inspection
showed both comments on the first alert and the reopened alert as a separate
record. The rehearsal used the existing Free integration without billing changes.
This covers the JSM pager lifecycle. It does not establish live PagerDuty
acceptance or complete the broader event/client matrix.
