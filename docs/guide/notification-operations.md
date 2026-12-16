# Notification operations and recovery

[Notifications and webhooks](notifications.md)

For an existing deployment, sign in as `admin` or `integration_admin` and open
**Settings → Alerting → Delivery history**. Find the channel and event. You
should see its state and recorded attempts. If nothing appears, check
[Quarantine](#source-coverage-and-deduplication), the rule and the worker.
Personal inbox entries have [their own checks](#personal-delivery-checks).
Only `admin` can [redrive](#redrive-a-dead-lettered-delivery) a failed delivery.

For a new deployment, the operator needs PostgreSQL, a shared vault key and
access to the API and worker configuration. Begin with the service checks below.

## Enable the framework

1. Apply the [database migrations](configuration.md#persistence) before starting
   new services. The development memory store cannot provide durable delivery.
2. Use [Configuration](configuration.md#notification-delivery) to enable `SYNAPSE_NOTIFICATIONS_ENABLED`
   on both `synapse-api` and `synapse-worker`. The feature defaults to off. Use
   the same PostgreSQL database and stable 32-byte `SYNAPSE_VAULT_MASTER_KEY`
   on both. A missing key prevents startup. Keep credentials out of logs.
3. Check the [queue consumer inventory](background-ownership.md#queue-consumers)
   for `notification.deliver` and the contact and personal job kinds. Choose
   an owner that matches the [deployment topology](topology-cutover.md).
4. After startup, check [the capability catalog](configuration.md#reading-the-enabled-set-back).
   `notifications.channel_types` lists the types you can configure. When
   `notifications` shows `enabled: true` and `readiness.state: unknown`, the
   API has no current observation of the delivery worker. [Check the worker](#check-the-worker)
   before relying on delivery. Follow [channel setup](notification-channels.md#add-or-change-a-channel)
   for an approved destination and check the result in delivery history.
   Check [metrics](#metrics) separately if enabled.

### Check the worker

- **Queue claims.** With notifications enabled, `all`, `control`,
  `integrations` and `notifications` register notification handlers. Each
  eligible replica can claim jobs independently of maintenance leadership.
  The dedicated `notifications` profile refuses to start with notifications
  disabled. The other three omit these handlers when disabled. `lifecycle`
  and `execution` do not claim notification jobs.
- **Maintenance.** Check the [singleton inventory](background-ownership.md#singletons-replica-loops-and-barriers)
  for `notification-source-poll`. The maintenance owner projects source facts
  and closes digest windows. With leader election enabled only the elected
  owner runs those tasks. Queue claims can continue during a leadership gap.
  Scheduled document delivery has a separate owner. A notifications-only
  worker cannot run document schedules.
- **Metrics.** The worker registers delivery metrics only when its notification
  runtime and metrics are both enabled. A general worker metrics listener or
  an inbox entry alone cannot establish that those metrics are available.

Synapse remembers each tenant's first activation. Earlier events are not replayed
automatically. Disabling the framework pauses processing and preserves retained
records and the activation cutoff.

## Delivery history

Filter by channel, event, state or creation time. Open the attempts for the
delivery and compare the last error code with the receiver's acknowledgement.
Avoid repeating a send while its outcome is uncertain.

| Observation | What to check next |
| --- | --- |
| A test returned `202` | It was queued. Look up the delivery ID and refresh history for its final state. |
| No delivery | Check the [rule](notification-channels.md#configure-routing), activation time, channel status, digest boundary and [engagement limit](notification-content.md#data-classes). Check source polling if the event is missing. |
| Pending or retrying | Check the next attempt time, [backlog metrics](#metrics) and worker claims. |
| Attempt still `started` after interruption | The receiver may already have accepted it. Reconcile with the receiver using the delivery ID before redriving. |
| Cancelled | Check for provider disablement, a channel pause, changed scope or an event that no longer applies. Resuming does not replay cancellations. |
| Dead letter | Fix the cause. An administrator can [redrive an eligible delivery](#redrive-a-dead-lettered-delivery) after checking for duplicates. |

## Retry and cutover behavior

Network errors, HTTP 408/429/5xx, and SMTP 4xx responses retry with exponential
backoff and a one-hour cap. Other HTTP 4xx and SMTP 5xx responses are terminal.
Each attempt is recorded without response bodies or secret-bearing error strings.

The queue allows at most eight attempts, starting at ten seconds with deterministic
±10% jitter. Valid `Retry-After` values are capped at one hour. Throttling reschedules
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

### Redrive a dead-lettered delivery

In **Settings → Alerting → Delivery history**, only a tenant administrator
can select **Redrive** for an eligible dead-lettered delivery. The console
requires an allowed channel type and `notifications` with `readiness.state: available`.
Without a delivery worker observation, **Redrive** stays disabled.

The API requires `administer` permission. Send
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
their sealed channel version. An email delivery is eligible only while its
original recipient remains configured. Redrive never retargets an event or
recipient and does not resume a channel. A channel rename or resume does not by
itself invalidate the original destination binding. Retry is still at least
once. If a receiver accepted the earlier request before its acknowledgement was
lost, redrive can send a duplicate. The confirmation asks for an operator reason
and states this risk.

Redrive clears the delivery's current template pin. It preserves the references
on earlier attempts. For ordinary templated messages the new cycle resolves
the applicable template again. Compare `template_ref` in the
[attempts](notification-content.md#how-a-message-renders). Template tests
retain their immutable test snapshot.

## Channel health and automatic pause

The worker counts consecutive permanent failures for each active channel.
The [pause threshold](configuration.md) defaults to five. On automatic pause,
enabled tenant administrators get one mandatory in-app notice each.

| Attempt result | Effect on the count |
| --- | --- |
| Delivered | Resets it to zero |
| Final failure the channel owns: `destination_blocked`, `smtp_destination_blocked`, `channel_config_invalid`, `smtp_recipient_invalid`, HTTP 4xx other than 408 and 429 (`http_4xx`), SMTP 5xx (`smtp_5xx`) other than the RFC 4954 AUTH replies 530, 534, 535 and 538, which describe the shared relay credential | Adds one |
| Retryable failure: network errors, HTTP 408, 429 and 5xx, SMTP 4xx, including the eighth one that exhausts a delivery | No change |
| Final failure the operator owns: `smtp_not_configured`, `smtp_sender_invalid`, `smtp_tls_required`, `smtp_auth_unavailable`, `channel_secret_unavailable`, and internal codes such as `encode_failed` | None |

Failures only count while the channel is active. The attempt result, the count and
a pause commit in one transaction, so a crash cannot record a failure without
counting it or pause twice. `0` disables pausing but the count is still kept and shown.

A pause has the following effects.

- Pending and retrying deliveries that have not started are **cancelled** with
  `last_error: channel_paused`, the same way disabling a channel cancels them.
  Resuming does not release old alerts. An attempt already in flight finishes.
  A late success does not resume the channel.
- New events do not create deliveries for the channel, and a channel test returns
  `409 Conflict`.
- A `paused` row is appended to the channel's health history with the delivery and
  attempt that tripped it, and the worker writes a `notification.channel.paused`
  audit entry with actor `system`.
- Enabled tenant administrators get a mandatory in-app notice
  ([`notification.channel_paused`](schemas/events/README.md)), once per pause. It
  names the channel, its type, the failure count and the last failure code. It never
  contains the destination URL, a recipient, a response body or error text. Users can
  opt in to an email copy in their inbox preferences. A rule cannot target the
  notice and the worker never sends it to a shared channel.

Resume the repaired channel in **Settings → Alerting → Channels** using
**Resume**, or call `POST /api/v1/notifications/channels/{id}/resume` with
the current `revision`. Both administrator roles have `manage_integrations`.
Resuming clears the pause and count, increments the revision, adds a `resumed`
history row and records `notification.channel.resumed` in the audit log.
A persistent failure can pause the channel again.

Editing a paused channel does not resume it. A pause leaves the configuration
revision unchanged. Replacing the URL or secret clears the failure count of
an active channel.

`GET /api/v1/notifications/channels/{id}` returns `health` with `state`
(`active` or `paused`), `paused_at`, `paused_reason`
(`consecutive_permanent_failures`), `consecutive_failures`, `last_failure_code`
and `last_failure_at`. `GET /api/v1/notifications/channels/{id}/health-events`
returns the append-only pause and resume history, newest first.

## Disable a channel type deployment-wide

Use `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED` in [Configuration](configuration.md)
to stop a type for every tenant. Apply the same list to the API and worker
and restart both. An unknown type prevents startup.

- `GET /api/v1/capabilities` leaves it out of `notifications.channel_types`, so
  **Settings → Alerting → Channels** no longer offers it for a new channel.
- Creating or testing a channel of that type answers `400` with a message naming
  the type and the variable. An existing channel of that type cannot be switched
  on or pointed at a new destination. It can still be renamed, switched off or
  deleted. The console marks it **Disabled by operator** and disables the
  **Test** and **Enable** buttons.
- The worker cancels each queued delivery for it with `provider_disabled` before
  any connection is made. The cancellation is not a failure. It is not retried,
  does not dead-letter, and is never counted against the channel's own health,
  because the operator, not the channel, caused it.

Existing channels and their sealed configuration are kept. Removing the type
from the variable and restarting restores them. Deliveries cancelled in the
meantime are not replayed. Personal inbox email and contact verification
email use the operator relay directly even when tenant email channels are disabled.

Disabling `slack_bot` can also make personal Slack workspaces unavailable.
For a downgrade, [drain or preserve personal jobs first](#rolling-out-personal-slack-and-teams-delivery).

## Metrics

When API metrics are enabled, `synapse_notification_jobs{state="queued|claimed|failed|done"}`
exposes aggregate backlog and terminal jobs without tenant or destination labels.
`synapse_notification_queue_scrape_error` indicates unavailable statistics.

Use the [observability settings and metric names](configuration.md#observability)
to enable `SYNAPSE_METRICS_ENABLED`. On a worker that runs the notification
handlers, including `integrations`, inspect its own `/metrics` for
`synapse_notification_worker_` series. There is no leadership requirement for
exporting these series. An eligible worker with metrics off can still deliver.
An ineligible profile may expose general metrics without delivery series.

Keep this unauthenticated listener on loopback or a private scrape network.
Choose a port distinct from the API when colocated. For `inClusterBroker` Helm
installations, enable `worker.metrics.enabled` and notifications via `extraEnv`,
then scrape the worker-only ClusterIP service from `worker.metrics.monitoringNamespace`.
The chart creates a matching ingress NetworkPolicy.

- Compare `sent_total` and `failed_total` for committed attempts, including
  retries. `dead_lettered_total` counts terminal transitions separately.
  `delivery_duration_seconds` excludes time waiting in the queue.
- Check `oldest_pending_age_seconds` for pending and retrying deliveries
  across tenants. Zero means the family is empty. On a read failure the age
  gauges disappear and `pending_scrape_error` becomes 1. Check the source
  backlog separately.
- Inspect `template_fallback_total` for committed attempts that used built-in
  fallback content. A default filtered webhook does not render that content.

Only `channel_type` and `provider` label per-channel metrics. The worker uses
`webhook/generic`, `email/smtp`, `slack/slack`, `slack_bot/slack` and matching
type and provider names for Teams, Telegram, Google Chat and Discord. Other
types share `other/other`. No recipient, tenant, destination, credential or
error value is a label. Counters reset on worker restart.

## Source coverage and deduplication

Open **Settings → Alerting → Quarantine**. The list shows a source identity,
event type and fixed reason code. The API omits captured payloads.
A legacy source that fails validation is quarantined as `invalid_event` or
`event_data_too_large`. Later healthy sources can proceed. A quarantined
source is not retried automatically. For identity records see
[identity capture rollout](#identity-capture-rollout).

The following sources illustrate how repeated writes map to a single event.
See the [event schemas](schemas/events/README.md) for the full catalog and
[lifecycle events](notification-lifecycle-events.md) for newer producers.

| Event | Persistence boundary and stable source identity |
| --- | --- |
| Vulnerability action | Existing risk notification outbox ID. Severity comes from the transition's immutable after-assessment. Requires the existing vulnerability notifications flag and dry-run disabled. Only a qualifying risk action emits this event. |
| Scan completed | Successful persisted `scan_jobs` ID, including synchronous and asynchronous SCA scans with the job store configured. Failed/cancelled jobs and standalone CLI scans without persistence do not emit. |
| Quality gate failed | Finalized project analysis ID with `gate.Passed=false`. An engagement scan without a project analysis does not emit a gate event. |
| SLA approaching deadline | Current assessment ID, deadline and configured lead time. Only open/mitigating lifecycles with a future deadline and a non-exception tier qualify. Each lead time is delivered once. |
| Fleet agent offline | Agent ID and its last successful heartbeat timestamp. The freshness policy is `SYNAPSE_FLEET_STALE_AFTER`. Polling is once per minute. Never-seen agents and agents already offline at initial activation do not page. A new heartbeat starts a new episode. |
| Incident created | Persisted correlated incident ID. Further detections attached to that incident do not create another notification. |

Scan, gate and incident records are captured in the same PostgreSQL transaction as
their authoritative write. The worker routes each captured record, creates deliveries
and durable jobs, and marks the record processed in one transaction. Risk outbox
handoff uses the same atomic boundary. Multiple matching rules collapse to one
delivery per channel (per recipient for email), with matched rule revisions retained.
No-match events are recorded and are not replayed when a rule is added later.

Finding and run events keep the committed source facts, including presentation names
and validated user identities, in a transactional outbox. Editing a finding or renaming
an engagement later does not rewrite an older notification. Bulk imports do not emit a
separate `finding.created` notification for every imported item. `finding.status_changed`
captures explicit changes through the findings service. Bulk VEX application updates
finding statuses directly and does not emit a separate status notification per item.
Terminal run replay keeps the first outcome. Failed runs use stable error codes
and omit raw tool errors.
See the [event capture design](https://github.com/KKloudTarus/synapse-ce/blob/4c851d90902a7db8925351d1f579b70064258fa3/docs/architecture/notification-events.md)
for transaction boundaries and recovery.

SLA and fleet relevance is checked again immediately before sending. Resolving an
SLA, changing its assessment/deadline, entering an exception, passing the deadline,
or receiving a new heartbeat cancels the old pending reminder.

### Recovering snapshot sources

A source-projector failure logs `notification source poll failed` with its error and
leaves the source pending for the next worker tick. Delivery-age telemetry covers
already projected jobs. Inspect the source backlog separately. With the normal
application database role, run the following in a transaction for the affected
tenant, replacing the tenant ID with the authoritative identity.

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
the pending count falls and that each expected event and delivery appears once.

## Personal delivery checks

For a missing [personal notification](notification-personal.md), check that the
person received an inbox entry, left in-app delivery enabled and verified the
contact. For email, check the operator SMTP host and sender on the API and
worker. The tenant relay serves tenant channels. Verification messages are
security messages and do not depend on inbox preferences.

### Slack

Use an enabled and unpaused [Slack app channel](notification-channels.md#slack-app-channels-bot-token)
in the same workspace. Synapse chooses one by channel name. Add `users:read`
for `users.info` and `im:write` for `conversations.open`, reinstall the app
and turn on **App Home → Messages Tab**. The bot sends the inbox title and
escaped summary via `chat.postMessage`. A configured public URL adds a console
link. The worker honors Slack's `Retry-After`.

Check the worker job for `slack_missing_scope`, `slack_messages_tab_disabled`
or `slack_workspace_unavailable` if a queued verification code never appears.

### Teams

Configure the [Teams bot settings](configuration.md) on the API and worker.
Register an Azure Bot with endpoint `https://<synapse>/api/v1/teams/messages`
and publish a Teams app with personal scope. Only one-to-one chats receive
[link codes](notification-personal.md#microsoft-teams-personal-delivery).

The endpoint verifies the Bot Framework token signature, issuer, audience and
service URL. It accepts only Teams Bot Connector hosts. Link codes are stored
as keyed digests with a sealed conversation reference. Claiming one creates a
verified Teams contact with the person's Microsoft Entra object ID and reseals
the conversation for the tenant and contact. The bot posts Adaptive Cards
using a Bot Connector token. If the conversation is gone
(`teams_conversation_gone`), have the person link it again.

## Secret rotation and retention

Use channel editing to rotate destinations and signing keys. Keep the previous
receiver key valid until its pending deliveries have completed. Channel deletion is
soft deletion. Immutable event, attempt and encrypted version history remains.
The service has no automatic retention purge for this history. Monitor database size and retain
the vault master key with database backups. Replacing the master key directly
makes existing ciphertext unreadable. Master-key rotation requires an
operator-controlled offline decrypt/re-encrypt migration of every retained
channel version using the same tenant/channel/version associated data.

## Channel rollout

Before rollout, rehearse index builds on representative event, delivery and
contact counts and set an appropriate DDL lock budget. The subject-thread,
email, channel-family and provider-request migrations (`0231` through `0234`)
include ordinary indexes inside Goose transactions. They may block writers
while the indexes build. Keep outbound notifications paused during deployment.
Apply the coordinated migrations, upgrade every notification worker, then upgrade
the API/UI and enable the providers. Older workers cannot decode the new channel
types and do not enforce the new send-time recipient policy. Workers predating
pending JSM request persistence also ignore stored request IDs and can repeat a
POST instead of resuming its status GET. Keep JSM disabled across the entire pool
until all workers support the new persistence contract. Drain pending JSM requests
before downgrading workers. Preserve their request IDs and schema during rollback.

For pager lifecycle rollout, stop both producers and notification workers before
applying migrations `0267–0269`, then upgrade both before resuming. Producer code
assigns episodes, so a mixed deployment with old producers is unsupported. The
source and attempt guards reject old workers processing classified records.
Preserve episode tombstones, pending operations, pinned credentials and terminal
events during recovery. They cannot expire while old source events can replay.
The pager transport and gate migrations intentionally require forward recovery
instead of a Down migration that would erase unresolved external operations.

For an immediate rollback, keep the current binaries and disable the affected
providers. If reverting binaries, quiesce deliveries and coordinate both API and
workers. Remove new provider names from the disabled-provider variable before
starting older binaries, which reject unknown names. Preserve the additive schema
and sealed settings. Running the email migration's Down deletes relay/domain
state and is not the routine rollback procedure.

### Rolling out personal Slack and Teams delivery

Migrations `0228` and `0229` cover Slack app channels and personal delivery.
When crossing this version boundary, apply migrations first. Upgrade every
notification worker before the API. Configure Teams on workers before registering
the bot endpoint on the API. During the transition, keep `slack_bot` disabled on
the API. Workers predating the Slack app driver reject an unknown provider name
at startup. Older workers can consume a Slack verification job without sending
the code. Request a new code after the upgrade.

Before rolling back, stop workers that can claim `personal.slack` or
`personal.teams`, downgrade the API, then start older workers. Those personal
jobs stay queued until a capable worker returns. Keep migration `0229` applied.
Its Down step deletes contacts and preferences. Workers predating `slack_bot`
dead-letter shared channel deliveries as `unsupported_channel`. An administrator
can [check redrive eligibility](#redrive-a-dead-lettered-delivery) after upgrading.

Do not switch `slack_bot` off or unset `SYNAPSE_TEAMS_BOT_*` on workers of the current release while they
run. Such a worker still claims personal jobs, and a claimed job then ends for good with
`slack_workspace_unavailable` or `teams_not_configured` instead of waiting. To see what is waiting, inspect the job counts.

```sql
SELECT kind, status, count(*) FROM jobs
WHERE kind IN ('personal.slack', 'personal.teams') GROUP BY kind, status;
```

### Digests and explicit recipients

Membership is recorded atomically when the rule matches. Source timestamps cannot place a
late event into a window already sent. The maintenance worker closes windows under the
tenant scheduler lock. Each durable chunk contains at most 200 members and publishes one
synthetic `notification.digest` through the targeted channel path. Overflow continues in
another chunk of the same window. The source identity includes tenant, rule, channel,
cadence, window and chunk. Replay or failover reuses the same event and delivery.

Critical events and mandatory notices bypass batching. Personal inbox/email/Slack/Teams
routing stays immediate. Every member is filtered at the lower of the destination and its
own engagement policy. `none` members are dropped and excluded from counts. An empty window
creates no delivery. The rendered list shows up to fifty bounded rows and an omitted count.
Membership retains the original events. State-sensitive members keep the same send-time
relevance checks as immediate delivery. Recovered fleet agents, superseded SLA reminders
and other expired alerts are removed before count, severity, links or payload are built.
Historical event types without a relevance guard remain included. Source read errors trigger a retry before any content leaves Synapse. Current policies are loaded for every send/retry
and checked again under the engagement locks at admission, so a queued digest follows a
later class reduction or suppression. Channel disable, pause and destination/secret
replacement cancel pending digest chunks with ordinary delivery backlog. Inactive channels
admit no new members. Valid events after resume start a fresh chunk, including within the
same UTC window. Missing or disabled rules suppress pending chunks. A cadence change also
suppresses pending chunks of the old cadence. It does not move them to the new cadence.
Removing a channel from a rule stops new membership for that channel, while membership
already captured for it remains eligible under the current channel and engagement policies.
Deleting a rule keeps already published digest authority readable.

Apply migration `0239` before upgrading all notification workers and then the API. Keep it
applied for rollback. Stop current workers and stop new digest/test producers before any
downgrade, and drain or retain pending digest and template-test work for re-upgrade. Older
workers do not understand these aggregates or immutable test snapshots. Do not downgrade
while they can claim those jobs. After the first immutable template-test snapshot is stored,
draining jobs cannot make schema downgrade safe. Retain migration `0239` for an application
rollback or apply a forward fix. Do not delete immutable notification history to force Down.

Apply migration `0240`, then upgrade every API/source publisher and worker before enabling
multi-event rules. Scheduled lead discovery and channel matching both use the complete
selection. An older publisher encountering an enabled matching multi-event rule is refused
before event insertion. The source transaction can retry after upgrade instead of silently
losing the secondary subscription. The capability marker is transaction-local and does
not grant authorization. For an application rollback that preserves queued windows, stop
source and materialization workers before disabling multi-event rules, and retain the schema,
history and pending work for a forward fix. Keep older workers stopped while they could
claim digest/test aggregates. If a current materializer runs while a rule is disabled, it
finalizes pending windows as suppressed. Re-enabling the rule does not replay those windows.
Schema Down refuses retained multi-event selections, including disabled ones. Intentionally
retire those selections before considering a schema downgrade.

### Rolling out redrive

Deploy the cycle-aware `synapse-worker` release to every worker before deploying
the API release that exposes redrive. Wait until all older workers have stopped
and their in-flight jobs have drained before administrators use the action. The
new worker records the queue claim fence when it dead-letters a delivery, and
reconciliation uses that fence to avoid applying an old failure to a later
redrive cycle. An older worker callback has no cycle fence and can otherwise
mark a redriven delivery dead-lettered again. If rolling back, first stop
redrives and drain all redriven jobs and callbacks, or restore a worker release
that understands the cycle fence. Do not run an older worker against active
redrive cycles.

### Webhook rollout

Update receivers to handle the [filtered envelope](notification-content.md#webhook-contract)
before deploying new workers. Review access to finding titles on `detail`
webhooks. Lower the class or disable the channel if needed.

The database admits every webhook delivery attempt only after the current worker
transaction has rechecked the channel, engagement, data-class, and raw-event policy.
An older sender cannot create a new attempt and fails before any outbound request.
The guard cannot recall a request admitted before its migration. Drain claimed
webhook work before applying the guard migration or replacing workers. Pause or disable webhook channels,
let started attempts finish, then wait for pending and retrying webhook deliveries
to reach zero. The guard migration cannot be rolled back while an enabled webhook
channel, a started webhook attempt, or pending webhook delivery remains. Schedule
rollback in a maintenance window, run it at `READ COMMITTED` isolation, and pause
notification configuration and admission mutations through rollback and older-worker
replacement. The migration takes transaction-lifetime write fences on notification
tenants, channels, deliveries, and attempts, with a five-second lock timeout. An
unsupported isolation level, lock timeout, or drain check failure leaves the guard
and migration version in place.

A crashed sender can leave a historical `started` attempt with an indeterminate
outcome, even after a reclaimed delivery succeeds. That attempt cannot finish under
its stale lease. If such history blocks rollback, retain migration 0226 and use a
forward fix. Do not rewrite attempt history or remove the guard manually. Keep the
notification fleet paused until the operator has confirmed that no sender owns
an admitted request before any worker replacement.

## Identity capture rollout

Migrations install `legacy` mode. Runtime database roles can read the capture
policy. Changes require the migration credential.

Before applying the scan snapshot migration, rehearse it against representative
`scan_jobs` history in staging. Its transaction holds an `ACCESS EXCLUSIVE` table
lock through the ordinary predecessor index build, so reads and writes can pause
for the entire build. Schedule a maintenance window, pause scan admission and drain
active scan writers before running `synapse-migrate`. Keep the migration within its
two-minute deadline. If the rehearsal exceeds that budget, plan an online index
migration before releasing this build.

If migration fails or times out, keep traffic paused while confirming that its
transaction has ended and checking the Goose version, snapshot column and index.
The snapshot migration is transactional. Its failed changes roll back while earlier
completed migrations remain applied. Retry only after resolving the blocking session
or capacity problem. Start the new services only after the migration command succeeds.

1. Run `synapse-migrate`, then deploy this API and worker release. Confirm every
   notification worker has the capable projector.
2. Run `synapse-migrate --notification-capture-mode identity`. The command waits
   for in-flight captures before switching and reports pending identity records.
   It refuses a mode change when identity records are pending, without committing
   the new mode. Use `--allow-pending` only for an intentional staged cutover where
   capable workers remain running to drain them.
3. Verify new scan, quality-gate, and incident records have `capture_version=2`
   and empty `data`, while projected events have scrubbed contexts. Monitor
   projection errors, pending records, and delivery attempts.

An older worker cannot publish or mark identity records processed or quarantined.
SQLSTATE `55000` leaves the record pending. The capable projector sets a
transaction-local marker after source hydration. This guard prevents silent
consumption. The operator still checks the deployed worker fleet.

An identity source with a known capture type whose authoritative source row was
deleted is quarantined as `source_missing`, so later healthy records continue to
project. A missing projector, unknown capture type, SQL failure, or malformed source
facts stays pending and rolls back that tenant's projection transaction. Inspect
`notification source poll failed` logs and pending identity records, then restore the
source facts or deploy a capable projector. Do not mark the source processed manually.
Legacy capture retains its existing invalid-source quarantine path.

The mode command holds the capture barrier while counting pending records per
tenant and shares the migration command's two-minute deadline. A timeout rolls
the switch back. Measure this pause with the deployment's tenant count and database
latency in staging before cutover. Capture resumes when the command commits.

To roll back, run `synapse-migrate --notification-capture-mode legacy`, keep a
capable worker running until the reported pending identity count reaches zero,
then replace workers. The command refuses the switch while records are pending.
`--allow-pending` is an explicit exception for a controlled drain and does not make
an older worker safe. Switching mode preserves captured records and event history.
Before replacing notification workers with a release that predates the filtered
webhook contract, disable webhook channels. That older sender uses the raw event
envelope and does not enforce the new `raw_event` opt-in. Keep a capable notification
worker when class-filtered webhook disclosure is required.
The capture migration refuses downgrade while identity mode or pending identity
records remain. Keep the scan snapshot columns while stored snapshots exist.

## Removed legacy incident webhook

`SYNAPSE_ALERT_WEBHOOK_URL` was removed in **0.6.0**. It was a single
deployment-wide, best-effort webhook that the API called in-process when
correlation opened an incident. Tenant `incident.created` rules replace it. They
are durable, retried, per tenant, and recorded in delivery history.
`POST /api/v1/alerts/test` and the `legacy_alert_webhook` capability entry are
gone with it.

`synapse-api` and `synapse-worker` refuse to start while
`SYNAPSE_ALERT_WEBHOOK_URL` is still set. The error names the replacement and
never prints the URL, which can embed a credential. The webhook's companion
settings (signing secret, private-network and unsigned opt-ins, severity floor)
are no longer read.

Before upgrading, configure the replacement channel if the installed version
supports it. When [the test prerequisites](notification-channels.md#add-or-change-a-channel)
are met, send a test and check its outcome in **Delivery history**.
Create an `incident.created` [routing rule](notification-channels.md#configure-routing)
with the former severity floor. Unset the legacy alert variables on the API
and worker before restarting. If upgrading from a version without tenant rules,
complete channel and rule setup after starting the upgraded services.
