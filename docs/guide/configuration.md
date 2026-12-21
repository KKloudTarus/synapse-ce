# Configuration

[Documentation home](README.md) · Previous: [Features](features.md) · Next: [CLI](cli.md)

Synapse reads its configuration from the process environment. It does not auto-load a file.
Pass settings with `docker run --env-file`, Compose `env_file`, a strict dotenv loader, or your
process manager. Do not shell-source an untrusted dotenv file: shell syntax in that file would execute.
A fully documented template lives in [`.env.example`](https://github.com/KKloudTarus/synapse-ce/blob/main/.env.example).
For tenant relay, provider, threading, and notification test-operation guidance, see
[Notification channels](notification-channels.md).

Conventions: an empty value means unset, so the built-in default applies. Booleans accept
`1/0/true/false`. Durations use Go syntax such as `30s`, `10m`, `1h`. Sizes are byte counts.
Surrounding whitespace is ignored.

Every binary that reads its settings through the shared configuration loader (`config.Load`) checks
the syntax of those boolean, duration and integer settings at startup, before any other startup check.
A value that does not parse, such as `2d` for a duration or `yes` for a boolean, stops the process with
an error that names each such variable and the syntax it accepts. The error never repeats the value.
Earlier releases ignored such a value and ran on the default. Range checks, such as a minimum interval,
stay with the setting that needs them. A few agent settings are read outside that loader and keep the
old behaviour: for example `synapse-cluster-agent` still uses its default for a malformed
`SYNAPSE_CLUSTER_RESYNC`.

## Reading the enabled set back

`GET /api/v1/capabilities` reports, for every optional subsystem, a stable key, a human name,
whether this deployment enables it, and the `SYNAPSE_*` variable that controls it, if any.

```json
{"capabilities": [
  {"key": "fleet", "name": "Agent fleet transport", "enabled": false, "switch": "SYNAPSE_FLEET_ENABLED",
   "readiness": {"state": "unavailable", "source": "configuration",
                 "reason": "Switched off by configuration."}},
  {"key": "cspm", "name": "Cloud security posture management", "enabled": false,
   "switch": "SYNAPSE_CSPM_ENABLED", "requires": ["fleet_assets"],
   "readiness": {"state": "unavailable", "source": "configuration",
                 "reason": "Switched off, or a capability it requires is off."}}
]}
```

Any authenticated role can read the catalog. It names environment variables without exposing
their values. `enabled` reflects the effective configuration. If a dependency listed in `requires`
is off, the subsystem reports `enabled: false` even when its own switch is on.

Check `readiness` before enabling an action. A subsystem can report `enabled: true` even when
the API could not register its routes, as in this example.

```json
{"key": "dast", "name": "Governed DAST", "enabled": true,
 "switch": "SYNAPSE_SANDBOX_ENABLED", "requires": ["sandbox", "judgments"],
 "readiness": {"state": "unavailable", "source": "this_process",
   "reason": "DAST routes are not wired: this process has neither enforced sandbox egress nor a durable verifier.",
   "observed_at": "2026-12-15T12:02:48Z", "observed_age_seconds": 3}}
```

| `state` | Meaning |
| --- | --- |
| `available` | The API has a current observation that the subsystem is ready (`source: this_process`). |
| `unavailable` | Switched off, missing a required capability, or observed not wired. |
| `unknown` | Switched on, but the API has no current observation of a required worker, helper or provider. |

`unknown` covers `sandbox`, `dast` and `cspm` when their work runs on `synapse-worker` (in
`SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only` the API constructs no sandbox, and the durable DAST verifier
probes from the worker). It also covers `agent`, `ai_triage` and `taint` when the API cannot observe
the model provider or sandboxed helper.

On PostgreSQL, enabled `notifications`, `ticketing` and `docpublish` depend on `synapse-worker`.
Without a worker observation they report `unknown` with source `none` and omit both `observed_at`
and `observed_age_seconds`. A disabled capability reports `unavailable` with source `configuration`.
Treat only `available` as ready. The fixed `reason` never contains a host path or worker identity.

Some entries carry more than a switch:

- `notifications.channel_types` lists, in `values`, the channel types this build can deliver to
  (`webhook`, `slack`, `email`, `teams`, `telegram`, `google_chat`, `discord`, `slack_bot`), read from the
  notification driver registry, minus any type named in
  `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED`. The console offers only these types when creating a
  channel. When the operator disables every type, `values` is omitted and no channel can be created.
- `ticketing` follows `SYNAPSE_TICKETING_ENABLED` (default `true`), exposing manual ticket
  links and governed Jira creation. Automatic creation remains an administrator opt-in
  per mapping, with a minimum confirmed-finding severity; enabling the deployment
  capability alone never enables auto-push. Automatic policies also require PostgreSQL
  and `SYNAPSE_NOTIFICATIONS_ENABLED=true` for their durable finding event source. See [Jira ticketing](jira-ticketing.md).
- `docpublish` has no dedicated switch. Its `switch` field is empty and `enabled` reflects
  whether the API has PostgreSQL persistence.
  Scheduled PDF delivery additionally requires notifications and a full
  `synapse-worker`; see [Governed document publishing](document-publishing.md).

Native ticket destinations (`github-issues`, `gitlab-issues`, `azure-boards`,
`servicenow`, `linear`) use the same ticketing worker and durable intent controls.
Configure destinations through tenant integrations; no provider-wide token environment
variables are added. GitHub/GitLab reuse the tenant/host SCM connector credential.
The other ticket tokens, and the Drive and Microsoft document tokens, use the existing
sealed integration credential store. API and worker must share the stable vault key.
ServiceNow preflight needs its own user ID through the standard `sys_user` Table API,
in addition to create/read access on the configured ticket table. Scope the credential
to its own user row with server-side ACLs; a filtered request alone does not restrict
directory access. See [ServiceNow credential provisioning](integrations.md#ticket-provider-connections).
SharePoint/OneDrive Business uses the trusted SharePoint site URL as its integration
endpoint and requires separate Graph and SharePoint audience tokens. Changing that
endpoint invalidates the old credential bundle. Provider hosts and document sharing
profiles are constrained by their adapters; a successful connection test cannot waive
publication access proof. See
[Native ticket destinations](ticketing-foundation.md#native-ticket-destinations) and
[document destination profiles](document-publishing.md).

Notion has no process-wide publishing switch. It is connection-only unless the
tenant integration configuration explicitly sets
`publication_profile=destination_managed_snapshot_v1`, alongside its configured
container page and sealed integration token. That profile creates manual snapshots
only; it is excluded from the document scheduler. Its workspace owner controls
effective sharing, including inherited, guest, and anonymous-link access. Synapse
cannot verify the effective ACL, and a missing Notion `public_url` does not prove a
page is private. See [Notion destination-managed snapshots](document-publishing.md#configure-notion-destination-managed-snapshots).

This catalog excerpt shows a PostgreSQL deployment where the API can list channel types
but has no observation of the workers that carry out delivery, ticketing and publishing.

```json
{"capabilities": [
  {"key": "notifications.channel_types", "name": "Notification channel types", "enabled": true,
   "switch": "SYNAPSE_NOTIFICATIONS_ENABLED", "requires": ["notifications"],
   "values": ["webhook", "slack", "email", "teams", "telegram", "google_chat", "discord", "slack_bot"],
   "readiness": {"state": "available", "source": "this_process",
                 "reason": "Wired in this API process at startup.",
                 "observed_at": "2026-12-15T12:02:48Z", "observed_age_seconds": 3}},
  {"key": "notifications", "name": "Tenant notifications", "enabled": true,
   "switch": "SYNAPSE_NOTIFICATIONS_ENABLED",
   "readiness": {"state": "unknown", "source": "none",
                 "reason": "Work runs on synapse-worker; this server records no worker readiness."}},
  {"key": "ticketing", "name": "Ticketing", "enabled": true, "switch": "SYNAPSE_TICKETING_ENABLED",
   "readiness": {"state": "unknown", "source": "none",
                 "reason": "Work runs on synapse-worker; this server records no worker readiness."}},
  {"key": "docpublish", "name": "Documentation publishing", "enabled": true, "switch": "",
   "readiness": {"state": "unknown", "source": "none",
                 "reason": "Work runs on synapse-worker; this server records no worker readiness."}}
]}
```

In development with in-memory persistence, the API can report `ticketing` as available when
it starts the ticket runner in its own process. The observation includes a time and age.

```json
{"key": "ticketing", "name": "Ticketing", "enabled": true, "switch": "SYNAPSE_TICKETING_ENABLED",
 "readiness": {"state": "available", "source": "this_process",
               "reason": "The development ticket runner is wired in this API process.",
               "observed_at": "2026-12-15T12:02:48Z", "observed_age_seconds": 3}}
```

## Required

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_API_TOKEN` | (none) | Bootstrap-admin bearer token. The API exits if empty. Operational routes require it; liveness `GET /healthz` and readiness `GET /readyz` are intentionally public. Generate with `openssl rand -hex 32`. |
| `SYNAPSE_OIDC_ENABLED` | `false` | Enable the browser OIDC BFF. Requires the fixed HTTPS issuer, client credentials, callback URL, fixed frontend URL, and fixed tenant below. A subject signs in only through an approved exact `(issuer, subject)` link to an existing user; see the note after this table. |
| `SYNAPSE_OIDC_ISSUER` | (none) | Absolute HTTPS issuer used for pinned discovery and ID-token validation. It must have no query or fragment; an invalid value fails configuration validation at startup. Approved `(issuer, subject)` links must match it exactly. **Every address the issuer host resolves to must be globally reachable.** Discovery refuses a loopback, private, unique-local or cloud-metadata address with `OIDC destination address <ip> is not public`, and refuses the host outright if any one of its answers is such an address. There is no switch that relaxes this, so a provider published only on an internal network cannot be used. |
| `SYNAPSE_OIDC_CLIENT_ID`, `SYNAPSE_OIDC_CLIENT_SECRET`, `SYNAPSE_OIDC_REDIRECT_URL` | (none) | OAuth client settings. The callback must be the exact registered `https://<api-host>/api/auth/oidc/callback` URL. Never log the secret. |
| `SYNAPSE_OIDC_FRONTEND_URL` | (none) | Fixed absolute HTTPS dashboard URL for a successful callback redirect. Query strings, fragments, and credentials are rejected; request parameters never control this destination. |
| `SYNAPSE_PUBLIC_BASE_URL` | `SYNAPSE_OIDC_FRONTEND_URL` if set; otherwise unset | Trusted HTTPS console URL (optionally including the deployment path prefix) for outgoing deep links. Works without OIDC. HTTP, relative URLs, credentials, query strings, fragments, invalid ports, control and Unicode format characters (including percent-encoded characters in hostnames), and double-encoded path segments are rejected at API and worker startup. Never put tokens or secrets in this value. Set explicitly if no OIDC frontend URL exists. |
| `SYNAPSE_OIDC_TENANT_ID` | (none) | The one fixed Synapse tenant accepted by this BFF instance. |
| `SYNAPSE_OIDC_GROUP_ROLE_MAPPING` | (none) | Deprecated and ignored. Still accepted so existing deployments start, with a startup warning. Identity-provider groups never assign or change a Synapse role. |
| `SYNAPSE_OIDC_TRANSACTION_TTL`, `SYNAPSE_OIDC_SESSION_TTL` | `10m`, `8h` | Maximum authorization-transaction and sliding browser-session lifetimes. Independently, a session lineage is refused on every request once 12 hours have passed since sign-in. |

OIDC sign-in never creates a user. An administrator approves each subject with `POST /api/v1/users/{id}/oidc-links` and body `{"issuer": "...", "subject": "..."}`; `GET` on the same path lists a user's links. The issuer must equal the normalized `SYNAPSE_OIDC_ISSUER` exactly, the user must belong to `SYNAPSE_OIDC_TENANT_ID` and be enabled, and the bootstrap operator cannot be linked. The link and its audit record commit together. Links created by earlier releases keep working. A callback for an unlinked subject answers `403 access_denied`. The user's role is the one set in Synapse. Disabling a user revokes its browser sessions and API key permanently; after re-enabling, rotate the key and sign in again.

The console link builder routes to engagements, incidents, the Findings tab (`#finding-<id>`) and the Scan Runs tab (`#scan-<id>`). A Scan Runs link opens scan history, selects the identified scan and scrolls it into view after the history loads. If neither public URL nor OIDC frontend is configured, link generation is unavailable until an HTTPS base is supplied.

## Core and server

### Shared organization authentication

Existing bearer and fixed-tenant OIDC remain authoritative with the settings below disabled.
Shared authentication requires durable PostgreSQL persistence, the trusted HTTPS
`SYNAPSE_PUBLIC_BASE_URL`, and migrate-first rollout. The callback is
`/api/auth/enterprise/callback` on that base. Provider discovery is lazy and does not block startup.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_IDENTITY_CUTOVER_ENABLED` | `false` | Register shared identity flows and administration. Durable tenant declaration decides authority; disabling this flag after declaration fails closed. |
| `SYNAPSE_IDENTITY_CUTOVER_READ_TENANTS` | empty | Up to 100 explicit, unique tenant IDs. Wildcards are rejected. Required when enabled. |
| `SYNAPSE_IDENTITY_CUTOVER_MUTATION_TENANTS` | empty | Explicit subset of read tenants eligible for protocol, administration and session mutations. |
| `SYNAPSE_IDENTITY_LEGACY_BEARER_GRACE_DURATION` | `0s` | Deployment grace ceiling from `0s` through `24h`. Each organization must separately enable grace; required policy admits legacy bearer only before activation time plus this duration. |

Without a configured contact SMTP sender, new-person invitation acceptance stays closed.
Recovery uses the same direct sender and retains alert obligations independently of ordinary
notification rules and channel switches. See [cutover](identity-cutover.md) and
[recovery](identity-recovery.md) for the operator procedures.

Helm deployments can pass these nonsecret variables through the existing `extraEnv` list;
no chart value or schema change is required. Keep both allowlists empty with the flag disabled.
Changing the settings does not declare cutover or enable required SSO for an organization.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_HTTP_ADDR` | `:8080` | Listen address. |
| `SYNAPSE_ENV` | `development` | Non-prod values: development, dev, local, test, ci. Any other value is treated as production and enables the strict, fail-closed gates. |
| `SYNAPSE_LOG_LEVEL` | `info` | Log verbosity. |
| `SYNAPSE_SINGLE_TENANT` | `true` | Single-tenant mode. |
| `SYNAPSE_AUP_VERSION` | `1.0` | Acceptable Use Policy version the operator accepts on first run. |
| `SYNAPSE_AUP_FILE` | `data/aup-accepted.json` | File-backed path, in-memory mode only. A relative path resolves against the working directory; the container images run from the runtime user's home (`/home/synapse`, or `/home/nonroot` for the `api` target). |
| `SYNAPSE_AUDIT_FILE` | `data/audit.jsonl` | File-backed path, in-memory mode only. Resolves like `SYNAPSE_AUP_FILE`. |
| `SYNAPSE_MEASURE_CURSOR_SECRET` | Ephemeral in development; required in production | HMAC key for signing Measures pagination cursors; minimum 32 bytes |

## Inbound provider webhooks (WS10 / #1434)

Set `SYNAPSE_INBOUND_WEBHOOKS_ENABLED=true` to mount the **separate** `POST /api/v1/hooks/{public_id}` authentication plane. It is off by default and requires a PostgreSQL runtime role capable of enforcing RLS and a durable `SYNAPSE_VAULT_MASTER_KEY`. Startup fails rather than silently falling back to the default human tenant. Disable the switch to remove this route; sibling /hooks routes remain on human auth.

Provision each endpoint through a tenant-authorized integration lifecycle after its provider receiver is installed. The global `inbound_webhook_endpoints` routing table uses a 32–64-character cryptographically random base64url public ID, a required nonempty tenant ID, an owner integration ID, and a secret sealed with AES-256-GCM using AAD bound to tenant, public ID, integration and version. The exact-ID SECURITY DEFINER lookup exposes **only a tenant ID**; sealed keys and endpoint status are read separately under that tenant's FORCE-RLS transaction. An unscoped runtime SELECT sees no rows; direct runtime DML is revoked. Row-locked admission rechecks endpoint identity, owner status, version and previous-key expiry. The integration must remain enabled and unarchived. No public management API or automatic endpoint activation is supplied by this transport-plane PR.

Send at most 1 MiB of **raw** bytes. Provider-neutral endpoints use HMAC-SHA256 over those exact bytes in one `X-Synapse-Hook-Signature: sha256=<64 hex>` header. Never put a token, secret, tenant identifier or signature in the URL or query string. The current secret and the immediately previous version overlap for up to 24 hours; a revoked endpoint is rejected. The limit is 60 authenticated requests/minute by default per endpoint, bounded between 1 and 600, enforced transactionally across API replicas. Unknown endpoint, bad signature, expired/revoked key and disabled integration all return the same generic 401 response. A missing provider receiver returns 503 rather than falsely acknowledging a dropped event.

Jira uses this plane when ticketing and durable inbound webhooks are enabled. A
tenant administrator configures its signed endpoint in Settings → Jira or
`POST /api/v1/integrations/{integrationID}/jira/inbound-webhook`. Jira sends
`X-Hub-Signature` and `X-Atlassian-Webhook-Identifier`; its receipt retention and
previous-key overlap are two hours. Configuration verifies the integration
principal and current connection/credential revisions. Cloud and supported Data
Center 11.3+ are accepted; older or unknown DC versions fail closed. See
[Jira ticketing](jira-ticketing.md) for proposal-only behavior and attribution limits.

### GitLab push and merge-request hooks (#1452)

GitLab is registered as an **inbound-only** Integration provider. Create the `gitlab` integration with the forge HTTPS endpoint, enable it, and bind it to exactly one existing Git-source Project; it has no credential fields and no polling/discovery capabilities, so the integration scheduler never contacts GitLab. The WS10 opaque hook endpoint and its sealed signing/legacy secret remain operator-provisioned as described above; this feature does not turn the transport registry into a public secret-management API.

For an endpoint whose owner integration has provider `gitlab`, prefer a GitLab **signing token**. Store the complete `whsec_<base64>` token as the endpoint secret. Synapse requires exactly one `webhook-id`, `webhook-timestamp` and `webhook-signature` header, accepts any matching `v1,<base64-HMAC-SHA256>` member of the signature list, and rejects timestamps outside a ±5 minute window. The signed bytes are exactly `{webhook-id}.{webhook-timestamp}.{raw-body}`. If `webhook-signature` is absent, Synapse falls back to one legacy `X-Gitlab-Token` header and compares it in constant time. If a signature header is present but invalid, a valid legacy token does **not** downgrade authentication.

GitLab deliveries require one `X-Gitlab-Event`. Standard Webhooks deliveries use the signed `webhook-id` for replay identity; legacy deliveries require one valid UUID in `X-Gitlab-Event-UUID`. Both the message ID and SHA-256 of the authenticated raw body are deduplicated durably. Delivery receipt, audit, scan status and durable job enqueue commit in one transaction. Failed processing, request cancellation or connection loss rolls back the entire attempt so a provider retry can enqueue work. A conflicting event header and payload `object_kind` is rejected. Only push events and open/reopen/update merge requests start scans; closed/merged MRs, unsupported hook types and branch deletion pushes do not scan. Scan targeting accepts a conservative branch ref and a lowercase 40- or 64-character hex commit SHA. Repository URLs in the payload are ignored: the clone URL comes from the stored Project. One inbound integration binds one Git-source Project, enforced under a storage lock.

A fork merge request is detected only to tighten execution policy. Synapse keeps the webhook `source_branch` as the Project analysis ref shown in history, while acquisition first fetches the immutable SHA from the stored target Project origin, falling back to the server-owned `refs/merge-requests/:iid/head` ref (which GitLab exposes even for private forks) and verifies that the fetched HEAD equals the webhook `last_commit.id` before scanning. **SCM connector credentials are disabled entirely** for fork acquisition, package-manager/build-system resolution is disabled, and fork scans never trigger forge decoration writes. MR number and target branch are retained as server-authenticated analysis metadata for comparison and New Code baselines; trusted MRs may decorate the stored repository when the Project explicitly enables decoration. If the target origin cannot expose the pinned MR commit anonymously, the fork scan fails closed instead of receiving a potentially write-capable connector token. Branch deletion pushes are acknowledged without a scan.

Request logs and metrics contain no raw path IDs, credentials or tenant IDs.

## Observability

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_METRICS_ENABLED` | `false` | Expose Prometheus metrics on a SEPARATE listener (`SYNAPSE_METRICS_ADDR`). Off by default; the listener is never bearer-protected and is never itself instrumented. Every `synapse-worker` role opens its own listener with the role-labelled worker series; with notifications enabled it also exposes worker-owned delivery metrics. |
| `SYNAPSE_METRICS_ADDR` | `127.0.0.1:9090` | Metrics listener address. Loopback-only by default; widen it only onto a private scrape network, never a public interface. |
| `SYNAPSE_ACCESS_LOG_ENABLED` | `true` | Emit one structured `http access` log event per request (method, matched route, status, latency, request id, and (once authenticated) the resolved principal id). Never logs raw paths, query strings, headers, bodies, tenant ids, remote addresses, user agents, or secrets. |

Metric names and label cardinality:

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `synapse_http_requests_total` | counter | `method`, `route`, `status_class` | Total HTTP requests. `route` is the matched `net/http` `ServeMux` pattern (e.g. `GET /api/v1/engagements/{id}`), never the raw path, path *values* collapse into one bounded label. An unmatched request reports `route="unmatched"`. `status_class` is `2xx`/`3xx`/`4xx`/`5xx`. |
| `synapse_http_request_duration_seconds` | histogram | `method`, `route`, `status_class` | Request handling latency. |
| `synapse_job_queue_queued` | gauge | none | Aggregate queued durable jobs, across every tenant. Present only when the configured job queue supports aggregate stats (Postgres and in-memory both do). |
| `synapse_job_queue_in_flight` | gauge | none | Aggregate claimed/in-flight durable jobs, across every tenant. |
| `synapse_job_queue_oldest_active_age_seconds` | gauge | none | Age of the oldest still-queued-or-claimed job (`ports.JobStats.OldestActiveAt`), `0` when the queue is empty. |
| `synapse_job_queue_scrape_errors_total` | counter | none | Failed attempts to read aggregate durable job queue stats for a scrape. The three `synapse_job_queue_*` gauges above are omitted from that scrape (never a stale or bogus value) when this increments. |
| `synapse_notification_worker_sent_total` | counter | `channel_type`, `provider` | Committed successful notification delivery attempts, emitted by the worker only. |
| `synapse_notification_worker_failed_total` | counter | `channel_type`, `provider` | Committed unsuccessful attempts, including retryable ones. |
| `synapse_notification_worker_dead_lettered_total` | counter | `channel_type`, `provider` | Committed terminal delivery transitions observed by the worker. |
| `synapse_notification_worker_delivery_duration_seconds` | histogram | `channel_type`, `provider` | Attempt duration excluding durable queue wait. |
| `synapse_notification_worker_oldest_pending_age_seconds` | gauge | `channel_type`, `provider` | Oldest pending/retrying delivery across RLS-scoped tenants (0 if none). Omitted when any tenant read fails. |
| `synapse_notification_worker_pending_scrape_error` | gauge | none | 1 if aggregate backlog read failed, otherwise 0. |
| `synapse_notification_worker_template_fallback_total` | counter | `channel_type`, `provider` | Committed attempts that rendered built-in title/summary fallback content. |
| `synapse_sca_scan_duration_seconds` | histogram | `outcome` | Completed synchronous or asynchronous SCA execution duration. For an async scan, measured from worker execution start, not from `StartScan`/enqueue time. Queue failures, dead letters, stale sweeps, and blocked gates do not record a duration. |
| `synapse_sca_scan_outcomes_total` | counter | `outcome` | Terminal SCA outcomes: `success`, `failed`, or `blocked`. Queue failures, dead letters, and stale sweeps count as `failed` without a duration. `blocked` is recorded only for an execution-gate denial reached after a genuine scan attempt, never for a pre-gate validation failure. |
| `synapse_finding_lineage_operations_total` | counter | `outcome`, `method`, `reason` | Finding correlation and human-review outcomes. Every label is reduced to a fixed allowlist. |
| `synapse_finding_lineage_backfill_items_total` | counter | `outcome` | Backfill item outcomes: `observation_created`, `provisional_candidate_created`, `skipped`, or `unknown`. |
| `synapse_finding_lineage_backfill_runs_total` | counter | `state` | Backfill terminal states: `completed`, `cancelled`, `failed`, or `unknown`. |
| `synapse_assessment_comparison_operations_total` | counter | `status`, `mode`, `reason` | Comparison generation outcomes with allowlisted status, mode, and reason values. |
| `synapse_assessment_comparison_backlog` | gauge | `tenant_id`, `state` | Per-tenant queued, generating, failed, and dead-lettered Comparison backlog used by rollout gates. |
| `synapse_assessment_comparison_oldest_active_age_seconds` | gauge | `tenant_id` | Age of the oldest queued or generating Comparison for a tenant. |
| `synapse_assessment_comparison_generation_duration_seconds` | histogram | `tenant_id`, `mode`, `status`, `fingerprint_version`, `risk_model_version`, `item_count_band` | Worker generation latency; item counts are reduced to bounded bands. |
| `synapse_assessment_relationship_candidates_total` | counter | `outcome`, `confidence` | Historical relationship candidate generation outcomes. |
| `synapse_assessment_relationship_decisions_total` | counter | `action`, `outcome` | Relationship review decision outcomes. |
| `synapse_assessment_closure_reports_total` | counter | `outcome`, `reason` | Deterministic closure-report generation outcomes with bounded reasons. |

Only the explicitly documented Assessment Comparison rollout series carry `tenant_id`; access logs and every other metric omit tenant, engagement, target, raw path, and free-form error text. All non-tenant label values are fixed allowlists or bounded bands.

Worker role metrics (#1559 section 6). Every `synapse-worker` role opens the listener when
`SYNAPSE_METRICS_ENABLED=true`, before its database wait, and every series below carries a constant
`role` label: `control`, `execution`, `all`, `integrations`, `lifecycle` or `notifications`. `kind` is a
registered job kind (the union of the control and execution kind sets in
`internal/composition/workerroles`) or `other`; a queue row's kind never becomes a label by itself, and a
role exports kind series only for the kinds its handlers claim. Every other label is a closed set.

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `synapse_worker_claim_duration_seconds` | histogram | `role`, `outcome` | One queue claim call. `outcome` is `claimed`, `empty` or `error`; the `error` count is the claim failure rate. |
| `synapse_worker_jobs_claimed_total` | counter | `role`, `kind` | Jobs this process claimed. |
| `synapse_worker_runs_total` | counter | `role`, `kind`, `result` | Claimed jobs by outcome: `completed`, `retried` (released without an attempt), `failed` (requeued with backoff), `deadlettered`, `released` (drain deadline), `abandoned` (claim lost), `unsupported` (no handler), `cleanup_timeout`, `transition_failed` (the queue call after the run failed; the claim recovers by lease). |
| `synapse_worker_run_duration_seconds` | histogram | `role`, `kind` | Handler wall time, 0.1 s to 2 h buckets. |
| `synapse_worker_runs_in_flight` | gauge | `role`, `kind` | Runs whose handler is executing in this process. A run that outlives `SYNAPSE_WORKER_CLEANUP_TIMEOUT` stays counted, in phase `cleanup`, until the process exits. |
| `synapse_worker_runs_by_phase` | gauge | `role`, `phase` | In-flight runs by `running`, `draining` (claims stopped, within `SYNAPSE_WORKER_DRAIN_TIMEOUT`) and `cleanup` (cancelled, within `SYNAPSE_WORKER_CLEANUP_TIMEOUT`). |
| `synapse_worker_transition_errors_total` | counter | `role`, `kind`, `transition` | Publication and recovery calls that failed for a reason other than a lost claim: `heartbeat`, `complete`, `retry`, `fail`, `deadletter`, `release`, `deadletter_finalize` (the handler's `OnDeadLetter`). |
| `synapse_worker_ready` | gauge | `role` | 1 once composition and the launch gate ran (passed, or failed in report mode) and the claim loops started; 0 before, and from the moment claims stop, even if the loops start after it. |
| `synapse_worker_stopping` | gauge | `role` | 1 once SIGTERM or a stuck run stopped claims. |
| `synapse_worker_launch_gate_check` | gauge | `role`, `check`, `status` | 1 for each check's last status, 0 for the others. `check` is `units`, `broker`, `dependencies`, `sandbox` or `other`; `status` is `pass`, `fail`, `skip` or `other`. Only `execution` and `all` run the gate. An enforced failure exits the process, so this series shows a pass or a report-mode failure; an enforced failure is read from the journal and exit status 3. |
| `synapse_worker_singleton_leader` | gauge | `role` | 1 while this process holds its maintenance lease, as of the supervisor's last poll; 0 once it relinquishes the lease or stops. Always 0 on `execution` and with leader election off. |
| `synapse_worker_singleton_group_running` | gauge | `role` | 1 while this process runs its singleton group. |
| `synapse_worker_singleton_task_ends_total` | counter | `role`, `outcome` | Singleton tasks that ended while leading: `restarted`, `escalated` (the lease is relinquished) or `quarantined`. |

The SIEM and notification series register on the same worker registry and keep their own labels.
On an `execution` or `all` host, keep `SYNAPSE_METRICS_ADDR` on loopback and scrape through a local agent: a
sandboxed tool reaches the host's other addresses whenever its engagement scope covers them, so a
non-loopback listener is scrapeable by the tools the host runs. The worker logs a warning when such a role
listens beyond loopback.
Per-kind queue depth and oldest age are not exported by the worker: the aggregate
`synapse_job_queue_*` gauges come from the API listener, and a per-kind version would need one grouped
read per tenant per scrape on every worker replica. `synapse_worker_claim_duration_seconds` measures the
claim query, not queue wait. Counting each histogram bucket as a series, a role exports 34 series per
claimed kind plus one `other` set, and at most 72 fixed series; an `execution` worker with its 5 kinds
exports under 300.

Example Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: synapse-api
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

The metrics listener has no authentication of its own. Keep `SYNAPSE_METRICS_ADDR` on loopback or a private network reachable only by your scrape infrastructure; do not put it behind the same reverse-proxy path as the bearer-protected API, and do not widen it to a public interface. The API warns when a configured metrics listener is non-loopback. A co-located `synapse-worker` must use a different metrics port (for example `127.0.0.1:9091`); every worker role opens its listener when `SYNAPSE_METRICS_ENABLED=true`, so a worker that shares the API's environment file fails at start on the same port. Worker delivery metric labels are fixed to `webhook/generic`, `slack/slack`, `email/smtp`, `teams/teams`, `telegram/telegram`, `google_chat/google_chat`, `discord/discord`, `slack_bot/slack` or `other/other`, never tenant or destination data.

## Persistence

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_DB_DSN` | (in-memory) | Runtime PostgreSQL connection URL. Empty runs an in-memory dev store, so nothing is durable. |
| `SYNAPSE_DB_MIGRATION_DSN` | `SYNAPSE_DB_DSN` in development | Optional owner-level PostgreSQL DSN used only by `synapse-migrate`, separating migration authority from the least-privileged runtime DSN. In production it must use a database user distinct from the runtime DSN. The Helm chart gives it to the migration Job only; the API and the workers run without it. An API with live response execution and no owner DSN checks only that the runtime and halt-writer users differ, and `synapse-migrate` checks all three. |
| `SYNAPSE_DB_HALT_WRITER_DSN` | (none) | PostgreSQL DSN for the dedicated response halt-writer role. `synapse-api` opens this pool whenever `SYNAPSE_DB_DSN` is set and exits with `halt-writer database connect failed` when it cannot, because the kill switch (`POST /api/v1/redteam/halt`) writes response halt fences through it with live response execution on or off; the bundled Compose stacks and the kind smoke create a `synapse_halt` role for it. Its database user must differ from both migration and ordinary runtime users. Expose it only to the API and to `synapse-migrate`, which checks the three users apart and grants it only the fence, dispatch, and response-audit-intent privileges whenever it receives the DSN. The Helm migration Job always receives it. |
| `SYNAPSE_DB_AUTO_MIGRATE` | `true` in development | Long-running services apply embedded migrations only in development. Production requires `false`; run `synapse-migrate` first. Use backward-compatible, phased, migrate-first changes: the API accepts only an applied forward migration strictly above its embedded maximum and exposes a stale or divergent schema through `/readyz`; worker and MCP refuse startup until the schema is current because they have no readiness endpoint. |
| `SYNAPSE_DB_MAX_CONNS` | `32` | pgx pool maximum connections. |
| `SYNAPSE_DB_MIN_CONNS` | `0` | pgx pool minimum connections. |
| `SYNAPSE_DB_MAX_CONN_LIFETIME` | `1h` | Connection lifetime. |
| `SYNAPSE_DB_MAX_CONN_IDLE` | `30m` | Idle connection timeout. |

Notification capture defaults to legacy mode after migration. Once all notification
workers have capable projectors, use `synapse-migrate --notification-capture-mode identity`
with the migration credential. The command refuses to change mode while identity
records remain pending and leaves the existing mode intact; `--allow-pending` is an
explicit controlled-drain exception, not permission to deploy an older worker. For
rollback, switch to `legacy` and drain pending identity records before replacing
workers. Detail webhook channels now disclose finding titles, so review their receiver
access before the rollout. See [notification content and rollout](notification-content.md).
The mode is an operator command, not an API or runtime environment toggle.

## Shared artifact store (S3 or MinIO)

When S3/MinIO is configured, the same object store retains evidence artifacts and Engagement source
packages uploaded from the UI. Uploaded packages accept non-empty `.zip`, `.tar`, `.tar.gz`, and `.tgz`
files up to 512 MiB compressed. API and worker processes must use the same endpoint and bucket.
Without an endpoint, evidence uses the non-durable development store, but uploaded source uses a
persistent filesystem root. Durable source metadata also requires PostgreSQL; an in-memory database
is not a restart-safe deployment even when archive files are retained.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_BLOB_ENDPOINT` | (none) | Host and port without a scheme. Empty uses in-memory evidence storage and filesystem storage for uploaded Engagement source. |
| `SYNAPSE_BLOB_ACCESS_KEY` | (none) | Object-store access key; provide through the deployment's secret-management mechanism. |
| `SYNAPSE_BLOB_SECRET_KEY` | (none) | Object-store secret key; never commit it to configuration or logs. |
| `SYNAPSE_BLOB_BUCKET` | `synapse-evidence` | Shared bucket for evidence artifacts and uploaded Engagement source packages. |
| `SYNAPSE_BLOB_USE_SSL` | `false` | Set true for HTTPS endpoints; use TLS for production object-store traffic. |
| `SYNAPSE_ENGAGEMENT_SOURCE_DIR` | OS user configuration directory + `synapse/engagement-sources` | Durable operator-owned source archive root when the blob endpoint is empty. Must be an absolute, non-root real directory, not a symlink. API and workers must use the same persistent volume and root; keep it outside scanned repositories and temporary workspaces. |

The filesystem adapter creates private directories/files and refuses unsafe roots or invalid object
paths. Do not treat this root as a disposable cache. Separate containers or hosts do not share their
default user configuration directories: mount the same retained volume and configure the path in each
process, or use S3/MinIO. Back up PostgreSQL and source objects consistently. Changing an existing
filesystem root or bucket does not migrate retained objects. Source reuse verifies the actual bytes;
metadata or SHA-256 alone cannot restore a missing archive. See the
[uploaded-source lifecycle](assessment-lifecycle-operations.md#uploaded-source-lifecycle) for immutable
versions, Re-test choices, legacy limitations and migrations `0159`/`0160`.

## Restore verification (synapse-verify-restore)

`synapse-verify-restore` is a read-only recovery tool. It reuses `SYNAPSE_DB_DSN` and the evidence
blob-store settings above, and requires a database identity that reads past row-level security, a
`BYPASSRLS` role or a superuser. The database owner does not qualify, because `evidence` and
`audit_log` force their policies on it. Any other role fails closed rather than reporting an empty
restore as intact.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_RESTORE_VERIFY_TIMEOUT` | `2m` | Maximum duration for one restore-verification run before it fails. |
| `SYNAPSE_RESTORE_VERIFY_EXPECTED_STATE` | (none) | Path to an independently captured expected-state manifest (audit head, per-engagement evidence heads and counts, expected applied migration versions). Equivalent to `--expected-state`. Without it a run reports `completeness: incomplete_no_expected_state`, because an emptied database cannot be distinguished from an intact one. |

## Custody, signing, and anchoring (required in production)

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_VAULT_MASTER_KEY` | (ephemeral) | AES-256 credential-vault master key, 64 hex chars or base64 of 32 bytes. Empty uses an ephemeral dev key, so stored secrets do not survive a restart. Never logged. |
| `SYNAPSE_EVIDENCE_SIGNING_SEED` | (ephemeral) | ed25519 seed attesting evidence and audit chain heads. Never logged. |
| `SYNAPSE_TSA_URL` | (none) | RFC-3161 timestamp authority for external anchoring. Empty leaves the chain signed but not anchored, still tamper-evident. |

## Software composition analysis

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_SBOM_PRODUCER` | `ownsbom` | `ownsbom` (default; detection-independent owned parsers across 23 ecosystems with dep-graph edges, so no third-party scanner binary is required) or `syft` (the pinned Syft binary, an opt-in cross-check). Set `syft` to roll back. |
| `SYNAPSE_SYFT_BIN` | `syft` | Syft executable, resolved on PATH. |
| `SYNAPSE_GRYPE_BIN` | `grype` | Grype executable. Missing means detection degrades to the live source only. |
| `SYNAPSE_GRYPE_DB_DIR` | (online) | Pin Grype's vulnerability database to a pre-synced directory for offline, reproducible scans. |
| `SYNAPSE_DETECTION_SOURCES` | (owned default) | Comma list selecting and ordering the vulnerability detection sources from `grype`, `osv`, `advisory-store` (Synapse's own advisory corpus). Empty selects the owned-only default: `osv` unless offline, then `advisory-store` when `SYNAPSE_OWNED_ADVISORY` (the default), with Grype dropped to an opt-in cross-check. Dropping Grype does not silently lower OS-package recall: the OS-distro coverage guard marks a scan not-confident when an OS-package's distro is not covered by the owned store and Grype is absent. When set it is authoritative, so an operator restores Grype with `osv,grype,advisory-store`. Unknown names fail closed at startup. |
| `SYNAPSE_STRICT_SOURCES` | `false` | Fail closed on a detection-source error. Default degrades: a source that errors (a transient OSV.dev outage, an advisory-store read blip) is skipped with a warning and the remaining sources still run, matching how Grype self-degrades when its binary or database is absent. |
| `SYNAPSE_SCAN_TIMEOUT` | `10m` | Per-scan timeout. 0 disables. |
| `SYNAPSE_FINDING_MIN_SEVERITY` | `info` | Lowest severity promoted to a finding: critical, high, medium, low, info. The default promotes everything; set `high` to tighten the floor and drop medium/low/info. |
| `SYNAPSE_MAX_WORKSPACE_BYTES` | `2147483648` | Maximum prepared workspace size. A bigger target or archive is rejected. |
| `SYNAPSE_LOCAL_SCAN_ROOTS` | (none) | Comma list of absolute directories a local scan target, a local image archive, a local engagement scope entry or a local project source may sit under. Empty refuses every local target: the engagement scope is written by the tenant it contains, so it cannot keep a tenant off the server's own disk. The roots apply to every tenant. A root may not be `/` and may not contain or sit inside a server data directory (project uploads, engagement sources, source artifacts, the scan cache, the audit file's directory). A root need not exist on the API host when only the workers mount it. Targets are judged after resolving symlinks. The CLI is not affected. |
| `SYNAPSE_ALLOW_PRIVATE_ACQUISITION_ORIGINS` | `false` | Admit a git or container registry origin that resolves to RFC 1918, CGNAT (`100.64.0.0/10`, which includes Tailscale) or IPv6 unique local space. Off by default, so a tenant cannot use the server to probe the operator's network. Set it when every tenant belongs to the organisation that runs the server and internal Git or registry hosts are scan targets. Loopback, link-local and cloud metadata addresses stay refused either way. |
| `SYNAPSE_OWNED_ADVISORY` | `true` | Match the SBOM against the owned advisory store, the default primary vulnerability source. Populate it first with `synapse-cli sync-advisories`; an empty store yields no findings, so a deployment that has not synced advisories should keep `osv`/`grype` in `SYNAPSE_DETECTION_SOURCES`. |
| `SYNAPSE_SYMBOL_OVERLAY_DIR` | (none) | Directory of curated advisory-id -> affected-symbol JSON files; the owned matcher merges these onto findings so non-Go / NVD-CSAF-only advisories can drive symbol reachability. Best-effort. |
| `SYNAPSE_JARHASH_ONLINE_ENABLED` | `false` | Recover the coordinate of a shaded or metadata-less JAR by its SHA-1. |
| `SYNAPSE_OSV_URL`, `SYNAPSE_OSV_BULK_URL`, `SYNAPSE_DEPSDEV_URL`, `SYNAPSE_KEV_URL`, `SYNAPSE_EPSS_URL` | (public) | Feed overrides for tests or mirrors. |
| `SYNAPSE_ALPINE_SECDB_URL` | `https://secdb.alpinelinux.org` | Base URL `sync-advisories --remote-secdb` ingests Alpine's apk advisories from. Point it at an internal mirror of the same layout for an air-gapped estate. |

### Owned-only scanner default and rollback

The shipped default is the owned engine end to end, so a production deployment needs no third-party scanner binary:

- **SBOM producer:** `SYNAPSE_SBOM_PRODUCER=ownsbom` produces the SBOM with Synapse's own per-ecosystem parsers (23 ecosystems, dependency-graph edges). Syft is retained as an opt-in cross-check. The producer flip was gated on the owned engine meeting the independent oracle and pinned-competitor floors (`internal/usecase/scabench`) and Syft dependency-graph parity (`internal/infrastructure/tools/ownsbom`).
- **Detection sources:** live OSV (unless offline) plus the owned `advisory-store`, with Grype dropped to an opt-in cross-check. Offline, the default is the owned advisory store alone.

Dropping Grype does not silently lower OS-package recall. The OS-distro coverage guard marks a scan not-confident (and, under `SYNAPSE_STRICT_SOURCES`, aborts) when an OS-package's distro ecosystem is not covered by the owned advisory store and Grype is not in the detection set, so an unsynced distro feed surfaces as a gap rather than a false clean posture.

Before relying on the owned-only posture for OS packages, run `synapse-cli sync-advisories --remote-distros`, configure authenticated API-managed OVAL sources with a pinned OpenPGP key or trusted provider metadata, and sync any required CSAF sources. The only non-OpenPGP OVAL exception is `suse_https_origin=true` on the exact SLES 15 SP6 compressed SUSE artifact documented in [Vulnerability intelligence](vulnerability-intelligence.md#source-management); it is HTTPS-origin trust, not signature verification, and is neither a generic SUSE nor unsigned-feed option. Unbounded RPM evidence from CSAF requires `sync_mode=full`, configured trust, and `authoritative_snapshot=true`; ordinary CSAF suppresses it. The current Red Hat directory/archive/update distribution is not an automatically supported authoritative source. `sync-advisories --oval` rejects unsigned local OVAL rather than persisting it. Use `synapse-cli sync-advisories` for app-ecosystem advisories.

To roll back to the previous Syft plus Grype behavior, set both:

```bash
export SYNAPSE_SBOM_PRODUCER=syft
export SYNAPSE_DETECTION_SOURCES=osv,grype,advisory-store
```

The producer rollback is exercised by `TestLoadSBOMProducer`, and the detection rollback by the `rollback: explicit list restores grype` case in `TestResolveDetectionSourceNames`.

## Extra scanners and detection tuning (opt-in)

Most of these ship ON by default (safe, best-effort). See [Features](features.md) for what each one does.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_SECRET_SCAN_ENABLED` | `true` | Secret scanning over the workspace (regex plus entropy). Matches are redacted; the raw secret never reaches logs, evidence, or the report. |
| `SYNAPSE_SECRET_HISTORY_ENABLED` | `false` | Also scan git history (every blob reachable from all refs) for a secret committed then removed. Best-effort on a git repository; matches redacted. |
| `SYNAPSE_SECRET_VERIFY_ENABLED` | `false` | Opt-in active verification for GitHub, GitLab, OpenAI, AWS, and Vault credentials. SECURITY-SENSITIVE: it sends raw detected material over the network to the issuing provider, so enable it only for an authorized assessment. AWS is checked only when a unique nearby access-key/secret-key pair (and an `ASIA` session token) can be correlated; ambiguous/incomplete pairs make no request. Requests use SSRF-hardened, rate-limited clients with no proxy or redirects, raw values are never logged/sealed/reported, and at most 100 distinct credentials are checked per scan. A verified credential raises confidence; unknown/unverified never suppresses the finding. `--offline` disables verification. |
| `SYNAPSE_SECRET_VERIFY_RPS` | `5` | Cap on the secret verifier's outbound provider requests per second. Only meaningful when `SYNAPSE_SECRET_VERIFY_ENABLED` is `true`. |
| `SYNAPSE_SECRET_VERIFY_VAULT_ADDR` | (none) | Optional absolute HTTPS Vault base address. Required only for Vault-token verification. Private RFC1918 addresses are permitted, while loopback, link-local, multicast, redirects, and ambient proxies remain blocked. |
| `SYNAPSE_MISCONFIG_ENABLED` | `true` | Misconfiguration and IaC scanning of Dockerfiles and Kubernetes manifests. |
| `SYNAPSE_CSPM_ENABLED` | `false` | Enable durable read-only cloud posture runs. Requires PostgreSQL, fleet assets, `synapse-worker`, sandbox, and kernel egress enforcement. |
| `SYNAPSE_CSPM_PROVIDERS` | empty | Comma-separated provider allowlist: `aws`, `azure`, `gcp`. |
| `SYNAPSE_CSPM_RATE` | `0` | Requests per second, `1..100`; `0` selects provider defaults. |
| `SYNAPSE_CSPM_HELPER_BIN` | `synapse-cspm` | CSPM requires this to be an absolute path and authoritatively pinned in `SYNAPSE_TOOL_HASHES`; the helper executes inside bubblewrap. |
| `SYNAPSE_CSPM_EGRESS_HOSTS` | empty | Comma-separated `provider=hostname` HTTPS allowlist. Empty fails CSPM startup closed. |
| `SYNAPSE_FP_TRIAGE_ENABLED` | `false` | Enable advisory LLM false-positive analysis over production-scope SAST/misconfig findings. Secrets never enter the LLM. A proposer alone or a scan without an evidence ledger never changes a gate. |
| `SYNAPSE_FP_TRIAGE_MODEL` | `SYNAPSE_LLM_MODEL` | Proposer model for false-positive analysis. |
| `SYNAPSE_FP_TRIAGE_PROVIDER` | `SYNAPSE_LLM_PROVIDER` | Explicit provider identity for the triage proposer model. |
| `SYNAPSE_FP_TRIAGE_MODE` | `shadow` | `shadow` records `would_gate_exempt` but always keeps the finding gating. `enforce` permits the verified-consensus policy to set `gate_exempt`. Empty or unknown values fail closed to shadow. |
| `SYNAPSE_FP_TRIAGE_MAX_FINDINGS` | `100` | Hard per-scan cap on eligible findings sent to AI triage (range `1..1000`). When capped, deterministic policy-impact/severity/risk ordering selects work; skipped findings remain reported and gating, and counts are exposed in `ai_triage_budget`. A value that is not an integer stops startup; an integer outside the range restores the finite default. |
| `SYNAPSE_FP_TRIAGE_CONCURRENCY` | `6` | Maximum simultaneous AI finding assessments (range `1..32`). A distinct verifier makes at most two provider calls per attempted finding. A value that is not an integer stops startup; an integer outside the range restores the finite default. |
| `SYNAPSE_FP_TRIAGE_MAX_TOKENS` | `1000000` | Conservative per-scan token reservation ceiling. Both proposer/verifier requests are reserved before a finding is scheduled; work that does not fit remains gating. |
| `SYNAPSE_FP_TRIAGE_MAX_COST_MICRO_USD` | `0` | Optional per-scan cost ceiling in integer micro-USD (`0` disables cost enforcement). When enabled, all active role prices must be configured or triage fails closed without provider calls. |
| `SYNAPSE_FP_TRIAGE_PROPOSER_INPUT_MICRO_USD_PER_MILLION` | `0` | Proposer input price in micro-USD per million tokens, for deterministic cost reservation and observed-cost metrics. |
| `SYNAPSE_FP_TRIAGE_PROPOSER_OUTPUT_MICRO_USD_PER_MILLION` | `0` | Proposer output price in micro-USD per million tokens. |
| `SYNAPSE_FP_TRIAGE_VERIFIER_INPUT_MICRO_USD_PER_MILLION` | `0` | Verifier input price in micro-USD per million tokens. |
| `SYNAPSE_FP_TRIAGE_VERIFIER_OUTPUT_MICRO_USD_PER_MILLION` | `0` | Verifier output price in micro-USD per million tokens. |
| `SYNAPSE_FP_TRIAGE_CIRCUIT_FAILURES` | `5` | Consecutive provider/parse failures before that role's circuit opens (range `1..100`). An open circuit is advisory-only and cannot exempt findings. |
| `SYNAPSE_FP_TRIAGE_CIRCUIT_COOLDOWN` | `1m` | Open-circuit cooldown before one half-open probe (maximum `24h`). |
| `SYNAPSE_FP_TRIAGE_ALERT_MIN_SAMPLES` | `10` | Minimum per-scan samples before a safety-rate baseline alert is emitted. |
| `SYNAPSE_FP_TRIAGE_DISAGREEMENT_BASELINE_BPS` | `1500` | Expected proposer/verifier disagreement rate in basis points (`10000` = 100%). |
| `SYNAPSE_FP_TRIAGE_EXEMPTION_BASELINE_BPS` | `1000` | Expected gate-exemption rate in basis points. |
| `SYNAPSE_FP_TRIAGE_PARSE_FAILURE_BASELINE_BPS` | `200` | Expected model parse-failure rate in basis points. |
| `SYNAPSE_FP_TRIAGE_ALERT_DEVIATION_BPS` | `1000` | Absolute deviation from a configured baseline that emits a persisted warning and structured alert metric. |
| `SYNAPSE_LLM_PROVIDER` | `openai-compatible` | Explicit proposer-provider audit identity. It is not inferred from the URL because gateways may route multiple providers. |
| `SYNAPSE_VERIFIER_BASE_URL` | `SYNAPSE_LLM_BASE_URL` | Independent OpenAI-compatible endpoint for the verifier. |
| `SYNAPSE_VERIFIER_API_KEY` | `SYNAPSE_LLM_API_KEY` | Independent verifier credential; never logged. |
| `SYNAPSE_VERIFIER_PROVIDER` | `SYNAPSE_FP_TRIAGE_PROVIDER` | Explicit verifier-provider audit identity. It defaults to the proposer identity so provider independence remains advisory-only until an operator deliberately selects a different verifier provider. |
| `SYNAPSE_VERIFIER_MODEL` | `SYNAPSE_LLM_MODEL` | Must name a different canonical model family for AI gate exemptions. The verifier is blind to the proposer result. Provider/date aliases and Amazon Bedrock inference-profile IDs fail closed as the same family. Two-model consensus remains subject to high/critical, secret, and dangerous-CWE human-review floors. |
| `SYNAPSE_FP_TRIAGE_INDEPENDENCE` | `model_family` | `model_family` requires different canonical model families. `provider` additionally requires different non-empty provider identities. Empty defaults to model-family compatibility; unknown values fail closed to advisory-only. |
| `SYNAPSE_DETECTION_PRIORITY` | `comprehensive` | `comprehensive` reports every match. `precise` quarantines single-source, non-KEV findings into a needs-verify queue that is still reported and sealed but exempt from the `--fail-on` gate. |
| `SYNAPSE_OFFLINE` | `false` | Run `synapse-cli scan` without network egress: detect with the local sources only (the owned advisory store, plus Grype's pre-synced database when `SYNAPSE_DETECTION_SOURCES` lists it), and switch off live OSV, every registry resolver (npm, composer, poetry, Bundler, Maven, Gradle), the Maven Central JAR SHA-1 lookup, KEV/EPSS, online NVD CVSS backfill, deps.dev and PyPI license metadata, and AI false-positive triage. Same as `--offline`. |
| `SYNAPSE_IGNORE_UNFIXED` | `false` | Drop vulnerabilities that have no fixed version. |
| `SYNAPSE_DB_MAX_AGE_DAYS` | `30` | Warn when a dated reference database (KEV, EPSS, or the Grype DB) is older than this many days. 0 disables the check. |
| `SYNAPSE_SUPPRESSION_ENABLED` | `true` | Honor a `.synapseignore` file. Acceptance exempts only the `--fail-on` gate; the finding is still reported, persisted, and evidence-sealed. |
| `SYNAPSE_VEX_ENABLED` | `true` | Consume an in-repo OpenVEX document (`.synapse.vex.json`) at scan time, on the same retain-and-mark surface as suppression. |
| `SYNAPSE_COMPLIANCE_ENABLED` | `true` | Compliance benchmark. Re-projects findings onto a control specification and reports per-control PASS or FAIL. |
| `SYNAPSE_SCAN_CACHE_ENABLED` | `true` | Enables content-addressed scan caches. SBOM entries key on content plus producer version. Tenant-bound API AI-triage entries key on tenant, project/engagement scope, finding fingerprint, complete-source hash, prompt-context hash, proposer/verifier models, prompt version, and policy version. Cached AI claims are always rebound to the current finding, re-authorized by server policy, and linked to newly sealed scan evidence; missing tenant identity and provider failures are not cached. The directory must be operator-owned, since a shared-writable cache would allow poisoning. |
| `SYNAPSE_SCAN_CACHE_DIR` | (per-user) | Cache location. Empty uses a per-user cache directory; AI-triage entries live in its owner-only `ai-triage` subdirectory and contain typed claims, never source text or credentials. |
| `SYNAPSE_IMAGE_ROOTFS_ENABLED` | `true` | Materialize a container image root filesystem so the owned OS-package catalogers (dpkg, apk, and the rpm sqlite database) and installed-binary catalogers (Go build info, Python dist-info) can run. Best-effort. |

## Project Code artifact retention and historical comparisons

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR` | `data/project-source-artifacts` | Operator-owned local storage for immutable, gzip-compressed Project Code head/base artifacts. Restrict OS access, encrypt/back up it according to source-data policy, and do not place it on a shared writable volume. The full Compose stack mounts its dedicated `project-source-artifacts` named volume here. |
| `SYNAPSE_PROJECT_SOURCE_STORE` | `local` | Where new Project source captures are written. `local` keeps them under `SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR` on the API; a worker in this mode captures no source, because the API cannot read the worker's disk, and its analyses record source as not retained. `object` writes them to the object store (`SYNAPSE_BLOB_ENDPOINT`, or the engagement source directory without one) under the `project-source/` prefix, from the API and the worker alike. Each analysis records the backend that holds its source and is read back only from that backend, so captures written before a switch stay readable; the API reads both backends whichever is set. Set the same value on the API and the workers. The chart has no value for it (use `extraEnv`). The native worker secret refuses it; an execution host takes it from `SYNAPSE_PROJECT_SOURCE_STORE` in `/etc/synapse-worker/bootstrap.env` (`worker_project_source_store` in the staging Terraform), which the runtime renderer accepts only as `object` or `local` and writes into `runtime.env`, or, when that is empty, from `/etc/synapse-worker/worker.env`. |
| `SYNAPSE_PROJECT_SOURCE_RETENTION` | `2160h` (90 days) | How long captured analysis artifacts remain available. Startup cleanup removes expired analysis directories; project deletion removes all of that project's artifacts. Legacy analyses are never backfilled. |
| `SYNAPSE_PROJECT_ANALYSIS_SHORTLIVED_KEEP` | `20` | How many of the newest analyses to keep on a short-lived (feature/pull-request) branch. After a new analysis is recorded on such a branch, older ones beyond this count are pruned. Long-lived branches (main/develop, release lines, the project default) are retained in full. Set `0` to disable pruning and keep all history. |
| `SYNAPSE_PROJECT_SOURCE_MAX_FILE_BYTES` | `2097152` | Maximum captured source file size. Bigger files are retained as unavailable metadata. |
| `SYNAPSE_PROJECT_SOURCE_MAX_FILES` | `10000` | Maximum source files captured for one analysis. |
| `SYNAPSE_PROJECT_SOURCE_MAX_BYTES` | `524288000` | Total source-artifact capture budget per analysis. |
| `SYNAPSE_MAVEN_POM_CACHE` | OS cache dir | Where fetched Maven POMs are kept so a second scan of the same project needs no network. The layout is a standard Maven repository layout, so an existing mirror can be pointed at directly. Only POMs fetched from Maven Central or a settings.xml mirror are written; a POM from a repository a scanned `pom.xml` declares is used for that scan and never cached, so one project cannot plant a POM another scan reads. An unwritable directory disables caching without disabling fetching. |
| `SYNAPSE_MAVEN_ALLOW_PRIVATE_REPOS` | `false` | Allow a `<repositories>` entry that resolves to a private address (RFC 1918) to be fetched from. Off by default because a `pom.xml` is untrusted input and a scanner must not be steered into the network it runs inside; turn it on to resolve your own project against your own internal repository. Loopback and link-local (cloud instance metadata) are refused even when this is on. |
| `SYNAPSE_MAVEN_PROFILES` | empty | Comma-separated Maven profile ids the owned Maven parser treats as passed with `-P`; `!id` or `-id` deactivates one. Applies to the scanned project and its parent POMs only, as `-P` does, and is added to the project's own `.mvn/maven.config` and the settings.xml `<activeProfiles>`. |
| `SYNAPSE_MAVEN_PROPERTIES` | empty | Comma-separated `name=value` pairs the owned Maven parser treats as passed with `-D` when it evaluates `<property>` profile activation; a bare `name` means `true`. Applied after `.mvn/maven.config`, so a value set here wins. Without it, only the `-D` arguments in `.mvn/maven.config` are known, and a profile that needs another property is reported as inactive. |
| `SYNAPSE_MAVEN_SETTINGS` | `~/.m2/settings.xml` | The Maven `settings.xml` the owned Maven parser reads for `<localRepository>`, `<mirrors>` and `<activeProfiles>`. A mirror replaces the repositories its `<mirrorOf>` matches (`*`, `external:*`, `external:http:*`, ids, `!id`, comma lists) for every POM and metadata fetch, with no fallback to the original, and is held to the same https and address policy. `<servers>` is never read and no repository credential is sent; a mirror that requires authentication yields a warning and a lower-bound tree. A settings.xml inside the scanned repository is never read. A path set here that cannot be read is reported in the scan's warnings. The mirrors serve every tenant's scans on the process: a project whose repository id a private mirror's `<mirrorOf>` matches, or any project under `*`, reads that mirror, so point mirrors only at repositories every tenant may read. |
| `SYNAPSE_SAST_SOURCE_BUDGET_BYTES` | `0` (built-in 64 MiB) | Source bytes the pattern SAST analyzer retains for cross-file context analysis. The default bounds memory on an untrusted tree and never binds on an ordinary repository, but it does bind on a monorepo: a tree holding 164 MiB of source against a 64 MiB budget leaves most of itself unretained, and no rule runs over the part that was not held. The scan reports the number of files in that state, so raising this is a memory-for-coverage trade an operator makes deliberately. `0` keeps the built-in default. |
| `SYNAPSE_PROJECT_GIT_COMPARISON_DEPTH` | `256` | Maximum Git history depth acquired for persisted comparisons and behavioral-hotspot evidence. Behavioral hotspots evaluate at most `depth - 1` first-parent commits (capped at 2048), never fetch during analysis, and report shallow/incomplete history explicitly; a missing/too-old comparison base leaves source readable but comparison/unified/split capabilities unavailable. |

Historical Code reads are analysis-scoped and private-cacheable. Source and diff APIs never fetch the current repository or read mutable local paths. Git comparison requires configured, validated head/base/default-branch refs; local and archive scans intentionally expose source-only capability. Generated files are hidden by default from the Code inventory but remain retained and explicitly addressable. Binary/non-UTF-8/limited artifacts expose an unavailable reason instead of content.

For `docker run`, mount durable storage at the image's configured artifact path (the API image uses `/project-source-artifacts`): `--mount type=volume,source=synapse-project-source-artifacts,target=/project-source-artifacts`. Removing that volume permanently removes retained historical Code source and diffs.

### Moving retained source to the object store

Switching `SYNAPSE_PROJECT_SOURCE_STORE` to `object` changes where new captures go. Captures already on the local volume stay there, and the API keeps reading them from it. `synapse-source-backfill` moves them:

1. Deploy API and worker binaries that read both backends. That binary is the rollback floor; an older one cannot read an analysis that names the object backend. [Topology cutover](topology-cutover.md#rollback-floor) names the floor for the whole cutover.
2. Give the backfill the API's environment: `SYNAPSE_DB_DSN`, the object store settings, `SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR` with the local volume mounted, and the same `SYNAPSE_PROJECT_SOURCE_RETENTION`. Without `SYNAPSE_BLOB_ENDPOINT`, the object store is a directory: set `SYNAPSE_ENGAGEMENT_SOURCE_DIR` to the API's and mount it, or the command refuses to run.
3. Run `synapse-source-backfill -dry-run`. It lists, per tenant, each analysis whose source is available and still on the local volume, as `pending`, or as `expired` when it is past retention. An analysis no rerun can move, such as one whose payload predates the tenant column, is `skipped` with its reason; the API cannot serve it from either backend.
4. Run `synapse-source-backfill -actor <operator>`. For each analysis it copies the head and base captures the analysis records, checks every local blob against the recorded digest and size, reads every copied blob back, and then switches the analysis to the object backend under compare-and-set, with a `project.source.relocate` audit entry in the same transaction.
5. Rerun until it exits `0`. Exit status `2` means some analyses can still move; each output line names one analysis with a fixed reason such as `local_missing`, `integrity`, or `transient`.

The backfill never deletes or changes the local volume, so a rerun is safe and the local bytes remain for the rollback window. It does not copy a capture past retention: the local sweep removes it on the same clock. A copy expires on the clock of its analysis (or of its later source publication), so moving it does not extend retention beyond that. Keep the local volume mounted on the API until a dry run exits `0` and the rollback window has passed.

An analysis whose local capture is gone fails every real pass with `local_missing` (or `integrity` when only some blobs are gone) and stays `pending` in every dry run. Restore the capture from the paired backup when one holds it. When none does, retire the analysis's source so the backfill can finish:

```bash
synapse-source-backfill retire-lost -tenant <tenant> -analysis <analysis> -actor <operator> -reason "<why>"
synapse-source-backfill retire-lost -tenant <tenant> -analysis <analysis> -actor <operator> -reason "<why>" -apply
```

Without `-apply` it reads the local capture and reports `would_retire` with the loss it found (`local_missing` or `integrity`), and changes nothing. With `-apply` it marks the analysis's source and highlighting capabilities unavailable with the existing `not_retained` reason, under compare-and-set against the manifests it checked, and appends a `project.source.retire_lost` audit entry with the operator's one-line reason (at most 500 characters) in the same transaction. The manifests, the backend, the findings and any remaining local bytes are kept; the Code view then reports the source as not retained, and the backfill no longer lists the analysis. It refuses (exit `1`, outcome `refused`) an analysis whose capture reads back intact, one it could not read (`transient`), one already on the object backend, or one that changed after the check. A rerun reports `retired` with `already_unavailable`. It needs the same environment as the backfill, with `SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR` set explicitly and mounted, because a missing mount would read every capture as lost; it refuses an empty directory for the same reason. The actor and reason may not contain control, format or line separator characters.

After a restore, `synapse-source-backfill verify-objects` reads every analysis whose source is in the object store back through the reader the API uses: per side that lists an available file, the stored manifest must hold the entry the analysis records, and each blob must match its digest and size. It writes one JSON line per analysis (`verified`, `expired`, or `failed` with `missing`, `mismatched`, or a read failure such as `transient`, plus `checked`, `missing` and `mismatched` counts) and a summary per tenant, reads at most `-concurrency` objects at once (default 16), and exits `2` when any analysis failed. It accepts `-tenants`, `-resume-after`, `-batch-size` and `-timeout` like the backfill, writes nothing, and needs the backfill's database and object store settings but no local volume.

## Fleet attack paths

Attack paths are available when `SYNAPSE_FLEET_ASSETS_ENABLED=true`. They correlate the tenant's
asset relationships with explicitly attributed findings and reachability judgments. Every response
reports whether traversal was truncated; lowering a bound never produces a result that looks complete.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_ATTACKPATH_MAX_LEN` | `12` | Maximum number of steps in one path. Must be positive. |
| `SYNAPSE_ATTACKPATH_MAX_PATHS` | `100` | Maximum retained paths per requested target or finding. Must be positive. |
| `SYNAPSE_ATTACKPATH_WALLCLOCK` | `2s` | Wall-clock traversal budget. Must be positive. |

## Reachability tiers (opt-in per language)

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_REACHABILITY_ENABLED` | `true` | Go Tier-2 call-graph reachability proof (best-effort). |
| `SYNAPSE_REACHABILITY_BUILDER` | `owned` | Go Tier-2 call-graph producer: `owned` (Synapse's own go/ssa builder, no third-party engine) or `govulncheck`. |
| `SYNAPSE_JVM_REACHABILITY_ENABLED` | `false` | Opts in to JVM Tier-2 bytecode reachability analysis for target artifacts. |
| `SYNAPSE_JVM_REACH_TIER2_POINTS_TO_ENABLED` | `false` | Optional JVM Tier-2 receiver points-to refinement. When enabled, applies bounded intraprocedural Andersen-style narrowing and falls back to CHA whenever receiver facts are incomplete. Raise-only: it can increase urgency but never emits `not_affected`. Requires JVM reachability and judgments. |
| `SYNAPSE_PYREACH_ENABLED` | `true` | Python Tier-1 import-reachability: a declared DIRECT dependency never imported by first-party source becomes an OpenVEX `not_affected` (transitive deps are refused, not answered). Default ON; fails to unknown on any coverage gap. Needs judgments. |
| `SYNAPSE_PYREACH_TIER2_ENABLED` | `false` | Python Tier-2 affected-symbol semantic reachability. Requires Tier-1, judgments, and a CGO-enabled `synapse-ast`. |
| `SYNAPSE_PYTAINT_ENABLED` | `true` | Python interprocedural semantic taint proposals (default-on when the synapse-ast sidecar resolves; a clean no-op otherwise). Requires judgments and a CGO-enabled `synapse-ast`; it does not require the target-compilation sandbox. |
| `SYNAPSE_JSTAINT_ENABLED` | `false` | JavaScript/TypeScript interprocedural semantic taint proposals. OFF by default while the catalog breadth grows. Requires judgments and a CGO-enabled `synapse-ast`; source-only, so the target-compilation sandbox is not required. |
| `SYNAPSE_JAVATAINT_ENABLED` | `false` | Java interprocedural semantic taint proposals (Spring/Servlet/JDBC). OFF by default while the catalog breadth grows. Requires judgments and a CGO-enabled `synapse-ast`; source-only, so the target-compilation sandbox is not required. |
| `SYNAPSE_TRISCORE_REASSESS_ENABLED` | `false` | Tri-score risk reassessment surface (`POST /api/v1/fleet/incidents/{id}/risk/reassess`): re-scores an incident's RiskAssessment via the deterministic Scorer. Threat is live; Exposure/Behavior/Coverage abstain until their producers are wired. |
| `SYNAPSE_AST_BIN` | bundled / `PATH` | Optional path to the `synapse-ast` sidecar used by Python Tier-2 reachability, Python taint, and code-quality analysis. |
| `SYNAPSE_JSREACH_ENABLED` | `true` | JS/TS Tier-1 import-level reachability. Default ON; fails to unknown on any coverage gap. Needs judgments. |
| `SYNAPSE_JSREACH_TIER2_ENABLED` | `false` | JS/TS Tier-2 affected-export reachability. When Tier-1 is on, Tier-2 runs by default in raise-only mode (mints only reachable/urgency-raising judgments, never suppresses). Setting this to `true` additionally mints not-reachable (suppressing → OpenVEX not_affected) judgments, which the lexical scanner can only assert conservatively. |
| `SYNAPSE_JSREACH_INTERPROC_TIER2_ENABLED` | `false` | Suppressing direction of the interprocedural JS/TS Tier-2 call graph. The interprocedural recorder is raise-only by default (it proves a reached affected export via first-party wrappers). Setting this to `true` lets it also mint not-reachable (suppressing → OpenVEX not_affected) for an affected export proven unreached, but only on a COMPLETE resolver graph (any dynamic construct or escaping callable taints every negative) with entry points present. A wrong negative would hide a real vulnerability, so this stays off by default. |

## Fleet, leader election, and DAST

All off by default. The fleet needs PostgreSQL + `synapse-worker`; agents run on Linux hosts / Kubernetes. Enable leader election when running more than one API/worker so scheduled work fires once.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_FLEET_ENABLED` | `false` | Fleet transport + agent-admin routes. |
| `SYNAPSE_FLEET_ASSETS_ENABLED` | `false` | Fleet asset model, attack paths and canonical SCA target attribution. Enable on both API and SCA workers when Project Jira grouping needs observed asset rows. |
| `SYNAPSE_FLEET_HOST_INGEST_ENABLED` | `false` | Accept host-inventory from `synapse-agent`. |
| `SYNAPSE_FLEET_CLUSTER_INGEST_ENABLED` | `false` | Accept Kubernetes inventory from `synapse-cluster-agent`. |
| `SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED` | `false` | Accept signed agent telemetry batches (A3, `POST /api/v1/fleet/telemetry`); verified + idempotently sequenced server-side. |
| `SYNAPSE_TELEMETRY_BATCH_RETENTION` | `720h` | How long the worker keeps an accepted raw telemetry event in `telemetry_batch_events` after the server received it. The `control` worker, or the `all` worker's leader, deletes older events every 15 minutes in steps of 1,000 per tenant. Each step that deletes commits a `telemetry.batch_retention` audit obligation with its counts in the same transaction, delivered to the audit chain afterwards and retried until delivered. It never deletes an event that a detection provenance transition references, whatever the detection's status. `0` turns retention off and the table grows without bound; any other value below `24h` is rejected, because a detection can reach the server after the events it cites. A value that is not a Go duration (for example `365d`; use `8760h`) stops the worker at startup instead of falling back to the default. Surrounding whitespace is trimmed, and a blank value keeps the default. Events stored before the upgrade count from the upgrade. |
| `SYNAPSE_FLEET_DETECTION_INGEST_ENABLED` | `false` | Accept signed agent detection batches (A4, `POST /api/v1/fleet/detections`); sealed once into the evidence chain. |
| `SYNAPSE_FLEET_DETECTION_RECONCILE_INTERVAL` | `1m` | How often the tenant-scoped reconciler repairs pending attributed detections. |
| `SYNAPSE_FLEET_CORRELATION_ENABLED` | `false` | Correlation orchestration: folds an engagement's sealed detections into incidents, auto-scoring each when tri-score is enabled. Runs on every detection batch that seals new detections, and on demand through `POST /api/v1/fleet/engagements/{id}/correlate`. |
| `SYNAPSE_FLEET_CORRELATION_WINDOW` | `30m` | Session gap for correlation, detections on one (asset, host) more than this apart start a new incident. |
| `SYNAPSE_FLEET_CORRELATION_ALLOWED_LATENESS` | `5m` | Delay between maximum observed event time and the monotonic watermark. A newly seen detection behind the previous watermark is isolated with a visible coverage note rather than silently rewriting a finalized session. |
| `SYNAPSE_FLEET_CORRELATION_MAX_PER_INCIDENT` | `100` | Cap on candidate signals one incident reflects individually: the initial signal, detection signals and distinct detection–timeline event pairs share one count. Beyond it, assignments are recorded as suppressed and summarized in one note per affected incident and page. See [how timeline references count](#correlation-signal-limit). |
| `SYNAPSE_FLEET_CORRELATION_PAGE_SIZE` | `100` | Source materialization and staged consumption rows per bounded invocation (1–1000). |
| `SYNAPSE_FLEET_CORRELATION_MAX_ACTIVE_SESSIONS` | `500` | Maximum active session summaries loaded into one correlation transaction (1–10000). |
| `SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION` | `32` | Maximum causal timeline references fetched for one detection (1–1000). Bounds materialization and is separate from the per-incident signal limit. |
| `SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE` | `500` | Maximum causal timeline references fetched by one materialization page; at least the per-detection cap (1–10000). Bounds materialization and is separate from the per-incident signal limit. |
| `SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED` | `false` | Serve agent signing-key registration (`POST /api/v1/fleet/keys`) + operator key list/revoke (A4, A0.2). |
| `SYNAPSE_FLEET_STALE_AFTER` | `10m` | An agent older than this reads as stale (`<=0` disables the staleness view). |
| `SYNAPSE_ALERT_WEBHOOK_URL` | (unset) | **Removed in 0.6.0.** `synapse-api` and `synapse-worker` refuse to start while it is set; the error names the replacement and never prints the value. Create an `incident.created` notification rule under Settings > Alerting, then unset this variable. Its companion settings (signing secret, private-network and unsigned opt-ins, severity floor) are no longer read; remove them too. |
| `SYNAPSE_NOTIFICATIONS_ENABLED` | `false` | Enable tenant-managed notification channels, durable rule fan-out, delivery history, and the worker source scheduler. Requires PostgreSQL, a running `synapse-worker`, and a stable shared `SYNAPSE_VAULT_MASTER_KEY`. |
| `SYNAPSE_OWNERSHIP_MODE` | `off` | Finding ownership rollout: `off`, `observe`, or `enforce`; invalid values stop startup. Enabled modes require PostgreSQL. The API admits durable preview/reroute runs and `synapse-worker` captures scan provenance, dispatches dirty findings, and consumes routing jobs. `observe` evaluates without automatic assignment; `enforce` enables automatic assignment and release-to-auto. Memory mode reports `postgres_required`. See [ownership API](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/ownership-api.md). |
| `SYNAPSE_NOTIFICATION_SMTP_HOST` | (unset) | Operator-managed fallback SMTP relay host, used while a tenant has no configured relay. It is dialed through the same SSRF guard as HTTP deliveries: loopback and private addresses are allowed for a local or internal MTA, while cloud metadata and link-local addresses are refused with `smtp_destination_blocked`. |
| `SYNAPSE_NOTIFICATION_SMTP_PORT` | `587` | Operator fallback SMTP relay port. Tenant-managed relays use only 465 or 587 and mandatory TLS. |
| `SYNAPSE_NOTIFICATION_SMTP_FROM` | (unset) | Envelope and message sender for the operator fallback SMTP relay. Required before that fallback can deliver. |
| `SYNAPSE_NOTIFICATION_SMTP_USERNAME` / `SYNAPSE_NOTIFICATION_SMTP_PASSWORD` | (unset) | Optional SMTP authentication. The password is secret and must not be logged. |
| `SYNAPSE_NOTIFICATION_SMTP_REQUIRE_TLS` | `true` | Require STARTTLS with certificate verification. Keep enabled in production. |
| `SYNAPSE_NOTIFICATION_SMTP_ALLOWED_HOSTS` | (unset) | Comma-separated exact DNS names permitted for tenant-managed SMTP relays. Empty permits no tenant relay. Wildcards, URLs, ports, paths, and IP addresses stop startup. |

### Correlation signal limit

`SYNAPSE_FLEET_CORRELATION_MAX_PER_INCIDENT` counts candidate signals, not detections. The initial
signal that creates a session, every detection signal, and every distinct detection–timeline event
pair share one limit. Timeline signals are keyed per detection and event, so two detections linked
to the same timeline event produce four candidate signals in a fresh session (two detection signals
and two timeline signals), even though the incident displays that timeline event once.

Signals are counted in event-time order. Up to the limit they are attached to the incident; beyond
it they are still written to the assignment ledger as suppressed and are not added to the incident.
The correlator summarizes suppressed assignments in one comment per affected incident and
consumption page (`correlation storm: N further signal(s) suppressed from this incident`). The
detection ledger still retains every detection, whether or not its signal was suppressed.

For example, eight detections whose overlapping evidence windows contain 6, 12, 16, 16, 16, 16, 16
and 16 timeline references produce 8 detection signals plus 114 distinct detection–timeline pairs,
or 122 candidate assignments. With the default limit of 100, 100 assignments attach (in that run,
five detection signals and 95 timeline signals) and 22 are suppressed (three detection signals and
19 timeline signals). The detection ledger still holds all eight detections, the assignment ledger
holds all 122 assignments, and the incident view shows only attached members: five detections and
the 36 distinct timeline events referenced by the 95 attached timeline signals.

`SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_DETECTION` and
`SYNAPSE_FLEET_CORRELATION_MAX_TIMELINE_REFS_PER_PAGE` bound materialization before correlation,
not the incident signal limit: the first caps causal timeline references fetched for one detection,
and the second caps their total across one source page (and must be at least the per-detection
cap). Exceeding either fails the page as saturated instead of suppressing individual signals.

Document publication has no separate feature flag. It requires PostgreSQL and the
current release authority, source policy, legal-hold, evidence, and redaction
services. Schedules additionally require `SYNAPSE_NOTIFICATIONS_ENABLED=true`, a
shared `SYNAPSE_VAULT_MASTER_KEY`, and an `all` or `integrations` worker profile.
The `integrations` profile builds artifacts from verified stored evidence through
dispatch-only tool adapters. Worker profiles use separate maintenance leases so
split deployments cannot suppress another profile's maintenance. See
[Governed document publishing](document-publishing.md).
| `SYNAPSE_NOTIFICATION_CHAT_ALLOWED_HOSTS` | (unset) | Comma-separated exact DNS names permitted for tenant-managed Mattermost and Rocket.Chat webhooks. Empty permits neither. Wildcards, URLs, ports, paths, and IP addresses stop startup. |
| `SYNAPSE_NOTIFICATION_UNSUBSCRIBE_URL` | (unset) | Optional absolute HTTPS URL for the operator's recipient-removal workflow. When set, every tenant Email channel message includes it in `List-Unsubscribe`; the receiver must perform recipient removal using its own state. Synapse never interpolates recipient or tenant data and does not advertise one-click unsubscribe. |
| `SYNAPSE_NOTIFICATION_PROVIDERS_DISABLED` | (unset) | Operator kill switch: comma-separated channel and provider types no tenant may use, for example `slack,email`. Entries are trimmed, lowercased and deduplicated; empty entries are ignored. Every entry must be a type in this build's notification driver registry (`webhook`, `slack`, `email`, `teams`, `telegram`, `google_chat`, `discord`, `slack_bot`, `mattermost`, `rocket_chat`, `pagerduty`, `jsm`), so a typo stops API and worker startup. A disabled type is left out of the `notifications.channel_types` capability, creating or testing a channel of that type answers `400`, an existing channel of that type cannot be switched on or given a new destination (it can still be renamed, switched off or deleted), and the worker cancels its queued deliveries with `provider_disabled`. Set the same value on the API and the worker. Removing a type from the list restores its channels. It does not affect personal inbox mail or contact verification email. |
| `SYNAPSE_NOTIFICATION_CHANNEL_PAUSE_THRESHOLD` | `5` | Read by `synapse-worker`. Consecutive permanent delivery failures (for example `destination_blocked` or an HTTP 404) after which a notification channel is paused automatically and tenant administrators get an in-app notice; an administrator resumes it from Settings > Alerting. Retryable failures (408, 429, 5xx, timeouts) never count, and a delivered message resets the count. `0` counts failures but never pauses. Must be between `0` and `100`; other values stop the worker at startup. See [Notifications](notifications.md#channel-health-and-automatic-pause). |
| `SYNAPSE_NOTIFICATION_SLA_BREACH_MAX_REMINDERS` | `4` | Number of reminders after the first `sla.breached` event. The default schedule is 1, 2, 4 and 8 days after the breach; each additional reminder doubles the delay. `0` keeps the initial event and disables reminders. Supported range is `0` through `8`; other values stop API and worker startup. |
| `SYNAPSE_TEAMS_BOT_APP_ID` | (unset) | Microsoft app ID (a GUID) of the operator's Azure Bot for Microsoft Teams personal delivery (#1420). Set on the API (link codes and the `/api/v1/teams/messages` messaging endpoint) and the worker (sending). Unset leaves Teams personal delivery off and its preferences unavailable. See [Notifications](notifications.md#microsoft-teams-personal-delivery). |
| `SYNAPSE_TEAMS_BOT_APP_PASSWORD` | (unset) | The bot's client secret; required with `SYNAPSE_TEAMS_BOT_APP_ID`. Secret: sent only in the token request body to `login.microsoftonline.com`, never logged. |
| `SYNAPSE_TEAMS_BOT_TENANT_ID` | (unset) | Microsoft Entra tenant ID (a GUID) of a single-tenant bot. Unset requests tokens from `botframework.com`, for a multi-tenant bot. An invalid value, or a password or tenant without an app ID, stops API and worker startup. |
| `SYNAPSE_FLEET_COVERAGE_FRESHNESS_TARGET` | `24h` | Coverage freshness SLO. |
| `SYNAPSE_FLEET_MIN_AGENT_VERSION` | empty | Reject agents below this version (empty = no floor). |
| `SYNAPSE_FLEET_ENROL_URL` | `SYNAPSE_FLEET_URL` | One-time enrollment API base URL for `synapse-agent`; after enrollment, the agent uses `SYNAPSE_FLEET_URL`. HTTPS is required except for a loopback host. |
| `SYNAPSE_FLEET_CA_CERT` / `_CA_KEY` / `_CERT_TTL` | empty / empty / `720h` | Enrolment PKI for agent client certificates (never logged). |
| `SYNAPSE_FLEET_SIGNER_KEY` | empty | Signing key for agent packages/updates (never logged). |
| `SYNAPSE_RESPONSE_EXECUTION_ENABLED` | `false` | Opt in to live governed response. The API requires fleet transport, assets, host ingest, telemetry ingest, key registration, and the command-signing key. An endpoint agent additionally requires process detection and a pinned command trust bundle. |
| `SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE` | empty | Owner-readable Ed25519 response-command private-key document. The API reads it, and so does the control worker under `SYNAPSE_SINGLETON_OWNER=control`, which re-dispatches live attempts; include both when you rotate it. Never mount it into an endpoint agent or an execution worker. |
| `SYNAPSE_RESPONSE_COMMAND_TRUST_FILE` | empty | Agent-only owner-readable bundle of pinned response-command public keys. Unknown, expired, revoked, or incorrectly purposed keys fail closed. |
| `SYNAPSE_RESPONSE_COMMAND_TTL` | `2m` | API-issued response command lifetime; must be greater than zero and at most `10m`. |
| `SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL` | `100ms` | API polling interval for a durable response work-order result; must be greater than zero and at most `1s`. |
| `SYNAPSE_RESPONSE_OBSERVER_ENABLED` | `false` | Enable the independent non-executing process observer. It cannot execute response commands. |
| `SYNAPSE_RESPONSE_OBSERVER_DELAY` | `5s` | Delay before the observer seals its verdict-free readiness report. |
| `SYNAPSE_SINGLETON_OWNER` | `legacy` | Owner of the global periodic work the API ran before the control tier (#1559). `legacy` keeps it in every API replica. `control` moves the identity cleanup and recovery alert delivery, fleet audit reconciliation, approval sweeper, stale-work sweepers, vulnerability scheduler, and periodic promotion, detection and response reconciliation to the leader of the `control` worker; the API keeps its startup barriers and per-replica loops, plus its periodic response loop while `SYNAPSE_RESPONSE_EXECUTION_ENABLED` is on. Set it to the same value on the API and the workers, and stop every `all`, `integrations`, `lifecycle` and `notifications` worker first: under `control` those profiles, and the API's `SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED`, refuse to start. The control worker composes promotion, detection and response reconciliation from the same judgment, fleet, correlation, tri-score, alert webhook, response execution and evidence signing settings the API reads, so set those identically on both. With `SYNAPSE_RESPONSE_EXECUTION_ENABLED` on, the control worker also needs the API's fleet transport switches, `SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE`, `SYNAPSE_FLEET_SIGNER_KEY` and a bounded `SYNAPSE_RESPONSE_COMMAND_TTL` and `SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL`, and refuses to start without them; it does not need `SYNAPSE_DB_HALT_WRITER_DSN`. `control` also requires PostgreSQL, `SYNAPSE_LEADER_ENABLED=true` and a positive `SYNAPSE_AGENT_APPROVAL_TIMEOUT` (use the same value everywhere), and the control worker needs the SMTP settings to deliver recovery alerts. The API logs an error while no control worker holds the singleton lease. See [background ownership](background-ownership.md) and the [topology cutover](topology-cutover.md) order. |
| `SYNAPSE_LEADER_ENABLED` | `false` | Fence scheduled dispatch to one node via a Postgres lease. |
| `SYNAPSE_LEADER_RESOURCE` | `scheduler` | Lease name. |
| `SYNAPSE_LEADER_TERM` | `15s` | Lease term. |
| `SYNAPSE_LEADER_RENEW` | `3s` | Renew interval. A renewal that takes longer than the time left before the worker's safety margin restarts its singleton group, so the default leaves 4s for two renewals in a row. |
| `SYNAPSE_LEADER_STOP_BOUND` | `5s` | How long a worker's singleton group has to stop once it loses its lease or shuts down. A group that outlives it exits the process, so it never runs beside the next leader's. Leadership ends this bound plus a 1s poll and a 2s clock-skew allowance before the last renewal expires. `SYNAPSE_LEADER_RENEW`, one retry of a fifth of it, and those three must add up to less than `SYNAPSE_LEADER_TERM`; the worker refuses to start otherwise. |
| `SYNAPSE_WORKER_CONCURRENCY` | `1` | Durable queue claim loops per `synapse-worker` process; must be from 1 through 64. Jobs remain active on every worker, while maintenance sweepers are leader-gated when election is enabled. |
| `SYNAPSE_WORKER_DRAIN_TIMEOUT` | `60s` | Drain deadline `D`. On SIGTERM the worker stops claiming at once, and a job in flight keeps its heartbeat and limits for up to this long. A job that finishes in time completes normally. When `D` passes, the worker cancels the run, which kills the tool's process group, and releases the job through its fence without spending a delivery attempt. Losing the lease cancels the run at once. With `D` of zero (the API's in-process workers) shutdown cancels the run plainly and the result is accounted as before: a retryable result is retried without spending an attempt, and any other error fails the attempt. Must be positive, and `D` plus `SYNAPSE_WORKER_CLEANUP_TIMEOUT` must be less than 85s: the 90s stop timeout of the shipped systemd unit and Helm chart minus a 5s exit margin. The worker refuses to start otherwise. See [deployment](deployment.md#worker-shutdown-and-drain). |
| `SYNAPSE_WORKER_CLEANUP_TIMEOUT` | `20s` | Cleanup bound `C`: how long the worker waits for a run it cancelled, on drain expiry or lease loss, to stop. A run that outlives it publishes nothing and stops the whole process: every other claim loop drains under the same bounds, the shutdown steps run, and the process exits with status 1. Its claim recovers through its lease. Must be positive. |
| `SYNAPSE_WORKER_PROFILE` | `all` | `control` claims every data-only kind (integrations, assessment lifecycle, ownership routing, notifications, vulnerability intelligence) and runs the control singletons under its own `-worker-control-maintenance` lease (`-worker-control-owner` under `SYNAPSE_SINGLETON_OWNER=control`), which does not exclude the legacy profiles' lease, so stop `all`, `integrations` and `lifecycle` workers before starting it; it never builds a sandbox or asks for an egress grant. `execution` claims only the kinds that run a tool (`sca`, `recon`, `dast_run`, `cspm`, `agent`), requires the sandbox and the grant authority, and campaigns for no lease. The two sets are disjoint and complete; `docs/guide/background-ownership.md` lists every owner. `all` initializes hardened scanner handlers, captures ownership source evidence and requires the production sandbox. `all` and `integrations` both build and deliver scheduled document reports when notifications are enabled. `integrations` claims external-integration and enabled notification jobs, reads verified stored report data through fail-closed dispatch-only scan ports, and does not claim scan, recon, or assessment-lifecycle work. `lifecycle` claims Assessment comparison and closure-report jobs and, when ownership is enabled, also dispatches and consumes data-only ownership routing jobs. `notifications` claims only notification delivery, contact verification, and personal email/Slack/Teams jobs. It requires `SYNAPSE_NOTIFICATIONS_ENABLED=true` and the stable `SYNAPSE_VAULT_MASTER_KEY` shared with the API before it claims work. The three data-only profiles do not construct executable-tool handlers or require sandbox support. Notification maintenance uses its own leader lease; delivery and source idempotency remain in the shared tenant-scoped stores. |
| `SYNAPSE_WORKER_LAUNCH_GATE` | `enforce` in production, `report` elsewhere | Mode of the launch gate that `execution` and `all` workers run before their first claim. `enforce` exits with status 3 when a check fails, so the host never claims. `report` logs the failures and claims anyway; production refuses it, and any other value is refused everywhere. See [deployment](deployment.md#worker-launch-gate). |
| `SYNAPSE_WORKER_LAUNCH_UNITS` | (none) | Comma-separated systemd units the launch gate requires `active`. Names must end in a unit type such as `.service` and may not start with `-`; at most 16 units. Empty skips the unit check, as on Kubernetes. The native package lists the three units `synapse-worker.service` requires. |
| `SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS` | (none) | Extra tools the launch gate requires present and matching their `SYNAPSE_TOOL_HASHES` pin when one exists, as absolute paths or bare names resolved on PATH the way the sandbox runner resolves them. The gate already derives the binaries of every enabled engine from their `*_BIN` settings; list only tools without an enable switch. The native package lists the recon tools `subfinder,httpx,naabu`. |
| `SYNAPSE_SANDBOX_CHECK_BIN` | `/opt/synapse/synapse-sandbox-check` | The conformance helper the launch gate runs with `-mode=full -strict`. Must be absolute; it is always a mandatory dependency of the gate, and in production with a non-empty `SYNAPSE_TOOL_HASHES` it must be pinned there. |
| `SYNAPSE_WORKER_LAUNCH_READY_FILE` | (none) | Absolute path of the file the worker writes once its launch gate passed, or, for a data-only role (`control`, `integrations`, `lifecycle`, `notifications`), once its composition succeeded and right before its first claim. The worker removes it at start and writes nothing when a check fails, in `report` mode too. The Helm chart sets it to `worker.startupProbe.launchReadyFile` and its startupProbe tests the file. The native package sets `/run/synapse/launch-ready`, which `synapse-asg-lifecycle.service` waits on before it completes the Auto Scaling launch hook. Empty writes nothing. See [deployment](deployment.md#worker-launch-gate). |
| `SYNAPSE_WORKER_DB_WAIT_TIMEOUT` | `10m` | How long the worker retries its database setup at startup (connect, migrations, RLS role check), and then its object store check when `SYNAPSE_BLOB_ENDPOINT` is set, before it exits with status 75. It claims nothing while it waits; retries back off from 1s to 30s with jitter. Between `0` (one attempt) and `1h`; production refuses less than `10m`, which keeps a shared database outage from exhausting every host's systemd start limit. See [deployment](deployment.md#worker-bounded-restarts-and-host-health). |
| `SYNAPSE_INTEGRATION_SCHEDULER_ENABLED` | `false` | Dispatch due external-integration polls. Requires PostgreSQL and `SYNAPSE_LEADER_ENABLED=true`; startup fails closed otherwise. |
| `SYNAPSE_INTEGRATION_SCHEDULER_POLL` | `1m` | Interval for checking enabled integrations whose provider poll is due. |
| `SYNAPSE_INTEGRATION_SCHEDULER_DISPATCH_LIMIT` | `10` | Maximum integration poll operations created per scheduler tick. |
| `SYNAPSE_INTEGRATION_SCHEDULER_MAX_QUEUE_DEPTH` | `100` | Stop integration dispatch when the durable queue reaches this aggregate depth. |
| `SYNAPSE_ACCURACY_EVAL_INTERVAL` | `0` (off) | Interval at which the leader worker runs the detection-accuracy regression over the golden corpus and persists a run for the console trend. Zero disables it. |
| `SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK` | `false` | Operator gate allowing tenant administrators to request private-address Jenkins origins. Keep off unless internal egress is explicitly approved; loopback, link-local, metadata, CGNAT, 6to4, and well-known NAT64 ranges remain blocked. Turning it off also stops integrations saved while it was on from reaching private addresses. |
| `SYNAPSE_INTEGRATION_HOST_ALLOWLIST` | (unset) | Comma-separated hosts that self-hosted integrations (Jenkins) may be saved with and connect to: `host`, `host:port`, `*.domain` (subdomains only, not `domain` itself), or an IP literal (`[2001:db8::1]:8443` with a port). Unset allows any public host. When set, a tenant cannot save an endpoint on another host, and an integration saved before the list changed is refused before it connects. SaaS providers such as Azure Pipelines pin their vendor host and are not affected. An invalid entry stops startup. Leaving it unset lets any tenant administrator point the control plane at any public host. Source-control connectors are stricter: a connector's self-hosted API base (GitHub Enterprise Server, self-managed GitLab) is accepted only when its host is listed here, and is refused while the list is unset (see [Self-hosted forges](#self-hosted-forges-github-enterprise-server-self-managed-gitlab)). |
| `SYNAPSE_INTEGRATION_PRIVATE_CIDRS` | (unset) | Comma-separated private-use CIDRs (inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`) that private-network integrations are limited to. It only narrows `SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK`, and setting it without that switch stops startup. Unset lets a private-network integration reach any private-use address. |
| `SYNAPSE_VULNERABILITY_SCHEDULER_ENABLED` | `false` | Dispatch due vulnerability-source syncs and recover stale runs. PostgreSQL deployments must also enable leader election. |
| `SYNAPSE_VULNERABILITY_SCHEDULER_POLL` | `1m` | Scheduler polling interval. |
| `SYNAPSE_VULNERABILITY_SCHEDULER_STALE_AFTER` | `30m` | Age after which a queued/running sync is eligible for checkpoint-based recovery. |
| `SYNAPSE_VULNERABILITY_SCHEDULER_JITTER_PERCENT` | `10` | Stable per-source cadence jitter, from 0 through 100 percent. |
| `SYNAPSE_VULNERABILITY_SCHEDULER_DISPATCH_LIMIT` | `10` | Maximum new source runs dispatched per scheduler tick. |
| `SYNAPSE_VULNERABILITY_SCHEDULER_MAX_QUEUE_DEPTH` | `100` | Stop dispatching when the vulnerability-sync queue reaches this depth. |
| `SYNAPSE_VULNERABILITY_SCHEDULER_RECOVERY_LIMIT` | `10` | Maximum stale runs recovered per scheduler tick. |
| `SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED` | `false` | Permit provider sync execution. This global gate also blocks already queued runs after rollback. |
| `SYNAPSE_VULNERABILITY_INLINE_WORKER_ENABLED` | `false` | Let `synapse-api` consume only vulnerability sync and reconciliation jobs in a PostgreSQL deployment. Intended for an explicit local/single-process topology; leave off when a separate worker consumes those jobs. These data-only handlers execute no target code and do not replace the sandboxed scan worker. |
| `SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_INTERVAL` | `0` (off) | Above zero, turns on the leader-gated cadence-driven sync scheduler: every interval one worker enqueues each source whose last successful sync is older than its Cadence and reclaims stranded runs. Needs `SYNAPSE_VULNERABILITY_PROVIDER_SYNC_ENABLED` and `SYNAPSE_LEADER_ENABLED`. |
| `SYNAPSE_VULNERABILITY_SYNC_STALE_AFTER` | `2h` | A queued/running sync run older than this is reclaimed by the scheduler's stale-recovery sweep. |
| `SYNAPSE_VULNERABILITY_SYNC_SCHEDULER_DISPATCH_LIMIT` | `16` | Maximum syncs enqueued (and stale runs recovered) per scheduler tick. |
| `SYNAPSE_VULNERABILITY_SOURCE_ALLOW_PRIVATE_NETWORK` | `false` | Permit a vulnerability source to reach RFC1918 addresses. A source is a URL the control plane fetches on a schedule, so leaving this off keeps whoever can write a source from probing the operator's own network. Loopback, link-local and carrier-grade NAT ranges stay blocked either way. |
| `SYNAPSE_VULNERABILITY_OCCURRENCE_WRITES_ENABLED` | `false` | Permit tenant-scoped occurrence mutations for allowlisted tenants. |
| `SYNAPSE_VULNERABILITY_FINDING_PROJECTION_ENABLED` | `false` | Permit machine-owned finding projection updates for allowlisted tenants. |
| `SYNAPSE_VULNERABILITY_ACTIONS_ENABLED` | `false` | Permit risk-change action creation for allowlisted tenants. |
| `SYNAPSE_VULNERABILITY_NOTIFICATIONS_ENABLED` | `false` | Permit notification-outbox writes for allowlisted tenants. |
| `SYNAPSE_VULNERABILITY_DRY_RUN_ENABLED` | `true` | Persist reconciliation diffs and counts without occurrence, finding, action, or notification mutations. |
| `SYNAPSE_VULNERABILITY_TENANT_ALLOWLIST` | empty | Comma-separated tenant IDs allowed to use tenant-scoped gates and dry-run; `*` enables every tenant. Empty fails closed. |
| `SYNAPSE_VULNERABILITY_MAINTENANCE_INTERVAL` | `0` (off) | Leader-gated interval for audited vulnerability retention passes. A positive interval still performs dry-runs unless deletion is separately enabled. |
| `SYNAPSE_VULNERABILITY_MAINTENANCE_DELETE_ENABLED` | `false` | Opt in to bounded deletion/clearing of eligible data. Requires a positive maintenance interval and a database role with global RLS visibility. |
| `SYNAPSE_VULNERABILITY_RAW_PAYLOAD_RETENTION` | `720h` | Age for non-current provider raw payload clearing; normalized current evidence is preserved. |
| `SYNAPSE_VULNERABILITY_SYNC_RUN_RETENTION` | `4320h` | Age for terminal sync runs that have no observation or revision references. |
| `SYNAPSE_VULNERABILITY_RESOLVED_OCCURRENCE_RETENTION` | `2160h` | Age for resolved/withdrawn occurrences with no finding, risk, legal hold, current-inventory, or pending-work reference. |
| `SYNAPSE_VULNERABILITY_UNREFERENCED_ADVISORY_RETENTION` | `720h` | Age for rejected/withdrawn advisories that have no aliases, observations, revisions needed by runs, tenant checkpoints, workflows, or pending reconciliation. |
| `SYNAPSE_VULNERABILITY_MAINTENANCE_BATCH_SIZE` | `1000` | Per-category upper bound for one maintenance pass; values above 1000 are rejected. |
| `SYNAPSE_SLA_ENABLED` | `false` | Enable versioned risk-based remediation deadlines, immutable assessment history, human-only lifecycle transitions, and continuous-intelligence reassessment. See [Remediation SLA governance](sla-governance.md). |
| `SYNAPSE_ASSESSMENT_CYCLE_API_ENABLED` | `false` | Atomically create initial Assessment Cycles and enable tenant-scoped lifecycle, Re-test, list, and archive APIs. Create/archive requests require `Idempotency-Key`; archive also requires `If-Match`. |
| `SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_ENABLED` | `false` | Enable the independently gated new-Assessment Cycle/root dual-write path after schema readiness and tenant rollout checks. |
| `SYNAPSE_ASSESSMENT_CYCLE_DUAL_WRITE_TENANTS` | empty | Comma-separated tenant allowlist for Cycle dual-write; `*` enables all tenants. Required when the dual-write gate is enabled. |
| `SYNAPSE_ASSESSMENT_SNAPSHOT_ENABLED` | `false` | Enable immutable Assessment Snapshot generation and reads. |
| `SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_ENABLED` | `false` | Enable finding Identity/Observation and Comparison shadow generation without changing legacy reads. Requires Snapshot generation. |
| `SYNAPSE_ASSESSMENT_IDENTITY_COMPARISON_SHADOW_TENANTS` | empty | Comma-separated tenant allowlist for Identity/Observation and Comparison shadow generation; `*` enables all tenants. Required when shadow generation is enabled. |
| `SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_ENABLED` | `false` | Require a finalized default Snapshot before Assessment completion for an explicit rollout cohort. Disabled preserves legacy completion behavior. |
| `SYNAPSE_ASSESSMENT_SNAPSHOT_COMPLETION_TENANTS` | empty | Comma-separated Snapshot-completion enforcement allowlist; it must be a subset of the lifecycle-read allowlist. |
| `SYNAPSE_ASSESSMENT_LIFECYCLE_READ_ENABLED` | `false` | Enable lifecycle read projections after backfill and integrity verification. |
| `SYNAPSE_ASSESSMENT_LIFECYCLE_READ_TENANTS` | empty | Comma-separated tenant allowlist for lifecycle reads; must be a subset of the shadow-generation allowlist. |
| `SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_ENABLED` | `false` | Make lifecycle UI the default; startup rejects this unless lifecycle reads are enabled. |
| `SYNAPSE_ASSESSMENT_LIFECYCLE_UI_DEFAULT_TENANTS` | empty | Comma-separated tenant allowlist for lifecycle UI; must be a subset of the lifecycle-read allowlist. |
| `SYNAPSE_ASSESSMENT_CLOSURE_REPORT_ENABLED` | `false` | Enable closure and report paths; requires lifecycle reads, Snapshots, and Identity/Comparison generation. |
| `SYNAPSE_ASSESSMENT_MIGRATION_BATCH_SIZE` | `500` | Rows per committed lifecycle migration/backfill batch; maximum `2000`. |
| `SYNAPSE_ASSESSMENT_PROCESS_TENANT_JOBS` | `4` | Maximum tenants processed concurrently by one lifecycle runner process; maximum `4`. |
| `SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_WARNING` | `500` | Per-tenant queued/generating Comparison warning threshold; maximum `500`. |
| `SYNAPSE_ASSESSMENT_COMPARISON_BACKLOG_HARD_LIMIT` | `1000` | Per-tenant Comparison rollout gate; must be at least the warning threshold and no more than `1000`. |
| `SYNAPSE_DAST_RATE_PER_SEC` | `5` | DAST crawler request rate. |
| `SYNAPSE_DAST_CONCURRENCY` | `4` | DAST crawler concurrency. |
| `SYNAPSE_DAST_MAX_DEPTH` | `8` | Maximum crawl depth. |
| `SYNAPSE_DAST_MAX_PAGES` | `2000` | Maximum pages crawled. |
| `SYNAPSE_DAST_MAX_WALL_CLOCK` | `30m` | Maximum crawl wall-clock. |
| `SYNAPSE_DAST_HELPER_BIN` | `synapse-dast-helper` | Sandboxed DAST helper binary. |
| `SYNAPSE_DAST_ACTIVE_ENABLED` | `false` | Opts a non-production API into the active DAST check suite. Production refuses the suite even when set (ADR 0008). See [DAST scanning](dast.md). |

Engagement authorization-window notices use each rule's `lead_time_seconds`.
Only draft or active standalone engagements with the selected future authorization
boundary are eligible. Start and end boundaries are independent; an absent opposite
boundary does not suppress a notice. Scheduling and relevance checks use UTC instants,
while the stored time zone remains a display fact. A rescheduled boundary has a new
source identity; queued notices for the old boundary are cancelled before sending.
Choose a lead time that covers both the source-poll interval and delivery backlog.

Finding mentions require explicit canonical `mention_user_ids` (at most ten unique
users); plain `@name` text never selects recipients. Mention notices are personal and
cannot fan out to shared channels. Approval recipients retain their captured reviewer
membership, with current permissions checked again before personal delivery.
Evidence-chain failures remain critical mandatory administrator notices, even with
personal preferences disabled; recording an alert does not permit a broken-chain report.


## Recon and execution sandbox (sandbox required in production)

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_SANDBOX_ENABLED` | `false` | Run tool execution and acquisition in the bubblewrap sandbox. Production requires `true`; if bubblewrap is missing, startup fails closed. Kernel egress enforcement additionally needs `net.ipv4.ip_forward=1` on the host: the sandbox namespace reaches the network over a veth, and with forwarding off the kernel drops every packet leaving it, so a destination the policy allows is as unreachable as one it denies. The egress probe refuses rather than enabling enforcement that blocks everything. |
| `SYNAPSE_SANDBOX_MEM_MAX` | `536870912` | Per-run memory limit in bytes. |
| `SYNAPSE_SANDBOX_PIDS_MAX` | `256` | Per-run pid limit. |
| `SYNAPSE_TOOL_HASHES` | (TOFU) | Authoritative sha256 pins. The sandbox refuses a binary whose hash does not match. |
| `SYNAPSE_RECON_TIMEOUT` | `3m` | Per-run recon timeout. |
| `SYNAPSE_RECON_CONCURRENCY` | `3` | Recon worker pool size. |
| `SYNAPSE_RECON_ALLOW_CAPABILITY_SENSITIVE` | `false` | Permit tools that need raw sockets. |
| `SYNAPSE_TOOL_EXECUTION_MODE` | (role default) | Explicit process execution posture: `dispatch-only`, `worker`, or `in-process`. Production `synapse-api` defaults to `dispatch-only` and refuses `in-process`, so untrusted tools run only on `synapse-worker`; `dispatch-only` requires PostgreSQL. Leave unset unless overriding the role default. |
| `SYNAPSE_RECON_VIA_WORKER` | `false` | Route recon through the durable queue to synapse-worker. Requires PostgreSQL. |

## Signed egress grants (native worker tier)

Scoped network access for an untrusted process is authorized by the control plane, not by the
worker. The API signs a short-lived grant bound to the exact process and namespace; a root-owned
broker verifies it and configures that namespace before the sandboxed child is released. The
signing seed stays in the control plane and the broker holds only the public verification key. See
[Deployment](deployment.md) and [Security](security.md).

Set the issuer variables on `synapse-api` and the client variables on `synapse-worker`.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_EGRESS_GRANT_AUTHORITY_ADDR` | (none) | API: listen address for the machine-only grant listener, for example `:8082`. Publish it through a private TLS load balancer reachable only from the worker security group, never through the browser ingress. |
| `SYNAPSE_EGRESS_GRANT_ISSUER_TOKEN` | (none) | API: bearer credential the worker machine identity presents to the grant listener. Keep it distinct from `SYNAPSE_API_TOKEN` so a worker holds no human API authority. Never logged. |
| `SYNAPSE_EGRESS_GRANT_SIGNING_SEED` | (none) | API: Ed25519 seed that signs grants. Rotate in two phases so in-flight grants stay verifiable. Never logged. |
| `SYNAPSE_EGRESS_GRANT_AUTHORITY_URL` | (none) | Worker: private HTTPS URL of the grant listener. |
| `SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN` | (none) | Worker: machine bearer credential for the grant listener. Never logged. |
| `SYNAPSE_EGRESS_BROKER_SOCKET` | (none) | Worker: path to the root-owned broker's Unix socket. The protocol carries only a run id and canonical CIDR/port rules; it has no command or argv field. |

## AI agent orchestration (off by default)

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_AGENT_ENABLED` | `false` | Turn on the agent orchestrator. |
| `SYNAPSE_LLM_BASE_URL` | (none) | OpenAI-compatible Chat Completions endpoint. |
| `SYNAPSE_LLM_API_KEY` | (none) | Provider key. Never logged. |
| `SYNAPSE_LLM_PROVIDER` | `openai-compatible` | Explicit provider identity retained for audit and separation-of-duties checks. |
| `SYNAPSE_LLM_MODEL` | (none) | Required when the agent is enabled. |
| `SYNAPSE_LLM_TIMEOUT` | `60s` | Per-request timeout. |
| `SYNAPSE_AGENT_APPROVAL_MODE` | `manual` | Human-in-the-loop approval: manual, filter, or auto. |
| `SYNAPSE_AGENT_APPROVAL_TIMEOUT` | `30m` | Fail-closed approval timeout. A decision made after the window is refused with a conflict and the action is denied on timeout, whether or not the sweeper has run. |
| `SYNAPSE_AGENT_MAX_STEPS` | `16` | Per-run step bound. |
| `SYNAPSE_AGENT_TOKEN_BUDGET` | `0` | 0 means unbounded. |
| `SYNAPSE_AGENT_MAX_DURATION` | `10m` | Per-run duration bound. |
| `SYNAPSE_AGENT_VIA_WORKER` | `false` | Durable agent on synapse-worker. Requires the recon worker and PostgreSQL. |

## AI analysis brain (opt-in, best-effort)

`SYNAPSE_JUDGMENTS_ENABLED` (on by default) is the prerequisite for the analyzers that mint judgments.
All are best-effort and no-op without inputs. Set a flag to `false` to opt out.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_JUDGMENTS_ENABLED` | `true` | Judgment lifecycle routes (verify, accept, list). |
| `SYNAPSE_SAST_ENABLED` | `true` | Pattern SAST in the scan pipeline. |
| `SYNAPSE_REACHABILITY_ENABLED` | `true` | Call-graph reachability proof (Go, Tier-2). Needs judgments. |
| `SYNAPSE_REACHABILITY_BUILDER` | `owned` | Reachability call-graph producer: `owned` (go/ssa, default) or `govulncheck`. |
| `SYNAPSE_PYREACH_ENABLED` | `true` | Python import-reachability (Tier-1 direct dead-dependency → OpenVEX). Default ON. Needs judgments. |
| `SYNAPSE_PYREACH_TIER2_ENABLED` | `false` | Python semantic call-graph reachability (Tier-2). Requires Python Tier-1 and `synapse-ast`. |
| `SYNAPSE_TAINT_ENABLED` | `false` | Go call-graph taint proposals. Needs judgments and the target-compilation sandbox. |
| `SYNAPSE_PYTAINT_ENABLED` | `true` | Python value-flow taint proposals (default-on when synapse-ast resolves). Needs judgments and `synapse-ast`; source-only, so the sandbox is optional. |
| `SYNAPSE_JSTAINT_ENABLED` | `false` | JavaScript/TypeScript value-flow taint proposals (OFF by default). Needs judgments and `synapse-ast`; source-only, so the sandbox is optional. |
| `SYNAPSE_JAVATAINT_ENABLED` | `false` | Java value-flow taint proposals (OFF by default). Needs judgments and `synapse-ast`; source-only, so the sandbox is optional. |
| `SYNAPSE_TAINT_RULES_FILE` | empty | Optional YAML file of custom Python and JavaScript taint rules (`python.sources` / `python.sinks` and `js.sources` / `js.sinks`) merged additively into the built-in catalogs at startup. A custom source/sink is import-anchored (`modules` + `names`); a sink also names a taint `class`, a `cwe`, a `rule` id, and a zero-based `argument`. Custom rules only ADD detection (a new source or sink); there are no custom sanitizers, so they cannot suppress a built-in flow. A malformed or invalid file fails startup rather than silently dropping rules. |
| `SYNAPSE_CROSSCHECK_ENABLED` | `true` | Detection-source disagreement judgments. |
| `SYNAPSE_SBOM_CROSSCHECK_ENABLED` | `false` | Dual-producer SBOM cross-check: a second producer runs beside the primary and components only one emits become ungated judgments for review. Opt-in, because the owned parsers are the primary producer and the only second producer is Syft, so enabling it makes the deployment depend on a Syft binary. |
| `SYNAPSE_GOMODGRAPH_ENABLED` | `true` | Transitive Go dependency edges via `go mod graph`. |
| `SYNAPSE_WRITEUP_DRAFTS_ENABLED` | `false` | Agent write-up draft tool. A distinct human signs off. |

## Additional operator settings

The settings below are intentionally grouped by owning process. They are real operator controls even
when they are used only by a CLI, helper, or optional subsystem.

### SIEM streams

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_SIEM_ENABLED` | `true` | Set `false` on every API and worker replica to stop incident capture and SIEM sends. Pausing one sink does not stop capture. Events written while capture is off are not in the live partition; a historical backfill can still copy identities that were never captured. |
| `SYNAPSE_SIEM_PUBLIC_BASE_URL` | empty | Optional absolute `https` console origin, with no path, added to exported SIEM records as a deep link. Empty omits links. It does not fall back to `SYNAPSE_PUBLIC_BASE_URL`, because that console builder can include a deployment prefix and uses different routes. |

Microsoft Sentinel credentials are configured per sink, not through a process
environment variable. Store the Entra client credential as the sink's sealed
one-line JSON secret with `tenant_id`, `client_id`, and `client_secret`.
Use an Azure public-cloud Logs Ingestion endpoint under
`*.ingest.monitor.azure.com` and a target of
`dcr-<immutable-id>/Custom-<stream>`. The driver uses the public Azure
Monitor audience and never serializes that credential back through the SIEM
API. Private Link DCEs are intentionally unsupported because SIEM egress
rejects private addresses.

### GitHub push and pull-request hooks (#1451)

Create a `github` integration and bind it to **exactly one existing Git-backed Project**. With inbound webhooks enabled, an administrator then calls `POST /api/v1/integrations/{id}/inbound-webhook` with a 32-128 byte `secret` in the JSON request body. Use that same secret when configuring the webhook in GitHub. Synapse seals the secret immediately and never returns it in an API response. The response contains only the opaque relative `path`, version and rotation metadata. Provisioning may be done while the integration is disabled; configure the GitHub hook first, then enable the integration when it is ready to accept deliveries. A later call with a new secret keeps the same path and rotates the sealed secret, accepting the immediately previous secret only during the bounded overlap. The runtime database role still has no direct DML on the routing registry: provision and rotation go through tenant-bound SECURITY DEFINER functions, and the mutation plus its audit record share one tenant transaction.

Configure the GitHub webhook for **push** and **pull_request** events, point it at the deployment's public HTTPS origin plus the returned path, and use the same caller-supplied secret. Synapse requires one `X-GitHub-Delivery` value and deduplicates that delivery durably across API replicas; a replay is acknowledged with `202` without creating another scan. A receiver failure releases the claim so GitHub can retry instead of silently losing the scan.

For a push, Synapse accepts only the event kind, branch ref and 40- or 64-hex commit SHA needed to select the scan. For a pull request, only `opened`, `reopened`, `synchronize` and `ready_for_review` trigger scans. **The repository/clone URL in the provider payload is never used**: the target URL always comes from the Project's persisted `source_binding`, and the scan fetches the exact signed-event commit instead of a mutable branch head. Deleted pushes and other GitHub event/action types are acknowledged without scanning.

A pull request whose GitHub head repository is a fork is treated as untrusted source. Its acquisition path hard-disables SCM connector credentials even when the tenant has a matching connector, and its scan disables Maven, Gradle, npm, manifest and Go dependency-graph command execution. Static source/SBOM analysis still runs. This prevents fork-controlled code from causing a tenant source-control token to be presented or a repository build/dependency command to execute.

Provider receivers receive only the authenticated tenant/owner context and the bounded provider event. Request logs and metrics contain no raw path IDs, credentials or tenant IDs.

## Observability

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_METRICS_ENABLED` | `false` | Expose Prometheus metrics on a SEPARATE listener (`SYNAPSE_METRICS_ADDR`). Off by default; the listener is never bearer-protected and is never itself instrumented. Every `synapse-worker` role opens its own listener with the role-labelled worker series; with notifications enabled it also exposes worker-owned delivery metrics. |
| `SYNAPSE_METRICS_ADDR` | `127.0.0.1:9090` | Metrics listener address. Loopback-only by default; widen it only onto a private scrape network, never a public interface. |
| `SYNAPSE_ACCESS_LOG_ENABLED` | `true` | Emit one structured `http access` log event per request (method, matched route, status, latency, request id, and (once authenticated) the resolved principal id). Never logs raw paths, query strings, headers, bodies, tenant ids, remote addresses, user agents, or secrets. |

Metric names and label cardinality:

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `synapse_http_requests_total` | counter | `method`, `route`, `status_class` | Total HTTP requests. `route` is the matched `net/http` `ServeMux` pattern (e.g. `GET /api/v1/engagements/{id}`), never the raw path, path *values* collapse into one bounded label. An unmatched request reports `route="unmatched"`. `status_class` is `2xx`/`3xx`/`4xx`/`5xx`. |
| `synapse_http_request_duration_seconds` | histogram | `method`, `route`, `status_class` | Request handling latency. |
| `synapse_job_queue_queued` | gauge | none | Aggregate queued durable jobs, across every tenant. Present only when the configured job queue supports aggregate stats (Postgres and in-memory both do). |
| `synapse_job_queue_in_flight` | gauge | none | Aggregate claimed/in-flight durable jobs, across every tenant. |
| `synapse_job_queue_oldest_active_age_seconds` | gauge | none | Age of the oldest still-queued-or-claimed job (`ports.JobStats.OldestActiveAt`), `0` when the queue is empty. |
| `synapse_job_queue_scrape_errors_total` | counter | none | Failed attempts to read aggregate durable job queue stats for a scrape. The three `synapse_job_queue_*` gauges above are omitted from that scrape (never a stale or bogus value) when this increments. |
| `synapse_notification_worker_sent_total` | counter | `channel_type`, `provider` | Committed successful notification delivery attempts, emitted by the worker only. |
| `synapse_notification_worker_failed_total` | counter | `channel_type`, `provider` | Committed unsuccessful attempts, including retryable ones. |
| `synapse_notification_worker_dead_lettered_total` | counter | `channel_type`, `provider` | Committed terminal delivery transitions observed by the worker. |
| `synapse_notification_worker_delivery_duration_seconds` | histogram | `channel_type`, `provider` | Attempt duration excluding durable queue wait. |
| `synapse_notification_worker_oldest_pending_age_seconds` | gauge | `channel_type`, `provider` | Oldest pending/retrying delivery across RLS-scoped tenants (0 if none). Omitted when any tenant read fails. |
| `synapse_notification_worker_pending_scrape_error` | gauge | none | 1 if aggregate backlog read failed, otherwise 0. |
| `synapse_notification_worker_template_fallback_total` | counter | `channel_type`, `provider` | Committed attempts that rendered built-in title/summary fallback content. |
| `synapse_sca_scan_duration_seconds` | histogram | `outcome` | Completed synchronous or asynchronous SCA execution duration. For an async scan, measured from worker execution start, not from `StartScan`/enqueue time. Queue failures, dead letters, stale sweeps, and blocked gates do not record a duration. |
| `synapse_sca_scan_outcomes_total` | counter | `outcome` | Terminal SCA outcomes: `success`, `failed`, or `blocked`. Queue failures, dead letters, and stale sweeps count as `failed` without a duration. `blocked` is recorded only for an execution-gate denial reached after a genuine scan attempt, never for a pre-gate validation failure. |
| `synapse_finding_lineage_operations_total` | counter | `outcome`, `method`, `reason` | Finding correlation and human-review outcomes. Every label is reduced to a fixed allowlist. |
| `synapse_finding_lineage_backfill_items_total` | counter | `outcome` | Backfill item outcomes: `observation_created`, `provisional_candidate_created`, `skipped`, or `unknown`. |
| `synapse_finding_lineage_backfill_runs_total` | counter | `state` | Backfill terminal states: `completed`, `cancelled`, `failed`, or `unknown`. |
| `synapse_assessment_comparison_operations_total` | counter | `status`, `mode`, `reason` | Comparison generation outcomes with allowlisted status, mode, and reason values. |
| `synapse_assessment_comparison_backlog` | gauge | `tenant_id`, `state` | Per-tenant queued, generating, failed, and dead-lettered Comparison backlog used by rollout gates. |
| `synapse_assessment_comparison_oldest_active_age_seconds` | gauge | `tenant_id` | Age of the oldest queued or generating Comparison for a tenant. |
| `synapse_assessment_comparison_generation_duration_seconds` | histogram | `tenant_id`, `mode`, `status`, `fingerprint_version`, `risk_model_version`, `item_count_band` | Worker generation latency; item counts are reduced to bounded bands. |
| `synapse_assessment_relationship_candidates_total` | counter | `outcome`, `confidence` | Historical relationship candidate generation outcomes. |
| `synapse_assessment_relationship_decisions_total` | counter | `action`, `outcome` | Relationship review decision outcomes. |
| `synapse_assessment_closure_reports_total` | counter | `outcome`, `reason` | Deterministic closure-report generation outcomes with bounded reasons. |

Only the explicitly documented Assessment Comparison rollout series carry `tenant_id`; access logs and every other metric omit tenant, engagement, target, raw path, and free-form error text. All non-tenant label values are fixed allowlists or bounded bands.

Worker role metrics (#1559 section 6). Every `synapse-worker` role opens the listener when
`SYNAPSE_METRICS_ENABLED=true`, before its database wait, and every series below carries a constant
`role` label: `control`, `execution`, `all`, `integrations`, `lifecycle` or `notifications`. `kind` is a
registered job kind (the union of the control and execution kind sets in
`internal/composition/workerroles`) or `other`; a queue row's kind never becomes a label by itself, and a
role exports kind series only for the kinds its handlers claim. Every other label is a closed set.

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `synapse_worker_claim_duration_seconds` | histogram | `role`, `outcome` | One queue claim call. `outcome` is `claimed`, `empty` or `error`; the `error` count is the claim failure rate. |
| `synapse_worker_jobs_claimed_total` | counter | `role`, `kind` | Jobs this process claimed. |
| `synapse_worker_runs_total` | counter | `role`, `kind`, `result` | Claimed jobs by outcome: `completed`, `retried` (released without an attempt), `failed` (requeued with backoff), `deadlettered`, `released` (drain deadline), `abandoned` (claim lost), `unsupported` (no handler), `cleanup_timeout`, `transition_failed` (the queue call after the run failed; the claim recovers by lease). |
| `synapse_worker_run_duration_seconds` | histogram | `role`, `kind` | Handler wall time, 0.1 s to 2 h buckets. |
| `synapse_worker_runs_in_flight` | gauge | `role`, `kind` | Runs whose handler is executing in this process. A run that outlives `SYNAPSE_WORKER_CLEANUP_TIMEOUT` stays counted, in phase `cleanup`, until the process exits. |
| `synapse_worker_runs_by_phase` | gauge | `role`, `phase` | In-flight runs by `running`, `draining` (claims stopped, within `SYNAPSE_WORKER_DRAIN_TIMEOUT`) and `cleanup` (cancelled, within `SYNAPSE_WORKER_CLEANUP_TIMEOUT`). |
| `synapse_worker_transition_errors_total` | counter | `role`, `kind`, `transition` | Publication and recovery calls that failed for a reason other than a lost claim: `heartbeat`, `complete`, `retry`, `fail`, `deadletter`, `release`, `deadletter_finalize` (the handler's `OnDeadLetter`). |
| `synapse_worker_ready` | gauge | `role` | 1 once composition and the launch gate ran (passed, or failed in report mode) and the claim loops started; 0 before, and from the moment claims stop, even if the loops start after it. |
| `synapse_worker_stopping` | gauge | `role` | 1 once SIGTERM or a stuck run stopped claims. |
| `synapse_worker_launch_gate_check` | gauge | `role`, `check`, `status` | 1 for each check's last status, 0 for the others. `check` is `units`, `broker`, `dependencies`, `sandbox` or `other`; `status` is `pass`, `fail`, `skip` or `other`. Only `execution` and `all` run the gate. An enforced failure exits the process, so this series shows a pass or a report-mode failure; an enforced failure is read from the journal and exit status 3. |
| `synapse_worker_singleton_leader` | gauge | `role` | 1 while this process holds its maintenance lease, as of the supervisor's last poll; 0 once it relinquishes the lease or stops. Always 0 on `execution` and with leader election off. |
| `synapse_worker_singleton_group_running` | gauge | `role` | 1 while this process runs its singleton group. |
| `synapse_worker_singleton_task_ends_total` | counter | `role`, `outcome` | Singleton tasks that ended while leading: `restarted`, `escalated` (the lease is relinquished) or `quarantined`. |

The SIEM and notification series register on the same worker registry and keep their own labels.
On an `execution` or `all` host, keep `SYNAPSE_METRICS_ADDR` on loopback and scrape through a local agent: a
sandboxed tool reaches the host's other addresses whenever its engagement scope covers them, so a
non-loopback listener is scrapeable by the tools the host runs. The worker logs a warning when such a role
listens beyond loopback.
Per-kind queue depth and oldest age are not exported by the worker: the aggregate
`synapse_job_queue_*` gauges come from the API listener, and a per-kind version would need one grouped
read per tenant per scrape on every worker replica. `synapse_worker_claim_duration_seconds` measures the
claim query, not queue wait. Counting each histogram bucket as a series, a role exports 34 series per
claimed kind plus one `other` set, and at most 72 fixed series; an `execution` worker with its 5 kinds
exports under 300.

Example Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: synapse-api
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

The metrics listener has no authentication of its own. Keep `SYNAPSE_METRICS_ADDR` on loopback or a private network reachable only by your scrape infrastructure; do not put it behind the same reverse-proxy path as the bearer-protected API, and do not widen it to a public interface. The API warns when a configured metrics listener is non-loopback. A co-located `synapse-worker` must use a different metrics port (for example `127.0.0.1:9091`); every worker role opens its listener when `SYNAPSE_METRICS_ENABLED=true`, so a worker that shares the API's environment file fails at start on the same port. Worker delivery metric labels are fixed to `webhook/generic`, `slack/slack`, `email/smtp`, `teams/teams`, `telegram/telegram`, `google_chat/google_chat`, `discord/discord`, `slack_bot/slack` or `other/other`, never tenant or destination data.

## Persistence

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_DB_DSN` | (in-memory) | Runtime PostgreSQL connection URL. Empty runs an in-memory dev store, so nothing is durable. |
| `SYNAPSE_DB_MIGRATION_DSN` | `SYNAPSE_DB_DSN` in development | Optional owner-level PostgreSQL DSN used only by `synapse-migrate`, separating migration authority from the least-privileged runtime DSN. In production it must use a database user distinct from the runtime DSN. The Helm chart gives it to the migration Job only; the API and the workers run without it. An API with live response execution and no owner DSN checks only that the runtime and halt-writer users differ, and `synapse-migrate` checks all three. |
| `SYNAPSE_DB_HALT_WRITER_DSN` | (none) | PostgreSQL DSN for the dedicated response halt-writer role. `synapse-api` opens this pool whenever `SYNAPSE_DB_DSN` is set and exits with `halt-writer database connect failed` when it cannot, because the kill switch (`POST /api/v1/redteam/halt`) writes response halt fences through it with live response execution on or off; the bundled Compose stacks and the kind smoke create a `synapse_halt` role for it. Its database user must differ from both migration and ordinary runtime users. Expose it only to the API and to `synapse-migrate`, which checks the three users apart and grants it only the fence, dispatch, and response-audit-intent privileges whenever it receives the DSN. The Helm migration Job always receives it. |
| `SYNAPSE_DB_AUTO_MIGRATE` | `true` in development | Long-running services apply embedded migrations only in development. Production requires `false`; run `synapse-migrate` first. Use backward-compatible, phased, migrate-first changes: the API accepts only an applied forward migration strictly above its embedded maximum and exposes a stale or divergent schema through `/readyz`; worker and MCP refuse startup until the schema is current because they have no readiness endpoint. |
| `SYNAPSE_DB_MAX_CONNS` | `32` | pgx pool maximum connections. |
| `SYNAPSE_DB_MIN_CONNS` | `0` | pgx pool minimum connections. |
| `SYNAPSE_DB_MAX_CONN_LIFETIME` | `1h` | Connection lifetime. |
| `SYNAPSE_DB_MAX_CONN_IDLE` | `30m` | Idle connection timeout. |

## Shared artifact store (S3 or MinIO)

When S3/MinIO is configured, the same object store retains evidence artifacts and Engagement source
packages uploaded from the UI. Uploaded packages accept non-empty `.zip`, `.tar`, `.tar.gz`, and `.tgz`
files up to 512 MiB compressed. API and worker processes must use the same endpoint and bucket.
Without an endpoint, evidence uses the non-durable development store, but uploaded source uses a
persistent filesystem root. Durable source metadata also requires PostgreSQL; an in-memory database
is not a restart-safe deployment even when archive files are retained.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_BLOB_ENDPOINT` | (none) | Host and port without a scheme. Empty uses in-memory evidence storage and filesystem storage for uploaded Engagement source. |
| `SYNAPSE_BLOB_ACCESS_KEY` | (none) | Object-store access key; provide through the deployment's secret-management mechanism. |
| `SYNAPSE_BLOB_SECRET_KEY` | (none) | Object-store secret key; never commit it to configuration or logs. |
| `SYNAPSE_BLOB_BUCKET` | `synapse-evidence` | Shared bucket for evidence artifacts and uploaded Engagement source packages. |
| `SYNAPSE_BLOB_USE_SSL` | `false` | Set true for HTTPS endpoints; use TLS for production object-store traffic. |
| `SYNAPSE_ENGAGEMENT_SOURCE_DIR` | OS user configuration directory + `synapse/engagement-sources` | Durable operator-owned source archive root when the blob endpoint is empty. Must be an absolute, non-root real directory, not a symlink. API and workers must use the same persistent volume and root; keep it outside scanned repositories and temporary workspaces. |

The filesystem adapter creates private directories/files and refuses unsafe roots or invalid object
paths. Do not treat this root as a disposable cache. Separate containers or hosts do not share their
default user configuration directories: mount the same retained volume and configure the path in each
process, or use S3/MinIO. Back up PostgreSQL and source objects consistently. Changing an existing
filesystem root or bucket does not migrate retained objects. Source reuse verifies the actual bytes;
metadata or SHA-256 alone cannot restore a missing archive. See the
[uploaded-source lifecycle](assessment-lifecycle-operations.md#uploaded-source-lifecycle) for immutable
versions, Re-test choices, legacy limitations and migrations `0159`/`0160`.

## Restore verification (synapse-verify-restore)

`synapse-verify-restore` is a read-only recovery tool. It reuses `SYNAPSE_DB_DSN` and the evidence
blob-store settings above, and requires a database identity that reads past row-level security, a
`BYPASSRLS` role or a superuser. The database owner does not qualify, because `evidence` and
`audit_log` force their policies on it. Any other role fails closed rather than reporting an empty
restore as intact.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_RESTORE_VERIFY_TIMEOUT` | `2m` | Maximum duration for one restore-verification run before it fails. |
| `SYNAPSE_RESTORE_VERIFY_EXPECTED_STATE` | (none) | Path to an independently captured expected-state manifest (audit head, per-engagement evidence heads and counts, expected applied migration versions). Equivalent to `--expected-state`. Without it a run reports `completeness: incomplete_no_expected_state`, because an emptied database cannot be distinguished from an intact one. |

## Custody, signing, and anchoring (required in production)

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_VAULT_MASTER_KEY` | (ephemeral) | AES-256 credential-vault master key, 64 hex chars or base64 of 32 bytes. Empty uses an ephemeral dev key, so stored secrets do not survive a restart. Never logged. |
| `SYNAPSE_EVIDENCE_SIGNING_SEED` | (ephemeral) | ed25519 seed attesting evidence and audit chain heads. Never logged. |
| `SYNAPSE_TSA_URL` | (none) | RFC-3161 timestamp authority for external anchoring. Empty leaves the chain signed but not anchored, still tamper-evident. |

## Software composition analysis

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_SBOM_PRODUCER` | `ownsbom` | `ownsbom` (default; detection-independent owned parsers across 23 ecosystems with dep-graph edges, so no third-party scanner binary is required) or `syft` (the pinned Syft binary, an opt-in cross-check). Set `syft` to roll back. |
| `SYNAPSE_SYFT_BIN` | `syft` | Syft executable, resolved on PATH. |
| `SYNAPSE_GRYPE_BIN` | `grype` | Grype executable. Missing means detection degrades to the live source only. |
| `SYNAPSE_GRYPE_DB_DIR` | (online) | Pin Grype's vulnerability database to a pre-synced directory for offline, reproducible scans. |
| `SYNAPSE_DETECTION_SOURCES` | (owned default) | Comma list selecting and ordering the vulnerability detection sources from `grype`, `osv`, `advisory-store` (Synapse's own advisory corpus). Empty selects the owned-only default: `osv` unless offline, then `advisory-store` when `SYNAPSE_OWNED_ADVISORY` (the default), with Grype dropped to an opt-in cross-check. Dropping Grype does not silently lower OS-package recall: the OS-distro coverage guard marks a scan not-confident when an OS-package's distro is not covered by the owned store and Grype is absent. When set it is authoritative, so an operator restores Grype with `osv,grype,advisory-store`. Unknown names fail closed at startup. |
| `SYNAPSE_STRICT_SOURCES` | `false` | Fail closed on a detection-source error. Default degrades: a source that errors (a transient OSV.dev outage, an advisory-store read blip) is skipped with a warning and the remaining sources still run, matching how Grype self-degrades when its binary or database is absent. |
| `SYNAPSE_SCAN_TIMEOUT` | `10m` | Per-scan timeout. 0 disables. |
| `SYNAPSE_FINDING_MIN_SEVERITY` | `info` | Lowest severity promoted to a finding: critical, high, medium, low, info. The default promotes everything; set `high` to tighten the floor and drop medium/low/info. |
| `SYNAPSE_MAX_WORKSPACE_BYTES` | `2147483648` | Maximum prepared workspace size. A bigger target or archive is rejected. |
| `SYNAPSE_LOCAL_SCAN_ROOTS` | (none) | Comma list of absolute directories a local scan target, a local image archive, a local engagement scope entry or a local project source may sit under. Empty refuses every local target: the engagement scope is written by the tenant it contains, so it cannot keep a tenant off the server's own disk. The roots apply to every tenant. A root may not be `/` and may not contain or sit inside a server data directory (project uploads, engagement sources, source artifacts, the scan cache, the audit file's directory). A root need not exist on the API host when only the workers mount it. Targets are judged after resolving symlinks. The CLI is not affected. |
| `SYNAPSE_ALLOW_PRIVATE_ACQUISITION_ORIGINS` | `false` | Admit a git or container registry origin that resolves to RFC 1918, CGNAT (`100.64.0.0/10`, which includes Tailscale) or IPv6 unique local space. Off by default, so a tenant cannot use the server to probe the operator's network. Set it when every tenant belongs to the organisation that runs the server and internal Git or registry hosts are scan targets. Loopback, link-local and cloud metadata addresses stay refused either way. |
| `SYNAPSE_OWNED_ADVISORY` | `true` | Match the SBOM against the owned advisory store, the default primary vulnerability source. Populate it first with `synapse-cli sync-advisories`; an empty store yields no findings, so a deployment that has not synced advisories should keep `osv`/`grype` in `SYNAPSE_DETECTION_SOURCES`. |
| `SYNAPSE_SYMBOL_OVERLAY_DIR` | (none) | Directory of curated advisory-id -> affected-symbol JSON files; the owned matcher merges these onto findings so non-Go / NVD-CSAF-only advisories can drive symbol reachability. Best-effort. |
| `SYNAPSE_JARHASH_ONLINE_ENABLED` | `false` | Recover the coordinate of a shaded or metadata-less JAR by its SHA-1. |
| `SYNAPSE_OSV_URL`, `SYNAPSE_OSV_BULK_URL`, `SYNAPSE_DEPSDEV_URL`, `SYNAPSE_KEV_URL`, `SYNAPSE_EPSS_URL` | (public) | Feed overrides for tests or mirrors. |
| `SYNAPSE_ALPINE_SECDB_URL` | `https://secdb.alpinelinux.org` | Base URL `sync-advisories --remote-secdb` ingests Alpine's apk advisories from. Point it at an internal mirror of the same layout for an air-gapped estate. |


### Database, project storage, and maintenance

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_DB_MIGRATION_DSN` | `SYNAPSE_DB_DSN` | Optional owner-level PostgreSQL DSN used only for embedded migrations. Use it to keep the runtime DSN least-privileged. |
| `SYNAPSE_PROJECT_UPLOAD_DIR` | `data/project-uploads` | Server-owned directory for uploaded project source bundles. |
| `SYNAPSE_PROJECT_ANALYSIS_COMPLETION_TIMEOUT` | `1m` | Maximum wait for project-analysis completion; non-positive values reset to one minute. |
| `SYNAPSE_APPROVAL_SWEEP_INTERVAL` | `1m` | Sweep interval for expired pending approvals. |
| `SYNAPSE_PROMOTION_RECONCILE_INTERVAL` | `1m` | Interval for deterministic promotion-rule reevaluation. |

### Advisory, NVD, and resolver access

Network-backed manifest resolution is disabled by default. When enabled, set the associated host
allowlist; an empty or overly broad allowlist must not become an implicit network policy.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_NVD_API_URL` | public NVD API | NVD API endpoint override for an approved mirror. |
| `SYNAPSE_NVD_API_KEY` | empty | NVD API key. Keep it in the process environment or secret manager; never put it in source. |
| `SYNAPSE_NVD_BUDGET` | `20s` | Per-request NVD enrichment budget. |
| `SYNAPSE_NVD_CVSS_DB` | empty | CLI path to an offline CVSS database built with `build-cvss-db`. |
| `SYNAPSE_MAVEN_RESOLVE_ENABLED` | `false` | Resolve Maven metadata from allowlisted repositories. |
| `SYNAPSE_MAVEN_REPO_HOSTS` | empty | Comma-separated Maven host allowlist. |
| `SYNAPSE_MAVEN_LOCAL_REPO` | platform default | Local Maven repository override. |
| `SYNAPSE_GRADLE_RESOLVE_ENABLED` | `false` | Resolve Gradle metadata. Requires an isolated Gradle home and approved hosts. |
| `SYNAPSE_GRADLE_HOME` | empty | Isolated Gradle user-home directory. |
| `SYNAPSE_GRADLE_HTTP_TIMEOUT_MS` | implementation default | Gradle HTTP timeout in milliseconds. |
| `SYNAPSE_NPM_RESOLVE_ENABLED` | `false` | Resolve npm manifests from allowlisted registries. |
| `SYNAPSE_NPM_REGISTRY_HOSTS` | empty | Comma-separated npm registry host allowlist. |
| `SYNAPSE_MANIFEST_RESOLVE_ENABLED` | `false` | Enable remaining external manifest resolvers. |
| `SYNAPSE_BUNDLER_RESOLVE_ENABLED` | `false` | Enable the Ruby Bundler resolver. Opt-in everywhere (incl. the CLI) because `bundle lock` evaluates the Gemfile as Ruby, i.e. runs project code; run sandbox-confined in production. |
| `SYNAPSE_MANIFEST_REGISTRY_HOSTS` | empty | Comma-separated host allowlist for those resolvers. |
| `SYNAPSE_JARHASH_BASE_URL` | empty | Approved jar-hash service or mirror URL. |
| `SYNAPSE_JARHASH_DB_PATH` | empty | Offline jar-hash database path. |

The reference-feed clients connect through the same destination guard as the integrations: KEV and
EPSS, NVD, the deps.dev and PyPI license lookups, the jar-hash resolver, and the OSV bulk and Alpine
secdb feeds. So do the endpoints in `SYNAPSE_TSA_URL`, `SYNAPSE_LLM_BASE_URL` and
`SYNAPSE_VERIFIER_BASE_URL`.

- A feed left at its public default connects only to globally reachable addresses.
- A URL an operator sets may resolve to a private-use or loopback address, so a mirror on the host or
  an internal network works. Cloud metadata endpoints and the other IANA special-purpose ranges stay
  refused, including shared address space (`100.64.0.0/10`).
- Redirects are not followed, so set the final URL.
- `HTTP_PROXY` and `HTTPS_PROXY` are not used: the guard checks the address it dials, and a proxy
  would connect somewhere it never checked.

Tool binary overrides use `SYNAPSE_AST_BIN`, `SYNAPSE_GOVULNCHECK_BIN`, `SYNAPSE_GO_BIN`,
`SYNAPSE_MVN_BIN`, `SYNAPSE_GRADLE_BIN`, `SYNAPSE_NPM_BIN`, `SYNAPSE_COMPOSER_BIN`,
`SYNAPSE_BUNDLE_BIN`, `SYNAPSE_POETRY_BIN`, and `SYNAPSE_TAINT_CALLGRAPH_BIN`. Defaults are the
corresponding command names on `PATH`; production sandbox deployments should use absolute, pinned paths.

### Recon and DAST limits

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_RECON_MAX_OUTPUT` | `8388608` | Maximum captured output per recon run, in bytes. |
| `SYNAPSE_RECON_QUEUE` | `64` | Recon work queue depth. |
| `SYNAPSE_DAST_MAX_REAUTH` | `2` | Maximum governed reauthorization cycles for a DAST session. |
| `SYNAPSE_DAST_MAX_REQUESTS` | `20000` | Hard request ceiling for a DAST session. |
| `SYNAPSE_DAST_SECRET_<NAME>` | unset | Helper-only projection of a named vault placeholder. The parent constructs and scrubs these values; operators should store the source secret in the vault instead of setting this prefix manually. |

`SYNAPSE_DAST_AUTH_REQUEST_FD`, `SYNAPSE_DAST_AUTH_DECISION_FD`,
`SYNAPSE_CSPM_CREDENTIAL_FD`, `SYNAPSE_CSPM_AUTH_REQUEST_FD`, and
`SYNAPSE_CSPM_AUTH_DECISION_FD` are inherited-pipe descriptors managed by the parent process. They are
not operator settings and must not be injected manually.

### Fleet control plane

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_FLEET_CA_KEY` | empty | Private key for the fleet client-certificate CA. Required with the fleet CA certificate; treat as a production secret. |
| `SYNAPSE_FLEET_CERT_TTL` | `720h` | Lifetime of fleet client certificates issued from now on (Go duration such as `720h`; no day unit). `notAfter` is issuance time plus this value; `notBefore` is 60 seconds before issuance. Existing certificates keep their encoded expiry. An unparseable value such as `2d` stops startup with an error that names the variable and its syntax; zero or negative stops startup when the fleet CA is set. See [client certificate lifetime](fleet-blue-team.md#client-certificate-lifetime). |
| `SYNAPSE_FLEET_CLIENT_CERT_HEADER` | empty | Trusted reverse-proxy header carrying the verified client certificate. Enable only behind a proxy that strips all client-supplied copies and sets the header after mTLS verification. Required when fleet is enabled in production. |
| `SYNAPSE_FLEET_CLIENT_CERT_HOST` | empty | Dedicated mTLS virtual host for post-enrollment fleet transport. Required and distinct from the enrollment host in production. |
| `SYNAPSE_FLEET_ENROLLMENT_HOST` | empty | Dedicated TLS-only virtual host for one-time bearer enrollment. Required and distinct from the mTLS host in production. |
| `SYNAPSE_UPDATE_PUBLIC_KEY` | built-in release key | Hex Ed25519 public-key override for fleet self-update verification. Use only for a controlled private release channel. |
| `SYNAPSE_AGENT_CONCURRENCY` | `8` | Total server-side agent work concurrency. |
| `SYNAPSE_AGENT_QUEUE_DEPTH` | `256` | Pending agent-work queue depth. |
| `SYNAPSE_AGENT_MAX_PARALLEL` | `1` | Maximum parallel actions per agent; serial by default. |
| `SYNAPSE_AGENT_RECON_CONCURRENCY` | `3` | Recon work admitted within the agent budget. |

### Host and Kubernetes agents

The following variables are read by `synapse-agent` and `synapse-cluster-agent`, not by the API:

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_FLEET_URL` | empty | Fleet API base URL. HTTPS is required except for loopback development. The agent connects directly: it follows no redirect, does not use `HTTPS_PROXY`, and refuses cloud metadata and shared address space (`100.64.0.0/10`). |
| `SYNAPSE_FLEET_ENROL_TOKEN` | empty | One-time enrollment token. Environment use is supported, but a token file is preferred; the equivalent command-line flag is visible in process listings and shell history. |
| `SYNAPSE_FLEET_ENROL_TOKEN_FILE` | empty | Preferred file containing the one-time token. Remove it after successful enrollment. |
| `SYNAPSE_AGENT_STATE_DIR` | platform default | Credential and offline-buffer directory; `/var/lib/synapse-cluster-agent` for the cluster agent. Protect it from other users. |
| `SYNAPSE_AGENT_ROOT` | `/` | Host filesystem root inventoried by the VM agent. |
| `SYNAPSE_AGENT_NAME` | hostname | Human-readable agent display name. |
| `SYNAPSE_INVENTORY_SWEEP_ENABLED` | `true` | Ship host inventory continuously on a cadence (A8, #629), not only on a `scan.host` work order. Ingest is idempotent server-side (host upsert-by-natural-key), so a re-sweep of an unchanged host is a no-op. Set `false` to disable. |
| `SYNAPSE_INVENTORY_SWEEP_INTERVAL` | `1h` | Cadence of the continuous host-inventory sweep. Clamped to a 1-minute floor so a misconfiguration cannot busy-loop the collector over the filesystem. |
| `SYNAPSE_RUNTIME_REACHABILITY_ENABLED` | `true` | Ship runtime-reachability evidence (#1060/#1061): the shared libraries observed loading via eBPF, joined to their owning OS packages, so a finding on an actually-loaded package is raised over one that is only installed. Linux with the eBPF library-load sensor only; on other hosts the agent ships a single coverage-gap report and stops. Set `false` to disable. |
| `SYNAPSE_RUNTIME_REACHABILITY_INTERVAL` | `5m` | Cadence of the runtime-reachability evidence ship. Clamped to a 1-minute floor so a misconfiguration cannot busy-loop the package-database read. |
| `SYNAPSE_PROCESS_REPORT_ENABLED` | `true` | Report the host's running processes to the behavior baseline (#594 D) on the inventory-sweep cadence. Read-only procfs metadata (pid, comm, exe path); no process memory is read and nothing is executed. Set `false` to disable. |
| `SYNAPSE_AGENT_PROC_ROOT` | `/proc` | Procfs root the agent enumerates running processes from. A host without procfs reports nothing. |
| `SYNAPSE_DETECT_CLASSES` | empty | Comma-separated eBPF classes: `process`, `network`, `file`, `privilege`. Empty disables the engine; Linux root/capabilities are required. |
| `SYNAPSE_DETECT_CPU_CEIL_PCT` | `0` | CPU ceiling for deterministic class shedding; zero disables shedding. |
| `SYNAPSE_DETECTION_ENGAGEMENT_ID` | empty | Engagement receiving signed detection batches. Empty keeps confirmed detections durably local and does not start the remote detection shipper. |
| `SYNAPSE_DETECTION_SHIP_INTERVAL` | `1s` | Poll interval while the independent P1 detection delivery lane is empty. Network/429/5xx retry uses separate capped exponential backoff. |
| `SYNAPSE_TELEMETRY_SPOOL_BYTES` | `536870912` | Maximum bytes of checksummed telemetry WAL segments (minimum 1 MiB). P3 is evicted first with durable gap evidence; P0–P2 backpressure instead of shedding. |
| `SYNAPSE_AGENT_METRICS_ADDR` | empty | Optional private Prometheus listener for agent spool metrics. It has no authentication; bind to loopback or a protected scrape network. |
| `SYNAPSE_CLUSTER` | empty (required) | Stable cluster identity attached to every Kubernetes asset. |
| `SYNAPSE_CLUSTER_NAMESPACES` | empty | Comma-separated namespace scope; empty means all authorized namespaces. |
| `SYNAPSE_CLUSTER_RESYNC` | `5m` | Interval between Kubernetes inventory collections. |

### CLI integration

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_API_URL` | empty | Server base URL used by `synapse-cli publish-source`; overridden by `--server`. |
| `SYNAPSE_DECORATION_TOKEN` | (none) | Forge write token for `synapse-cli gate --decorate`. Scoped to the CI provider's forge (a GitHub/GitLab/Bitbucket/Azure DevOps token with permission to write commit statuses, checks/reports, and PR/MR comments). Prefer a short-lived CI-provided token. Never logged, and never needed for `--dry-run`. |
| `SYNAPSE_DECORATION_USERNAME` | empty | Username paired with `SYNAPSE_DECORATION_TOKEN` for Bitbucket Basic auth. Leave empty for GitHub/GitLab/Azure DevOps and for Bitbucket access tokens (defaults to `x-token-auth`). |

For Azure Repos, register a tenant-scoped source-control connector with provider `azure-devops`, host `dev.azure.com`, and a PAT with **Code (Read & write)** (`vso.code_write`) plus **Code (Status)** (`vso.code_status`) scopes. The API resolves that PAT only for `dev.azure.com` and uses it for both PR status and a root summary comment thread. The decoration target repository is `organization/project/repository` (not a clone URL), with the numeric PR ID, source commit, and target branch. A rerun updates the Synapse-owned thread and publishes a new status only when the verdict or source revision changes. Azure DevOps Services (`dev.azure.com`) is supported; on-premises Azure DevOps Server is not supported by this SaaS adapter. Until Azure Pipelines auto-detection (#1455) lands, CLI callers must explicitly supply the `azure-pipelines` provider claim in the CI context. PR decoration is fail-soft: publishing failures do not change the scan's quality-gate verdict. No token is present in an API response, log, or decoration payload.

#### Self-hosted forges (GitHub Enterprise Server, self-managed GitLab)

Server-side PR decoration looks up the connector for the host of the project's git source (`source_binding.value`), not for a fixed SaaS host. To decorate a project on GitHub Enterprise Server or self-managed GitLab, give that host's connector an **API base URL**:

- GitHub Enterprise Server: `https://<host>/api/v3`
- self-managed GitLab: `https://<host>/api/v4`, or `https://<host>/<relative-root>/api/v4`

The API base must use `https`, carry no credentials, query or fragment, have a clean path ending in the provider's API suffix, and sit on the same host and port as the connector's **Host**, so the token stored for a host is only ever sent to that host. The operator must also list the host in `SYNAPSE_INTEGRATION_HOST_ALLOWLIST`: with the allowlist unset, no API base is accepted. A self-hosted forge on a private address additionally needs `SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK=true`, and must fall inside `SYNAPSE_INTEGRATION_PRIVATE_CIDRS` when that is set. The allowlist and the address rules are checked when the connector is saved and again before every decoration request, so removing a host from the allowlist stops decoration to it immediately.

The token is sealed together with the API base: changing the base in the database leaves the token undecryptable, and pointing a connector at another API means removing it and adding it again with the token. A connector without an API base keeps today's behaviour: github.com, gitlab.com and bitbucket.org projects use the public API with the credential for that SaaS host. Bitbucket Data Center uses a different REST API (`/rest/api/1.0`, `/rest/build-status/1.0`) and is not supported yet; a Bitbucket connector with an API base is refused. `synapse-cli gate --decorate` still decorates the public SaaS forges only.
| `SYNAPSE_REACH_RUST` | `true` | Conservative Rust manifest/import reachability (Tier-1). Default ON; fails to unknown on any coverage gap. Needs judgments. |
| `SYNAPSE_REACH_RUBY` | `true` | Conservative Ruby manifest/import reachability (Tier-1). Default ON; fails to unknown on any coverage gap. Needs judgments. |
| `SYNAPSE_REACH_PHP` | `true` | Conservative PHP manifest/import reachability (Tier-1). Default ON; fails to unknown on any coverage gap. Needs judgments. |
| `SYNAPSE_REACH_DOTNET` | `true` | Build-aware .NET (C#/VB) dead-dependency reachability (Tier-1). Reads each direct NuGet package's REAL exported namespaces from its restored assemblies (`project.assets.json` + the on-disk assembly cache), not a guess from the package id, so `AWSSDK.S3` (namespace `Amazon.S3`) is matched correctly. Concludes `not_affected` only when a direct dependency's full namespace set is known and none of it is referenced in first-party source. Reads bytes only, runs nothing. Fails closed to unknown (mints nothing) on any gap: a reflection/`dynamic` construct, no restore graph (build the project first), an unreadable/forwarder-bearing assembly, or a transitive subject. Needs judgments. |
| `SYNAPSE_REACH_GOBIN` | `true` | RAISE-ONLY Go-binary affected-symbol reachability (Tier-2). For a Linux/amd64 Go process image, a rooted direct-call path from `main.main` to an affected function can raise the finding only when its exact module and version agree across the advisory, current SBOM, and that binary's build info. Supported inlining metadata can also prove a call. Missing or ambiguous metadata, unsupported binaries, and unresolved indirect calls provide no coverage. It never concludes `not_reachable` or OpenVEX `not_affected`. Reads binaries only, builds nothing. Needs judgments. |
| `SYNAPSE_REACH_CPP` | `true` | Source-only, RAISE-ONLY C/C++ (Conan) affected-symbol reachability (Tier-2). First-party source that references a curated vulnerable function by its scope-qualified name (`ns::Class::method(`, `new ns::Class(`) raises that finding's urgency. It NEVER concludes `not_reachable` (macros, function pointers, `dlopen`/`dlsym`, textual `#include`, LTO/inlining, and mangling all hide calls), so it can only raise, never suppress, and its verdict never becomes an OpenVEX `not_affected`. Reads source bytes only, builds nothing. Needs judgments. |

## MCP server (synapse-mcp)

Read and propose only. It never executes. The token and engagement ID are required to start it.
With `SYNAPSE_DB_DSN` set, it looks up the tenant recorded on the engagement at startup and reads every
tool call under that tenant. It refuses to start when no tenant owns the engagement, or when the DSN sets
`pool_max_conns` below 2: the single-instance lock holds one connection for the life of the process.

| Variable | Default | Description |
| --- | --- | --- |
| `SYNAPSE_MCP_TOKEN` | (none) | Bearer token. Never logged. |
| `SYNAPSE_MCP_ENGAGEMENT_ID` | (none) | The engagement the MCP server is scoped to. |
| `SYNAPSE_MCP_ADDR` | `:8081` | Listen address. |

Next: [CLI](cli.md)


### Bitbucket Cloud inbound webhooks

Enable `SYNAPSE_INBOUND_WEBHOOKS_ENABLED=true` with PostgreSQL, a tenant-isolated runtime role, and `SYNAPSE_VAULT_MASTER_KEY`. Apply migration `0204_bitbucket_inbound_webhooks.sql` and grant runtime privileges using the normal migration/startup flow. The durable scan queue and its worker must be running; webhook requests never run scans inline. Upgrade external `synapse-worker` processes to the same release before enabling Bitbucket inbound webhooks, so they understand deferred scan admission.

In **Settings → Integrations → CI/CD**, create a **Bitbucket Cloud** integration and bind exactly one existing Git Project. As an administrator, enter a randomly generated 32–128-byte secret and save it. The equivalent API is `POST /api/v1/integrations/{id}/inbound-webhook` with `{"secret":"<the same secret configured in Bitbucket>"}`. Synapse seals the secret and returns only the opaque relative hook path, its version and rotation metadata. Combine the path with your public HTTPS origin, configure that URL and the same secret in Bitbucket Cloud's repository webhook settings, then enable the integration. Do not put credentials or tenant IDs in the URL. Bitbucket integrations accept no outbound polling credentials.

Subscribe to `repo:push`, `pullrequest:created` and `pullrequest:updated`. Bitbucket Cloud deliveries must carry exactly one of each header:

- `X-Hub-Signature: sha256=<hex HMAC-SHA256 over the exact raw body>`;
- `X-Event-Key` identifying the event;
- `X-Request-UUID`, a delivery UUID, optionally enclosed in braces. `X-Hook-UUID` identifies the webhook configuration and cannot replace the request UUID.

Bodies are capped at 1 MiB. Replays of either a request UUID or the authenticated raw body are acknowledged without a second job. Receipt insertion, frozen scan requests, queue enqueue and admission audit writes share one PostgreSQL transaction. A multi-ref push queues every validated branch. Workers reserve the single running-scan slot only at execution; contention retries without consuming delivery attempts. Scan tracking becomes visible when the worker admits the scan, and scope/authorization are checked again before execution. Failures roll back the receipt so a retry can succeed; integration and endpoint locks prevent disabling or archiving from racing acceptance. Rotating the secret preserves the hook path and accepts the previous key for less than 24 hours. Neither responses nor audit payloads include the secret.

Pushes scan distinct live branch/ref and commit pairs; branch deletion and tags are ignored. A push contains at most 100 changes and all scan targets are validated before enqueue. Open PR creation/update scans use the source commit and destination base branch. Closed PRs and other valid event types are acknowledged without scanning. Commits must be exactly 40 or 64 lowercase hexadecimal characters, and refs must pass Git branch-name restrictions. Payload clone URLs never override the Project repository.

A PR whose source and destination repository UUIDs differ, or whose identities are missing/invalid, uses the restricted fork path: no Git credentials (including ambient credential helpers), no Maven/Gradle/npm or other build execution, and no forge status/comment writes. Acquisition still uses only the stored origin. Consequently, a fork commit must be reachable anonymously from that origin; unavailable fork commits and private origins fail closed. This change does not fetch arbitrary fork URLs or add Bitbucket PR decoration.

Protocol references: [Bitbucket Cloud webhook management](https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/), [event payloads](https://support.atlassian.com/bitbucket-cloud/docs/event-payloads/), and the [Jenkins Bitbucket plugin signature verifier](https://github.com/jenkinsci/bitbucket-push-and-pull-request-plugin/blob/b5b8b6a134d513e80ed62307306168d6c906584f/src/main/java/io/jenkins/plugins/bitbucketpushandpullrequest/receiver/SignatureUtils.java). This implementation targets Bitbucket Cloud, not Server/Data Center payloads.

### Notification digest rollout

No new environment switch is required. With notifications enabled and a durable database,
notification workers materialize rule cadences (`immediate`, `hourly`, `daily`) in UTC
publication windows and present timestamps in the tenant time zone. Apply migration `0239`
first, upgrade every notification worker, then enable digest or template-test producers in
the API. Apply `0240` and upgrade all API/source publishers and workers before enabling
explicit multi-event rule selections. Older matching publishers fail closed instead of
ignoring secondary event types. Keep these migrations and queued work across application
rollback; see
[notification batching and rollback](notifications.md#digests-and-explicit-recipients).
