# Fleet and runtime defense

[Documentation home](README.md) · Previous: [Cloud posture](cloud-posture.md) · Next: [AI triage review](ai-triage-review.md)

The fleet is Synapse's distributed blue-team layer. Agents inventory hosts and Kubernetes clusters, run
eBPF detections, and execute authorized work orders. A runtime detection is treated as evidence rather
than an alert: it is attributable, hash-chained, and joined to the same asset, finding, and attack path the
static pillars reason about.

The fleet is off by default and needs PostgreSQL plus `synapse-worker`. The development Compose stack does not enable fleet routes or run the worker, so `/fleet` shows an error there rather than representative coverage data. Capture a Fleet screenshot only from a deployment with the fleet flags, worker, enrolled demo agents, and sanitized inventory configured; do not publish an error state as product documentation.

```bash
SYNAPSE_FLEET_ENABLED=true                      # transport + agent-admin routes
SYNAPSE_FLEET_ASSETS_ENABLED=true               # asset model + attack paths
SYNAPSE_FLEET_HOST_INGEST_ENABLED=true          # accept host inventory
SYNAPSE_FLEET_CLUSTER_INGEST_ENABLED=true       # accept Kubernetes inventory
SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED=true     # register purpose-bound agent signing keys
SYNAPSE_FLEET_DETECTION_INGEST_ENABLED=true     # independently signed P1 detection delivery
SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED=true     # signed raw telemetry + durable-gap transport
```

Telemetry transport needs the fleet transport plus key registration. Keep the telemetry ingest flag off if
the deployment has not applied the telemetry migrations; the server otherwise fails closed when the
required persistence or signing-key trust boundary is unavailable. Signed detection delivery similarly
requires both key registration and detection ingest to be enabled.

## Agents

| Binary | Runs on | Collects |
| --- | --- | --- |
| `synapse-agent` | Linux, macOS, and Windows hosts | Host inventory and, on Linux, eBPF runtime detections |
| `synapse-cluster-agent` | In-cluster or with a kubeconfig | Kubernetes workload, exposure, and identity inventory |

eBPF detection needs Linux with root or the equivalent capabilities. On other platforms the detection
engine stays off rather than degrading silently.

## Enrollment and identity

An agent enrolls once with a one-time token, then holds a client certificate:

```
POST /api/v1/agents/enrolment-tokens     mint a one-time token
POST /api/v1/fleet/enrol                  agent redeems it
POST /api/v1/agents/{id}/revoke           revoke an identity
```

```bash
# preferred: a root-readable token file, removed after first enrolment
export SYNAPSE_FLEET_URL="https://synapse.example.com"
export SYNAPSE_FLEET_ENROL_TOKEN_FILE=/run/secrets/synapse-enrol-token
./synapse-agent
```

Prefer the token file over `SYNAPSE_FLEET_ENROL_TOKEN`, and never use the equivalent command-line flag in
production: an argument is visible in process listings and shell history. After enrollment the agent
authenticates with its certificate and the token is no longer needed.

Certificate issuance requires `SYNAPSE_FLEET_CA_CERT` and `SYNAPSE_FLEET_CA_KEY`; treat the CA key as a
production secret.

### Client certificate lifetime

`SYNAPSE_FLEET_CERT_TTL` sets the lifetime of certificates issued from now on. The default is `720h`
(30 days). Changing it does not alter certificates already issued; each agent keeps the expiry encoded in
its own certificate. The value is a Go duration such as `720h` or `90m`; there is no day unit. A value the parser
rejects, such as `2d`, stops startup with an error that names `SYNAPSE_FLEET_CERT_TTL` and its accepted syntax,
without repeating the value. A zero or negative value stops the API at startup when the fleet CA is configured.

The control plane issues the certificate during enrollment, at the API server's clock:

- `notAfter` is the issuance time plus `SYNAPSE_FLEET_CERT_TTL`.
- `notBefore` is the issuance time minus 60 seconds, to tolerate clock skew. It does not extend the
  lifetime after issuance.
- Both dates are encoded with whole-second precision, so the fraction of the issuance second is dropped.

Worked example with the default: an enrollment at `2026-12-15 10:28:09.165 UTC` produces
`notBefore=Dec 15 10:27:09 2026 GMT` and `notAfter=Jan 14 10:28:09 2027 GMT`. The certificate is valid
for 720 hours after issuance; the encoded interval is 2,592,060 seconds because it includes the
60-second start offset. With `SYNAPSE_FLEET_CERT_TTL=24h`, the same enrollment would yield
`notAfter=Dec 16 10:28:09 2026 GMT` and an encoded interval of 86,460 seconds.

To find when an existing certificate expires, read it from the agent's credential file. The file is
`credential.json` in the agent state directory (`/var/lib/synapse-agent` on Linux and macOS,
`%ProgramData%\synapse-agent` on Windows, or `SYNAPSE_AGENT_STATE_DIR`). It also holds the agent's bearer
token, so read it as root and print only the certificate dates:

```bash
sudo jq -r .certificate_pem /var/lib/synapse-agent/credential.json | openssl x509 -noout -enddate
# notAfter=Jan 14 10:28:09 2027 GMT
sudo jq -r .certificate_pem /var/lib/synapse-agent/credential.json | openssl x509 -noout -checkend 604800
# "Certificate will not expire" (exit 0) means at least 7 days remain
```

Remaining time is `notAfter` minus the current time. Compute it from the certificate, never from the
configured TTL, because the TTL in force today may differ from the one used at issuance.

An enrollment without a certificate signing request, or against an API without a configured CA, returns
only the agent ID and bearer token, so it has no certificate expiry to read. Schedule renewal while
the current certificate is still valid. The agent does not renew automatically.

The telemetry signing key is a separate credential. The agent registers a 30-day Ed25519 key through
`POST /api/v1/fleet/keys` and replaces it about five minutes before it expires. A new signing-key
registration does not issue or extend the client certificate.

Set `SYNAPSE_FLEET_CLIENT_CERT_HEADER` **only** behind a reverse proxy that terminates mTLS, verifies the
client certificate, and strips every client-supplied copy of that header before setting it. A proxy that
forwards an unverified header converts this into an authentication bypass.

HTTPS is required for the fleet URL except for a loopback host in development.

### Renew a host agent certificate

Deploy the updated API on every replica first. The fleet mTLS host must serve both certificate
routes below, and its proxy must trust the issuing CA. Keep the issuer and lifetime consistent
across replicas during renewal. The issuer must remain valid through the new expiry. Use the
enrolled host and its existing state directory. The packaged Linux service runs as
`synapse-agent`. For a custom installation, use the account that runs the service.
Running renewal as root can leave private files unreadable by the service. On Windows,
restrict the directory ACL to the service account and administrators.

Check the installed leaf locally. The command prints UTC expiry and remaining time without
displaying the credential. A local validity check does not confirm server access.

```bash
sudo -u synapse-agent -- /usr/bin/synapse-agent -certificate-status -state-dir /var/lib/synapse-agent
```

Before a planned restart, stop the agent service and keep it stopped while renewing. Use the
configured mTLS fleet URL. The enrollment host and a new enrollment token cannot renew an identity.

```bash
sudo -u synapse-agent -- /usr/bin/synapse-agent -renew-certificate -state-dir /var/lib/synapse-agent -url "$SYNAPSE_FLEET_URL"
sudo -u synapse-agent -- /usr/bin/synapse-agent -certificate-status -state-dir /var/lib/synapse-agent
```

1. The agent presents the active certificate to `POST /api/v1/fleet/certificate/prepare`. The
   new public leaf keeps the same agent, tenant and key and must extend expiry. The agent stages
   it in `certificate-renewal.json` before attempting activation.
2. The agent establishes a fresh mTLS connection using that leaf and calls
   `POST /api/v1/fleet/certificate/activate`. At the audited fingerprint change the old leaf
   immediately stops authorizing new requests. There is no period of dual authorization.
   Requests already admitted can finish.
3. After the server confirms the exact new fingerprint, the agent replaces the saved credential.
   Check for `renewal complete` and the later expiry. Restart the normal service and confirm a
   fresh heartbeat for the same agent and tenant in the operator view. A signing-key change
   does not count as completion.

| Outcome | Next action |
| --- | --- |
| Preparation unavailable or refused | The stored identity remains unchanged. Check the host clock, proxy, CA validity and configured lifetime. Retry before expiry. If there is no pending replacement, the service can restart with its still-active leaf. |
| Pending or interrupted after staging | Keep the service stopped. Restore connectivity and writable storage and rerun the same renewal command with the same URL and directory. Preserve both files and the key. A missing reply leaves the server outcome unknown. Retrying confirms an already accepted leaf even if the previous one has since expired. |
| Previous installation cleanup | The installed certificate already matches the staged copy. The first retry removes the leftover file. Check the unchanged expiry and run `-renew-certificate` again if you need to extend validity. |
| Expired without a confirmed replacement | Operator intervention is required. Preserve the directory and check the authoritative agent record. If activation never committed, retire the old identity through the operator workflow and enroll a new identity in a fresh protected directory with the intended tenant's approval. Reconcile bindings before restarting. This changes the agent ID. |
| Rejected replacement, revoked agent or unreadable state | Keep both files for the fleet administrator. Verify the recorded tenant, agent, active fingerprint and revocation decision before recovery. Never disable certificate checks or copy another agent's state. |

For rollback, finish any pending cutover before downgrading the API or agent. The installed
credential keeps its existing format. Restoring a previous credential file cannot undo a
committed change of fingerprint.

## Agent lifecycle

| State | Meaning |
| --- | --- |
| `active` | Enrolled and reporting within the freshness window |
| `stale` | Last seen longer ago than `SYNAPSE_FLEET_STALE_AFTER`; computed by coverage, not self-reported |
| `revoked` | Identity withdrawn by an operator |
| `compromised` | Marked untrusted; its recent reports are suspect |
| `tampered` | Reported state failed integrity checks |
| `decommissioned` | Cleanly uninstalled and retired |

`stale` is derived rather than declared, so an agent that stops reporting cannot appear healthy. Retire an
agent explicitly so its absence is a recorded decision instead of an unexplained gap:

```
POST /api/v1/fleet/decommission
```

## Inventory and heartbeat

```
POST /api/v1/fleet/heartbeat              liveness plus agent-reported state
POST /api/v1/fleet/inventory/host         host inventory snapshot
POST /api/v1/fleet/inventory/cluster      Kubernetes inventory snapshot
GET  /api/v1/fleet/agents                 operator view
GET  /api/v1/fleet/agents/{id}
```

Each authenticated cluster snapshot that the server successfully persists refreshes the collector's
last contact, even if the inventory is unchanged. The server uses its acceptance time and keeps the
latest contact across reports and heartbeats. Rejected reports and failed writes do not refresh it.
With the default cutoff, a collector becomes stale after more than ten minutes without contact.

Configure a host agent with `SYNAPSE_AGENT_ROOT` (filesystem root to inventory), `SYNAPSE_AGENT_NAME`, and
`SYNAPSE_AGENT_STATE_DIR`. Protect the state directory: it holds the agent credential and offline buffer,
including the telemetry WAL under `telemetry-spool/`.

The cluster agent requires `SYNAPSE_CLUSTER` as a stable identity keyed into every asset, and accepts
`SYNAPSE_CLUSTER_NAMESPACES` to narrow scope and `SYNAPSE_CLUSTER_RESYNC` (default `5m`) to set the
collection interval.

## Host vulnerabilities

A host agent reports the installed OS packages (dpkg, apk, rpm) with distro-qualified package URLs in
every inventory snapshot. The control plane records that list as the host's SBOM in a hidden per-host
engagement (the fleet twin of a Project's analysis context) and runs the SCA imported-SBOM pipeline
against it: the same advisory sources, OS version comparison, severity backfill, KEV/EPSS risk
ranking and deduplication a repository or image scan gets. Findings are re-evaluated by the
vulnerability reconciliation job when advisories change, so a host that never changes still picks up
new CVEs.

Recording is idempotent per package set. An unchanged host does not re-import or re-scan on its next
sweep; a changed set is recorded once the previous scan has finished, and at most once per ten
minutes per host. An inventory above 50,000 packages is refused, and one agent identity may create at
most 16 host assets (a reimaged machine gets a new machine id; an agent varying its facts does not get
unbounded hosts, contexts and scans). The cap is checked before the write and enforced again inside
it: a `fleet_assets` trigger (migration 0132) serialises new host rows per agent and refuses the row
past the cap, so two syncs racing past the first check cannot both create a host. A refusal is audited
as `host_inventory.host_cap_reached` and returned as 403. The `POST /api/v1/fleet/inventory/host` response carries a
`vulnerability_scan` object with the outcome (`engagement_id`, `job_id`, `components`, or `skipped`
with a `reason`). A scan-pipeline failure is audited as `host_inventory.vulnerability_scan_failed` and
reported in that object; it never fails the inventory sync itself. The host asset's attributes carry the
coverage gaps the agent declared (`coverage_gaps`, `coverage_gap_kinds`, `coverage_gap_details`), and
the host page's Coverage gaps tab lists them with what each one means for the findings.

The VM agent also reports its running processes on the inventory-sweep cadence
(`POST /api/v1/fleet/processes`, read-only procfs: pid, comm, exe path). The control plane resolves the
host asset from the authenticated agent, stores the running-process projection, and folds the profile
into the asset's behavior baseline (#594 D), so the statistical baseline that scores a host's Behavior
risk factor finally has input. Set `SYNAPSE_PROCESS_REPORT_ENABLED=false` to disable it. The advisory-revision reconciler
visits host contexts alongside projects, so a host whose packages never change still gains a finding
when a new advisory names one of them.

```
GET /api/v1/assets/hosts                          every host with its vulnerability summary
GET /api/v1/assets/{assetID}/vulnerabilities      one host: packages, latest scan, findings
```

The console lists hosts under Fleet, Hosts, worst first, and opens each host to its findings with
package, installed and fixed version, severity, CVSS and KEV. The hidden context does not appear in
the engagement list and is not reachable through the engagement routes.

## Detections

```bash
SYNAPSE_DETECT_CLASSES=process,network,file,privilege
SYNAPSE_DETECT_CPU_CEIL_PCT=25
SYNAPSE_DETECTION_ENGAGEMENT_ID=engagement-id
```

An empty class list disables the engine. When CPU exceeds the ceiling, classes are shed in a defined order
rather than dropped arbitrarily, and a shed class is recorded so coverage stays honest. Detections surface
per engagement:

```
GET /api/v1/engagements/{id}/detections
```

When `SYNAPSE_DETECTION_ENGAGEMENT_ID` is set, the agent generates a purpose-bound Ed25519 key,
persists the private half as `detection-transport.json` under the protected state directory, proves
possession to `POST /api/v1/fleet/keys`, and drains P1 independently to
`POST /api/v1/fleet/detections`. Enable both `SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED=true` and
`SYNAPSE_FLEET_DETECTION_INGEST_ENABLED=true` on the control plane. The server derives the agent
identity from its credential, resolves the named key, verifies every content digest and signature,
then seals each detection exactly once. The engagement must be a visible engagement of the agent's
tenant. Any other id, including one that exists in another tenant, is refused with `403` and audited
as `detection.v2_batch_rejected` before anything is written.

Enable raw telemetry ingest and upgrade the receiver first. The agent records the source event IDs,
digests, rule catalogue and redaction policy when it queues a detection. After raw upload it reads
the acknowledged batch coordinates from `telemetry-batches/`. Each raw lane keeps its last 128
batches, up to 256 events per batch. An event's local queue number cannot identify its server batch.

Before sending `batch_v2` and `items_v2`, the agent saves the signed manifest, engagement and queue
positions. After a restart or lost reply it retries that manifest. A delivery requires HTTP 200,
the matching engagement and manifest digest, and every signed ID in `confirmed_ids`. Replays count
previously sealed IDs in `skipped`. Any `pending_ids` keep the batch queued for retry.
`unresolved_ids`, a rejected signature or a malformed receipt leave the batch in P1 for inspection.
Check the engagement, enrollment and key status before restarting the agent. Keep the original state
directory. Changing the engagement or signing an in-flight batch with a different key would change
its attribution. Keys rotate between batches. Raw telemetry and gap delivery run independently.

Inspect `unresolved-detections/` in the protected state directory for older records without provenance,
conflicting sources and unavailable raw receipts. A missing receipt waits at least five minutes from
enqueue and while a source event remains queued or in a pending raw batch. Unrelated traffic does
not delay this check. Each retained file contains the engagement, reason and
original redacted queue record. These files never count as delivered. Archive them securely under your
retention policy. If a write fails or the directory reaches 4,096 entries, P1 keeps the affected records
until space is available. Restart the agent after freeing space to resume delivery.

### Rate rules

A rule matches per event or per burst. A windowed rule (`Window{Count, Within, GroupBy}`) counts the
events its predicates match inside a sliding span, partitioned by the grouped fields, and fires once when
the count is reached; the detection carries the burst as evidence (the last 64 events when it is longer)
and the count restarts. `det.suspicious_dns_beacon` v2 is the first: 120 outbound DNS datagrams to one
destination inside a minute, grouped by `net.remote_addr`. v1 fired on every DNS packet, which is name
resolution, not beaconing. The same evaluator replays stored telemetry in retro hunts and release
evidence, so a windowed rule fires on the same bursts offline as it does live. Per rule the evaluator
tracks at most 1024 groups and evicts the stalest, so a sensor's memory stays bounded whatever an
attacker varies.

### Durable telemetry spool

Before the detection engine evaluates an eBPF event, the agent normalizes it to the canonical telemetry
envelope and appends it to a checksummed priority WAL. Confirmed detections enter the same spool at P1.
The shared WAL has four priority lanes; dedicated transports select only the lanes they own so one busy
lane cannot consume another transport's read budget:

| Priority | Signals | Disk-pressure behavior |
| --- | --- | --- |
| P0 | response verification, coverage, sensor state | never shed; producer backpressure plus a durable gap record |
| P1 | confirmed detections | never shed; independently signed detection delivery when an engagement is configured |
| P2 | privilege changes and critical-file telemetry | never shed; A3 raw telemetry delivery |
| P3 | background process and network telemetry | oldest P3 segment evicted first, only after its loss is durably journaled; A3 raw telemetry delivery |

`SYNAPSE_TELEMETRY_SPOOL_BYTES` sets the WAL-segment quota (default 512 MiB). The small state and gap
journals are outside that quota so a full data allocation cannot prevent the agent recording why data
was not retained. A restart reads both state generations, validates CRC32C frames, removes ACKed bytes,
repairs corrupt/torn segments, and continues the current `(priority, epoch, sequence)` coordinate. A
kernel reboot changes the Linux boot UUID, advances the epoch, and safely restarts sequence at one.

The WAL is the A2 durability boundary. Confirmed P1 detections have their own signed shipper when an
engagement is configured. A3 independently drains raw P2/P3 telemetry into signed transport batches and
ships the durable gap journal. Each worker owns only its lane/state and retains WAL on terminal failure,
so a rejected detection batch cannot silently delete or stop unrelated raw telemetry evidence.

Set `SYNAPSE_AGENT_METRICS_ADDR=127.0.0.1:9465` to expose `/metrics`. This listener is deliberately off
by default and has no authentication. The spool series are labelled by priority only:

- `synapse_agent_spool_records` and `synapse_agent_spool_record_bytes`
- `synapse_agent_spool_oldest_unacked_age_seconds`
- `synapse_agent_spool_next_sequence` and `synapse_agent_spool_highest_acked_sequence`
- `synapse_agent_spool_gap_records` and `synapse_agent_spool_gap_bytes`
- `synapse_agent_spool_evicted_records_total`
- `synapse_agent_spool_corruption_events_total`
- `synapse_agent_spool_fsync_total` and `synapse_agent_spool_fsync_duration_seconds_total`

Telemetry delivery histograms split the wait before a record is sent from the request itself, so a
first send that succeeds after a long queue wait is not read as a slow request. Request duration and
retry wait are measured inside the agent process with the monotonic clock. Queue wait uses the wall
clock, from the enqueue time persisted in the WAL, so it stays valid across restarts:

- `synapse_agent_telemetry_first_send_queue_wait_seconds{priority,class}`: from WAL enqueue to the
  start of the first request that carries the record. Time between kernel observation and enqueue
  is excluded. Each record is observed once, so a retransmitted batch adds no first attempt.
- `synapse_agent_telemetry_send_request_duration_seconds{priority,attempt,outcome}`: one
  observation per ingest request. `attempt` is `first`, `retry`, or `recovered` (a batch issued
  before the agent restarted); `outcome` is `success`, `retryable`, `rejected`, or `canceled` (the
  request was cut short because the agent was stopping).
- `synapse_agent_telemetry_delivered_retries{priority,class}`: requests after the first before the
  record's batch was acknowledged.
- `synapse_agent_telemetry_delivered_retry_wait_seconds{priority,class}`: from the end of the first
  failed request to the start of the successful one, zero when the first request succeeded.

A record that waits behind a retrying batch shows the wait in its queue time and zero retries; the
retries and backoff belong to the earlier batch. A batch issued before a restart observes only its
request durations. The `class` label takes the detection event classes, a fixed set.

### Switching coverage writers

Migration 0288 adds a checkpoint for late sensor reports. The API repairs up to 1,000 coverage
windows per request and stops starting new windows after ten seconds of work. It commits each
partial page with its checkpoint and returns HTTP 503. The agent retains the source record in the
WAL and retries the signed report from `sensor-state-reports/pending.json` in its state directory
until the API acknowledges the final page. A single slow window can still exceed the request
deadline. If the checkpoint stops advancing, check database latency and lock waits.

An older API can acknowledge a retry after repairing only the first window. To keep all coverage
writes on the same protocol during an upgrade, follow these steps.

1. Apply the migration first. Pause both `POST /api/v1/fleet/sensor-states` and
   `POST /api/v1/fleet/telemetry` (batches and gaps) at every ingress. Return HTTP 503 to new
   requests and let in-flight writes finish. Keep the agent WAL and pending report journal intact.
2. Replace all API writers. Verify that no older replica can receive either route, including
   retries, before restoring traffic. Check that pending reports receive a matching acknowledgement
   and that the oldest unacknowledged P0 record advances.
3. Before rolling back, let the upgraded writers finish outstanding reports. Pause and drain both
   routes again. In each tenant's database context, verify that
   `SELECT count(*) FROM coverage_carry_progress WHERE NOT complete` returns zero. If a repair is
   pending, keep both routes on compatible writers until the original report finishes. Preserve the
   table, agent WAL and pending report journal through rollback.
4. Keep `GET /api/v1/fleet/coverage-windows` on upgraded readers through rollback. Older readers
   sort revisions of the same window by hash and can show a stale score even when all repairs
   finished. If you must revert readers too, treat coverage as potentially stale until you restore
   readers that order revisions by creation time.

## Alerting

Incident alerts are tenant `incident.created` notification rules. Correlation runs after every
detection batch that seals new detections, off the agent's request, one run per engagement at a time
(batches that arrive during a run are folded into a single rerun), and on demand through
`POST /api/v1/fleet/engagements/{id}/correlate`; detections completed later by provenance
reconciliation are correlated the same way. The reconciliation pass also resumes an engagement whose
correlation is behind; see [Correlation signal limit](configuration.md#correlation-signal-limit) for the
warning and its reasons. With `SYNAPSE_FLEET_DETECTION_INGEST_ENABLED`,
`SYNAPSE_FLEET_CORRELATION_ENABLED` and an `incident.created` rule under **Settings > Alerting**, a
detection on an agent becomes an incident and a notification without anyone calling an endpoint. The
worker delivers the rule through the durable notification pipeline; see [Notifications](notifications.md).

The deployment-wide `SYNAPSE_ALERT_WEBHOOK_URL` webhook was removed in 0.6.0. The API and the worker
refuse to start while it is set; see
[Removed legacy incident webhook](notifications.md#removed-legacy-incident-webhook).

## Coverage

```
GET /api/v1/fleet/coverage
GET /api/v1/fleet/coverage/summary
GET /api/v1/fleet/coverage/export
```

Coverage answers what the fleet can actually see. It reports stale agents, missing classes, and shed
telemetry instead of implying complete visibility. `SYNAPSE_FLEET_COVERAGE_FRESHNESS_TARGET` (default
`24h`) sets the freshness objective.

## Work orders

```
POST /api/v1/fleet/work/claim
POST /api/v1/fleet/work/{id}/progress
POST /api/v1/fleet/work/{id}/result
```

Agents claim signed work, report progress, then report a result. The lifecycle is
`issued` → `claimed` → `running` → `succeeded` | `failed` | `refused` | `cancelled` | `expired`. An agent
that declines work records `refused` rather than failing quietly. Bound server-side dispatch with
`SYNAPSE_AGENT_CONCURRENCY`, `SYNAPSE_AGENT_QUEUE_DEPTH`, `SYNAPSE_AGENT_MAX_PARALLEL`, and
`SYNAPSE_AGENT_RECON_CONCURRENCY`.

Response actions pass scope, authorization-window, approval and effect checks and retain an audited
reversal path. Reverting a stopped process is a best-effort restart; it cannot restore the original
process state.

For `stop_process`, add an explicit **Process** engagement scope target using the telemetry-observed
`ProcessEntityID`: `pe_` followed by 32 lowercase hexadecimal characters. The ID identifies one process
instance, including its boot and start identity. PID reuse or a reboot does not authorize the replacement
process. Process scope matches that exact ID only; wildcards, bare PIDs and repository/cloud-account
aliases are refused. Out-of-scope entries still take precedence.

In Response operations, select the engagement and **Stop process**, enter that process ID and its
reporting asset ID, then plan the action. Planning executes nothing and does not authorize a target.
Changing an input discards the plan. Apply sends `target_kind: "process"` and a fingerprint containing
`kind: "process"`, `process_entity_id` and `process_asset_id`; the server checks their binding before
admission. A second-approval requirement returns HTTP 202 with `approval_state: "pending"`.
An authorized reviewer distinct from the submitter records the decision through
`POST /api/v1/blueteam/response/{id}/decide`. Reversal uses the original stored target and fingerprint
at `POST /api/v1/blueteam/response/{id}/revert` and has its own approval.

`GET /api/v1/blueteam/response` defaults to pending records; its `state` filter also accepts `applied`,
`reverted`, `cancelled` and `violation`. The console combines those states and shows the submitter,
target binding, current approval and verification result. A reversal requester records provenance;
only an authoritative pending approval enables the decision controls. Missing approval state is not
treated as permission to decide.
The ledger refreshes outstanding approvals and verification every ten seconds. Use **Refresh responses**
to discover actions created elsewhere when none of the loaded records is outstanding.

The default executor is a simulation. Enabling `SYNAPSE_RESPONSE_EXECUTION_ENABLED` with the required
signer, agent trust and independent observer configuration selects the governed fleet executor. A
queued command or an `applied` record alone does not establish a verified host effect; inspect the
verification result. The `POST /api/v1/redteam/halt` kill switch also cancels pending response actions.
Its `response_halt` field keeps the stored dispatch fence apart from commands dispatched before the halt
that still await verification, and `GET /api/v1/blueteam/response/halt` reads both back after a restart.
The Response operations page shows the same state under **Halt offensive work**. A halt stays in force: there
is no resume yet, so response actions approved after it are cancelled.

Verification waits for accepted process lifecycle telemetry and continuous process coverage before
sealing a target receipt and dispatching the independent observer. It uses the authenticated agent's
host identity separately from the inventory asset ID. A restart must correlate the exact launched child
to its successful exec event; it cannot borrow another process's event or move the original exit into
the restart window.

Only successful exec events observed during the current agent run can supply the descriptor pins
needed to stop a process. Restarting the agent loses those pins; an older inventory entry alone cannot
authorize a host effect. The process sensor retains at most 16,384 live identities without eviction.
Insertion or ring-buffer loss degrades process coverage, so an incomplete observation window cannot
be used as proof of absence. Native lifecycle tests establish behavior on the tested kernel; other
kernel versions still need their supported-kernel checks.
Loss accounting is cumulative for the current sensor run. After a loss, coverage stays degraded until
the sensor restarts. Shutdown retains the final counters and records stopped coverage as a gap.

`SYNAPSE_RESPONSE_COMMAND_TTL` bounds both command and verification time (default `2m`, maximum `10m`).
Allow time for durable telemetry delivery, the observer round trip and the one-minute reconciliation
cadence when choosing this deployment setting. The retained local rehearsal uses `5m`. Changing the
setting does not extend existing attempts: an expired attempt keeps its terminal history and cannot be
promoted to success by a later report. A recovery restart receives a new approval and deadline.

## Rollout and upgrades

```
GET  /api/v1/agents/rollout
PUT  /api/v1/agents/rollout
POST /api/v1/agents/rollout/promote
POST /api/v1/agents/rollout/pause
POST /api/v1/agents/rollout/resume
```

A rollout advances in stages and can be paused or resumed. `SYNAPSE_FLEET_MIN_AGENT_VERSION` sets a version
floor and rejects agents below it; empty means no floor.

Self-update artifacts are verified against a built-in Ed25519 release key before any binary is swapped.
`SYNAPSE_UPDATE_PUBLIC_KEY` overrides that key and should only be used for a controlled private release
channel. Rotating the update key is asymmetric: already-deployed agents reject a new key until they receive
it, so ship the new public key in a release signed by the old one first.

For packaging, service integration, and uninstall contracts, see
[Fleet agent packaging](fleet-agent-packaging.md).

## Telemetry transport

Raw telemetry is deliberately isolated behind persistence ports so the finding, judgment, and evidence
paths never wait on a high-volume store. `ports.TelemetrySpool` is the agent-side WAL boundary;
`ports.TelemetryStore` is the control-plane columnar boundary; the A3 transport store owns delivery
sequence commitments, highest-contiguous ACK state, and persisted coverage gaps.

With `SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED=true` and
`SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED=true`, the host agent registers a persisted purpose-bound Ed25519
key and drains recovered raw P2/P3 telemetry without requiring the detection producer to be running. The
P1 detection lane remains owned by the independent detection shipper described above. The agent rotates
the telemetry signing key before expiry and retries transient registration failures instead of disabling
transport until restart.

```
POST /api/v1/fleet/keys       register the purpose=telemetry-batch public key + proof of possession
POST /api/v1/fleet/telemetry  signed telemetry batch or signed durable-gap report
```

Normal batches use JSON (gzip on the wire). Durable spool-gap reports use the same authenticated endpoint
with `Content-Type: application/vnd.synapse.telemetry-gap+json`; their Ed25519 commitment is domain-separated
from batch signatures. The control plane treats the authenticated fleet principal and its reconciled host
asset as authoritative: supplied agent, host, session, asset, stream, key ID, schema version, and signature
must all pass validation before persistence. Unsupported schema versions and identity/signature failures
fail closed and are audited.

Batch ingest is idempotent per stream incarnation and sequence. A reboot advances the epoch, so a legitimate
reset to sequence one is distinct from replay. The response ACK is the highest sequence with no missing
predecessor; received sequences above a hole are durable but cannot advance deletion past the hole.

The server persists two different forms of coverage evidence:

- inferred delivery gaps, which close only when their missing sequence range actually arrives;
- agent-origin spool gaps (quota eviction, backpressure, corruption, torn writes, I/O failure, unsynced tail,
  or state recovery), which are immutable loss provenance and are **not** resolved by a later delivery ACK.

Retro-hunt coverage reads both sources. Any overlapping open delivery hole or agent-origin loss makes the
window incomplete instead of silently returning `Complete=true`. Agent-origin gaps survive server restart
and are tenant-isolated by PostgreSQL RLS.

Network errors, HTTP 429, and 5xx responses retain the local WAL/gap journal and retry with bounded backoff;
`Retry-After` is honored when present. Terminal 4xx responses retain the durable local evidence but stop the
transport loop rather than hot-looping a request the server has rejected.

### Where delivered telemetry is stored

Accepted raw events are stored in `telemetry_batch_events`, an ordinary PostgreSQL table keyed by
`(tenant_id, agent_id, stream_id, epoch, sequence, event_id)`. `UPDATE` and `TRUNCATE` are rejected.

The control worker expires these rows after `SYNAPSE_TELEMETRY_BATCH_RETENTION` (default `720h`, `0`
turns retention off, at least `24h` otherwise). Write the value as a Go duration: Go has no day unit, so
`365d` stops the worker at startup and a year is `8760h`. Retention counts from the server's receipt time
(`received_at`, added by migration 0290), and rows stored before the upgrade count from the upgrade. A
row that a detection's provenance cites is never deleted. Each step that deletes commits a
`telemetry.batch_retention` audit obligation with its counts in the same transaction, and the worker
delivers it to the audit chain; an obligation whose delivery failed is retried on the next run. Each run
logs `table_rows` and `table_bytes` for the table; you can also size it with
`pg_total_relation_size('telemetry_batch_events')`. The
[ADR](repository/telemetry-store-adr.md#batch-event-retention) lists the step bounds and the locking.

The time-indexed retained store with hot and warm tiers, `telemetry_events`, is not wired into any binary.
Delivered events are not copied into it, its retention sweep does not run, and the `SYNAPSE_TELEMETRY_HOT` and
`SYNAPSE_TELEMETRY_WARM` settings the ADR proposes do not exist. The retro-hunt endpoint reads the
append-only `endpoint_timeline` projection instead. The
[telemetry store ADR](repository/telemetry-store-adr.md#current-state-verified-2026-12-15) records the
verified layout and sweep semantics. Its [paired measurements](repository/telemetry-store-adr.md#sizing-and-measurements)
cover the retained store only. They give no capacity estimate for raw delivery or the permanent evidence chain.

### Reconciling delivery trials

Shared-ingress delivery measurements reduce through `internal/domain/deliverytrial`. The input is
what a trial recorded: the offered event IDs per client with their schedule, every send attempt with its
outcome (`accepted`, `rate_limited`, `failed`) and scheduled retry wait, the IDs the store holds, and the
trial's start, observation end and drain deadline.

`Reduce` reports each client separately and the trial total separately:

- scheduled and achieved rate over the observation interval;
- unique acknowledgements by the end of the interval, divided by offered IDs (the timely fraction);
- refused attempts, retries, scheduled retry wait and repeated acknowledgements, kept apart from server work;
- acknowledgement latency at p50, p95 and p99, measured from the schedule to the earliest accepted
  response, which may come from a later send than the first one;
- one exclusive final status per offered ID after drain: `timely`, `late`, `acknowledged_not_stored` or
  `unresolved`. A stored row written after the drain deadline does not count. The store's timestamps
  are compared with the trial's drain deadline, so the store clock must agree with the runner's clock to
  well within the drain interval.

`Compare` pairs one dedicated and one shared trial per pair, keeps the original run order and failure
evidence, and reports per-client paired differences with their median and range. It refuses trials whose
workload, client set, offered counts or scheduled rates differ, within a pair or across pairs, rather than
combining them. Latency spreads use only the pairs whose arm recorded an acknowledgement, and the paired
latency difference only the pairs where both arms did; the summary reports how many pairs each spread
used. An attempt without a client or events, with
an event listed twice, with an unknown outcome, sent before an event's schedule, or answered before it
was sent is refused, as is an accepted attempt without a response time. `Evaluate` applies the criteria
frozen before the run. A verdict is `inconclusive` when there are too few pairs, when events stay unresolved
after drain, when a trial carries failure evidence, or when no acknowledgement exists to measure. The
package reconciles recorded evidence only. It does not run trials, and its results describe the recorded
lab workload.

### Running paired delivery trials

`internal/usecase/fleet/deliverybench` produces those records. A `Protocol` is frozen before any result is
collected: the workload name, each peer's offered schedule and batch size, the matched retry policy, the
warm-up, the observation interval, the drain deadline, the number of pairs (at least 3) and the acceptance
criteria. `Validate` refuses a protocol whose schedule runs past the observation interval, repeats a peer,
or asks the criteria for more pairs than it runs.

`Plan` alternates which arm runs first in each pair (dedicated then shared, then shared then dedicated), and
every trial drives the same peers with the same plans. An optional single-peer calibration runs first
through a dedicated ingress and is recorded apart from the pairs. Each peer ships a batch when its last
event is due and resends a refused batch before shipping the next, honouring `Retry-After` when the protocol
says so. Event identities carry the trial ID and the trial's start, so a rerun of the same protocol never
reconciles an earlier run's rows. The runner reads the store once, after the drain deadline, and keeps only
rows for the identities the trial offered. A trial whose ingress cannot open or whose store cannot be read stays in the record with
its failure evidence. The record carries `ProtocolVersion` and the protocol's SHA-256 `Digest`. `Summarize`
refuses a record whose protocol no longer matches that digest, such as criteria edited after the run, or
whose paired trials differ from the plan: a dropped pair, a rewritten run order, an observation or drain
window that does not follow the protocol, or offered events the protocol does not schedule. Otherwise it
hands the paired trials to `Reduce`, `Compare` and `Evaluate`.

The transport sits behind `ports.DeliveryArrangement` and the time source behind `ports.DeliveryClock`. The
package tests drive an in-process fake that throttles per client address, as the fleet entry does, with a
virtual clock, so a protocol always replays the same way. Those replays check the runner, not delivery. A
delivery measurement needs a live arrangement with independently enrolled peers, each running
`DriveClient` in its own process, behind a dedicated and a shared ingress.

`test/livedelivery` is that arrangement on one host. `TestLiveDeliveryStudy` starts one `synapse-api`
process per peer (the dedicated arm) and one more (the shared arm), all against the same database, so only
the ingress differs between arms. Each peer is its own process: it enrols with its own token, reports its
host, registers its telemetry key, and for every trial runs `DriveClient` against the ingress the arm
assigns, shipping one signed telemetry batch per send and resending a refused batch unchanged. After each
drain deadline the coordinator reads the stored event identities with the commit time of the batch that
stored them, builds the trial from `TrialSkeleton`, and finally runs `Summarize`. The study is opt-in:

```bash
go build -o /tmp/synapse-api ./cmd/synapse-api
SYNAPSE_LIVE_DELIVERY_MODE=study \
SYNAPSE_LIVE_DELIVERY_API_BIN=/tmp/synapse-api \
SYNAPSE_LIVE_DELIVERY_API_ENV=/path/to/api.env \
SYNAPSE_LIVE_DELIVERY_OWNER_DSN='postgres://synapse:...@localhost:5432/trials?sslmode=disable' \
SYNAPSE_LIVE_DELIVERY_OUT=/tmp/study.json \
go test -run '^TestLiveDeliveryStudy$' -v -timeout 95m ./test/livedelivery
```

The API env file is the usual runtime configuration (runtime, migration and halt-writer DSNs,
`SYNAPSE_API_TOKEN`) with `SYNAPSE_FLEET_ENABLED`, `SYNAPSE_FLEET_ASSETS_ENABLED`,
`SYNAPSE_FLEET_HOST_INGEST_ENABLED`, `SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED` and
`SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED` set to `true`. The output file holds the record, every reduced
trial, the comparison and the verdicts.

## Purple coverage

Emulation expectations are compared against observed detections, so a missing detection is reported as a
coverage gap. See [Governed assessments](governed-assessment-workflows.md#purple-coverage).

Next: [AI triage review](ai-triage-review.md)

Response admission and halt writers coordinate with a tenant-scoped PostgreSQL
transaction lock, including tenants with no halt fence yet. These transactions
require `READ COMMITTED`; other isolation levels fail closed. When upgrading from
binaries that do not use this lock, drain response admission and halt requests and
restart all API instances together. Apply the same coordination when rolling back;
do not mix old and new halt writers. Runtime database roles keep read-only access
to halt fences, and the dedicated halt writer retains exclusive mutation rights.
