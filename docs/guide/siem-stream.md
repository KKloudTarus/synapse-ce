# SIEM streams

Open **Settings → SIEM** to export committed audit and incident events.
Each destination has its own cursor. Notification channels and delivery
history do not control this stream. Check the [SIEM settings](configuration.md#siem-streams)
and [worker ownership table](background-ownership.md) before enabling a destination.

## Who can manage sinks

Reading sinks and their status, and pausing, resuming or testing a sink, need the
`manage_integrations` permission, held by `admin` and `integration_admin`. Creating a
sink, editing it (data class, allowed hosts), rotating its secret and changing its host
need `administer`, which only `admin` holds. Machine roles hold neither.

## Set up and test a destination

1. Confirm the intended collector, audience and retention policy. As a tenant administrator, open **Add sink**. The first destination form opens automatically.
2. Select the provider before entering the [origin, target and write-only credential](#credentials-and-hosts). Switching providers clears these fields. The console exports **Signal** only.
3. Confirm the destination and choose **Add sink**. A new sink starts enabled. Open **Status** to review each partition's cursor, lag, backlog age and coverage. A lag value counts records waiting for delivery. It does not indicate a pause.
4. Use **Test** only when the destination is approved to receive a synthetic Signal record. This sends one record even when the stream is paused and leaves its cursor unchanged. Check the result and completion time on that destination. These describe the test in the open page.
5. If the test fails, check the reported error, credential and target. Use **Refresh status** to read stream progress without sending a test. Check the collector separately when you need proof that an event is searchable.

## Read the acknowledgement

**Success requires** describes the configured condition. **Test passed** means
the test met that condition. **Test failed** or **No test run on this page**
gives no receipt evidence. Check stream status separately for production batches.

| Mode | Condition for progress | What to check at the destination |
| --- | --- | --- |
| Splunk HEC acceptance | HTTP 200 and HEC code zero | Search independently for the record ID. HEC acceptance alone does not prove indexing. |
| Splunk indexer acknowledgement | The receipt poll returns true | Confirm search results separately. A receipt alone does not advance the cursor. |
| Elasticsearch | Consecutive successful bulk items up to the first failure | Inspect item results and retrieve documents by ID. A 409 cannot confirm the stored content. |
| Syslog over TLS | The complete framed message was written | Check receiver parsing and storage by `MSGID`. Syslog supplies no application acknowledgement. |
| Microsoft Sentinel | Azure Monitor Logs Ingestion returns HTTP 204 | Query the destination table by `SynapseRecordId` to check visibility. |

## What is exported

- Tenant audit rows on the v2 hash chain, from genesis unless an operator
  explicitly starts a new generation at the current head.
- Incident events captured in the same transaction as the append. A historical
  backfill uses a separate cursor and is not described as happening before the
  live stream.
- Legacy v1 audit rows are not part of the tenant chain. The status page says
  so. They are not marked verified.

Audit row ids are not a gap when they skip. Other tenants and rolled-back
inserts leave holes. A row whose previous hash does not match the cursor stops
that partition. Nothing is skipped automatically.

## Delivery

Export is at least once. A worker can crash after the destination accepts a
batch and before Synapse stores that result. The next attempt sends the batch
again. Record ids stay stable so the destination can collapse duplicates.
Use the configured acknowledgement mode when diagnosing a replay.

Splunk HTTP 200 is not enough. The HEC code must be success. Indexer
acknowledgement is used only when the sink is configured for it. Splunk Cloud
does not provide indexer acknowledgement; leave that mode off there. An
acknowledgement can expire or be lost, and it does not prove the event is
searchable.
The HEC receipt is stored in the open batch before polling. Later ticks,
including after a worker restart, poll the same receipt without another POST.
A crash between HEC acceptance and storing the receipt can still cause a
duplicate POST. After eight unsuccessful polls, the sink blocks for an
operator; resume continues polling the stored receipt.

Elasticsearch bulk responses are read item by item. The cursor moves only
through the contiguous successful prefix. HTTP 409 is not treated as proof
that the current document was stored. The target is one normal index, not a
data stream.

Syslog uses RFC 5424 messages with the RFC 5425 octet-counted TLS framing.
Each completed frame write advances the contiguous prefix, but syslog has no
application-level acknowledgement: a disconnect after a collector accepts a
frame can cause that frame to be replayed. The stable syslog `MSGID` lets a
collector correlate those duplicates; it is not proof that the collector has
indexed the record.


Microsoft Sentinel uses the Azure Monitor Logs Ingestion API for Azure public
cloud. Set the origin to the DCR direct-ingestion endpoint from a DCR created
with `kind: Direct`, or to a DCE whose logs-ingestion endpoint is publicly
reachable. The origin must be under `*.ingest.monitor.azure.com` on HTTPS
port 443. Private Link DCEs are not supported by this sink because outbound
SIEM dialing rejects private network addresses.

Set the target to `dcr-<immutable-id>/Custom-<stream>`. Azure Monitor custom
stream declarations must start with `Custom-`. The sealed credential is a
one-line JSON object with `tenant_id`, `client_id`, and `client_secret`;
the application needs the Monitoring Metrics Publisher role on the DCR.
Synapse requests the Azure public-cloud
`https://monitor.azure.com/.default` scope and advances only after the
ingestion endpoint returns HTTP 204.

Each Sentinel input row carries `TimeGenerated` as an RFC 3339 UTC
datetime derived from the exported event timestamp, `SynapseRecordId`,
`SynapseSourcePosition`, `SynapseSourceHash` when the source has one, and
the original redacted event as `SynapsePayload`. Declare those fields in the
DCR `streamDeclarations` entry and in the destination custom table:

| Column | Type |
| --- | --- |
| `TimeGenerated` | `datetime` |
| `SynapseRecordId` | `string` |
| `SynapseSourcePosition` | `dynamic` |
| `SynapseSourceHash` | `string` |
| `SynapsePayload` | `dynamic` |

With the same five columns on a table such as `SynapseSIEM_CL`, the DCR can
use the pass-through transformation `source`; no timestamp conversion is
required. The corresponding data flow uses the same custom stream name as the
target, for example `Custom-SynapseSIEM`, and an output stream matching the
custom table, for example `Custom-SynapseSIEM_CL`.

Azure Monitor replaces `TimeGenerated` with the receive time when the supplied
value is more than two days old or more than one day in the future. This can
happen during historical backfill. The original event timestamp remains in
`SynapsePayload.time` as Unix epoch milliseconds, so use that field when the
source event time must be preserved independently of Azure's time-window rule.

For incident streams, `SynapseSourcePosition.stream_seq` is contiguous and
can be used to surface a missing numeric sequence in Sentinel. Audit database
IDs can legitimately contain holes, so do not treat an audit ID jump as a
gap. Synapse verifies the audit hash chain before export;
`SynapseSourceHash` records the verified chain position for downstream
evidence. A simple incident-gap query for a table named `SynapseSIEM_CL` is:

```kusto
SynapseSIEM_CL
| extend Source = tostring(SynapseSourcePosition.source)
| extend StreamSeq = tolong(SynapseSourcePosition.stream_seq)
| where Source in ("live", "historical") and isnotnull(StreamSeq)
| sort by Source asc, StreamSeq asc
| serialize PreviousSource = prev(Source), PreviousStreamSeq = prev(StreamSeq)
| extend GapDetected = Source == PreviousSource and StreamSeq > PreviousStreamSeq + 1
| extend DuplicateDetected = Source == PreviousSource and StreamSeq == PreviousStreamSeq
| project TimeGenerated, SynapseRecordId, Source, StreamSeq, PreviousStreamSeq, GapDetected, DuplicateDetected, SynapseSourceHash
```

## Privacy

The sink data class defaults to signal. An engagement whose policy is unknown
does not rise above signal. A record with no engagement stays at signal.
`none` suppresses the record and is not a gap.
The current API and worker do not install a shared engagement policy, so the
settings page offers Signal only. An API request for Summary or Detail stores
that request but exports Signal until the shared policy is wired. Incident and
vulnerability events that lack required OCSF fields use the versioned Signal
envelope instead of disappearing into quarantine.

Signal carries the event type, severity, and a console link when
`SYNAPSE_SIEM_PUBLIC_BASE_URL` is configured. Summary can add a title, actor, and host. Detail can
add an advisory id, asset id, or comment. Raw audit metadata and raw incident
payloads are not serialized. Text passes through the shared secret scrubber.
For Microsoft Sentinel, both the sealed-credential plaintext and its decoded
`client_secret` value are registered as known secrets before an event is
serialized, so a source field containing the client secret is redacted too.
The source-chain hash in the payload is a reference to the local chain. It is
not a digest of the redacted body. The redacted body has its own digest.

## Finding export and schema validation

Finding workflow audit rows now map to OCSF detection findings (2004), or
vulnerability findings (2002) at Detail when the stored audit metadata includes a
CVE identifier. Create maps to Create; assignment, writeup and promotion map to
Update. Status and retest events use their recorded status: remediated or false
positive maps to Close; open, triage or confirmed maps to Update. Comments,
unknown verbs or missing/unknown status use the audit envelope with a fixed
`fallback_reason`. A missing finding identity also uses that envelope. Lower data
classes use detection findings without exporting advisory details. Incident
findings (2005) retain the existing owner and event-status requirements; missing
fields or a Signal ceiling produce an incident envelope with `fallback_reason`.

The source facts come only from the committed, hash-verified audit metadata or
captured incident event. The exporter never loads the current finding to fill a
missing title, severity or advisory. Existing Findings-service audit rows commonly
have no title; status, retest and promotion rows commonly have no severity.
Titles remain absent and severity is Unknown (0). Replay of the same facts,
policy, secrets and mapping version preserves the body, digest and record ID.
Record IDs remain tenant-specific. The mapping version is `synapse.siem.v2`.
Detection console links use `finding_info.src_url`.

Every newly prepared OCSF record passes the complete offline JSON Schema validator
before sealing. The vendored OCSF 1.5.0 schemas, upstream commit, checksums, profile
selection and license are documented in
`internal/infrastructure/siem/ocsf/schemas/README.md`. The existing `ValidateOCSF`
function adds producer and mapping constraints; it does not replace JSON Schema
validation. Invalid OCSF is quarantined with `schema_validation`; no payload or
source-valued validation error is sent or stored. Existing sealed batches retain
their prepared bytes across retries, including batches prepared by older versions.

## Credentials and hosts

Secrets are sealed with the vault key and associated data that includes the
tenant, sink, and provider. API responses return the origin, not the secret.
Replacing the secret keeps the cursor. Replacing the host pauses the sink,
drops prepared batches, and requires an explicit choice: continue from the
cursor, or start at the current head so the old backlog is not sent to the
new host.

Splunk and Elasticsearch destinations must be `https`; syslog destinations
must be `tls://host:port` and include a port (normally `6514`). All reject
userinfo, paths, queries, private, loopback, and metadata addresses. Syslog
uses the shared safe dialer, which resolves and checks the address actually
dialed; it verifies the certificate and hostname using TLS 1.2 or newer and
never disables verification.

The write-only syslog credential is a sealed JSON object. Use `{}` with the
system trust store, optionally add `ca_pem` for a private CA, and provide both
`client_cert_pem` and `client_key_pem` for mutual TLS. A lone certificate or
key is rejected. Private collector addresses remain blocked.

A syslog message is one RFC 5424 frame, octet counted as RFC 5425 requires:

```
147 <134>1 2026-10-18T13:28:56.123456Z - synapse - syn-ac63669f1be0… - ﻿{"schema":"synapse.siem.audit.v1",…}
```

Priority 134 is facility `local0` with severity `informational`. Hostname,
process id and structured data are the nil value. The app name is the sink
target, one to 48 printable US-ASCII characters. The message id is a digest of
the record id, 32 characters, so a receiver can deduplicate a replay without
reading the body. The message is the exported record after a byte order mark,
which is how RFC 5424 marks a UTF-8 payload. The timestamp carries at most six
fractional digits, because RFC 5424 bounds the fraction at
`TIME-SECFRAC = "." 1*6DIGIT`.

The Splunk credential is one HTTP Event Collector token, sent as
`Authorization: Splunk <token>`. The target is the collector path, normally
`/services/collector/event`. HTTP 200 is not success on its own: the HEC code
in the body must be zero, and a non-zero code blocks the batch instead of
retrying it, because the same token would answer the same way.

Indexer acknowledgement needs both sides set. Create the token with
`use-ack 1` and configure `indexer_ack` through the sink API. The sink then sends its
channel as the `X-Splunk-Request-Channel` header and as the `channel` query
parameter, keeps the numeric receipt the collector returns, and polls
`/services/collector/ack` until the indexer confirms it. A receipt is not an
acknowledgement: nothing advances until the poll comes back true. With a token
that has acknowledgement off, select `hec_acceptance` instead. **Test** polls
once. A pending acknowledgement at that instant fails the test. The stream
can continue polling a saved receipt across worker passes.

The Elasticsearch credential is one API key, sent as
`Authorization: ApiKey <credential>`. Store the `encoded` field that
`POST /_security/api_key` returns, which is the base64 of `id:api_key`. Pasting
the bare `api_key` or the `id` gives a 401 on every send, recorded as a blocked
batch. Give the key index privileges on the destination index only.

The Elasticsearch target is the index name. The sink rejects a name that holds
a path separator, starts with `_`, or carries a line break, and the cluster
rejects the rest of what it disallows, including uppercase, so a refused name
fails the whole batch rather than part of it.

## Operations

**Pause** stops new stream sends and preserves the cursor. A block means that
delivery needs attention even if the sink is enabled. Inspect **Status** and
repair the cause before choosing **Resume**. Resume clears a pause or block
without skipping the cursor. If the source chain is still broken, the next
pass blocks again. A destination can receive a duplicate when it accepted a
record before the worker could persist the result.

Export acknowledgements are not written back into the audit log. Configuration
changes are. Batch state and metrics are the operational record.

Set `SYNAPSE_SIEM_ENABLED=false` on all API/writer and worker replicas to stop
both incident capture and outbound sends. Events written while capture is off
do not enter the live partition; use a historical backfill before relying on
coverage after re-enabling. Pausing a sink only stops sends and keeps capture
active. Tenants without an enabled sink do not capture incident identities.

After seven days, a bounded sweep removes sealed batch payloads, completed
batch manifests, and obsolete credential versions. It prunes incident capture
rows only below every sink's committed cursor, including paused and blocked
sinks, while retaining one anchor row. Each removed identity is tombstoned.
Historical backfill does not assign a new sequence to a tombstoned event.
Events that were never captured, including those written while the kill switch
was off, can still be backfilled. A new sink starts from the retained anchor
if old capture rows were pruned. The incident counter is never reset. Capture,
prune, and backfill take the same per-tenant retention lock.

When metrics are enabled, SIEM delivery counters are on the worker `/metrics`
listener. If notification delivery metrics are also enabled, both series share
that listener. Give API and worker distinct metrics addresses if they share a
host; both default to `127.0.0.1:9090`. `SYNAPSE_SIEM_PUBLIC_BASE_URL` is a
bare `https` origin. It does not use the shared console-link builder, so a
deployment prefix on `SYNAPSE_PUBLIC_BASE_URL` is not applied to SIEM links.

## Verifying a destination against a real service

The following optional suites write to real test destinations. Use dedicated,
authorized test resources. Supply credentials through protected environment
variables and keep their values out of shell history.

### Syslog over TLS

```bash
export SYNAPSE_TEST_SYSLOG_ORIGIN=tls://syslog.example:6514   # must match the receiver certificate
export SYNAPSE_TEST_SYSLOG_ADDR=127.0.0.1:16514               # where to dial
export SYNAPSE_TEST_SYSLOG_CA=/path/to/ca.pem                 # optional, for a private CA
export SYNAPSE_TEST_SYSLOG_LOG_URL=http://127.0.0.1:16515/parsed.log   # optional read-back
export SYNAPSE_TEST_SYSLOG_APP=synapse-live                    # optional
go test ./internal/infrastructure/siem/syslog -run TestLive -count=1 -v
```

The suite delivers the three record shapes a real export produces, then reads
the receiver's own parsed output back and asserts each frame arrived with its
app name, its message id, priority 134 as `local0`/`informational`, and the
exported record as the message. A completed TLS write is the only
acknowledgement syslog gives a sender, so the read-back is what turns that
write into evidence that the receiver's RFC 5424 parser accepted the frame.

It also proves verification is mandatory: against a receiver signed by a
private CA, a credential of `{}` is blocked with
`syslog TLS certificate verification failed` rather than delivered or retried.

The origin and the dial address are separate because a sink origin can never
name a loopback address: `siem.ForbiddenHost` refuses it in the domain layer,
before any dial policy runs. The suite therefore resolves the origin itself and
leaves address policy to the shared dialer's own tests. Hostname verification
is real: the origin host has to match the receiver certificate.


### Splunk

```bash
export SYNAPSE_TEST_SPLUNK_URL=https://127.0.0.1:18088
# Supply SYNAPSE_TEST_SPLUNK_TOKEN with acknowledgement off.
# Optionally supply SYNAPSE_TEST_SPLUNK_ACK_TOKEN with use-ack 1.
export SYNAPSE_TEST_SPLUNK_CA=/path/to/ca.pem                         # optional
export SYNAPSE_TEST_SPLUNK_MGMT_URL=https://127.0.0.1:18089           # to search
# Supply SYNAPSE_TEST_SPLUNK_MGMT_AUTH for search readback.
go test ./internal/infrastructure/siem/splunk -run TestLive -count=1 -v
```

The suite delivers the three record shapes a real export produces (the audit
envelope, an OCSF detection finding and an OCSF incident finding), then searches
them back through the management API and asserts each one is indexed under the
`synapse:siem` sourcetype, findable by its indexed `record_id`, with the body
unchanged and the cursor fields intact: `source.id` with `source.source_hash`
for the envelope, and `unmapped.synapse_source_position` for a finding. Those
are the fields a consumer reads to place an event in the stream and notice a
hole. `record_id` is an indexed field, so a search has to select it explicitly.

With an acknowledgement token it also exercises the receipt: the delivery
returns a receipt and acknowledges nothing, the poll confirms it once the
indexer has the data, and a receipt the collector never issued stays
unconfirmed. Then it drives the rejection paths: a wrong token, an empty batch,
and indexer acknowledgement asked of a token that does not have it.

The management credential is separate because a collector token cannot search.
A sink in production needs only the collector token.

### Elasticsearch

```bash
export SYNAPSE_TEST_ELASTIC_URL=https://127.0.0.1:19243
# Supply SYNAPSE_TEST_ELASTIC_API_KEY with the encoded API key.
export SYNAPSE_TEST_ELASTIC_CA=/path/to/ca.pem   # optional, for a private CA
export SYNAPSE_TEST_ELASTIC_INDEX=synapse-siem-live   # optional
go test ./internal/infrastructure/siem/elastic -run TestLive -count=1 -v
```

The suite delivers the three record shapes a real export produces (the audit
envelope, an OCSF detection finding and an OCSF incident finding), then reads
each document back and asserts the stored body is what was sent and that the
cursor fields survived: `source.id` with `source.hash_version` and
`source.source_hash` for the envelope, `unmapped.synapse_source_position` with
`unmapped.synapse_source_hash` for a detection finding, and
`unmapped.synapse_source_position.stream_seq` with the event identity for an
incident finding. Those are the fields a consumer reads to place an event in
the stream and notice a hole. It also replays the batch to show a replay
acknowledges without duplicating a document, and drives the rejection paths: a
wrong credential, an index the cluster refuses, and a record the index mapping
cannot accept.

The API key needs index management on the test index, because the suite creates
and drops it. A sink in production needs only write access.

The live client dials under `safehttp.OperatorPolicy`, which admits a loopback
address. A tenant-configured destination never gets that policy: private,
loopback and metadata addresses stay blocked for sinks. TLS verification is on
in the suite as it is in production; only the trust anchor changes when
`SYNAPSE_TEST_SPLUNK_CA` or `SYNAPSE_TEST_ELASTIC_CA` is set.

## What this release does not prove

The Microsoft Sentinel driver has local contract coverage. Those results
do not verify receipt in an Azure table. A console screenshot alone cannot
establish downstream delivery for any provider. The current Signal ceiling
and network limits still apply.

