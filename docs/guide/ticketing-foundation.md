# Ticketing foundation

For operator steps, see [Jira ticketing](jira-ticketing.md) and
[Ticket providers](ticket-providers.md). Ticketing and
[document publishing](docpublish-foundation.md) use the same connection
registry and write lifecycle. Each owns its own tables, scope rules, remote
identities and recovery checks.

## Shared write lifecycle

An intent records one authorized remote operation. In both domains the
request key is scoped to the tenant and integration. An identical replay
returns the existing intent. Changing the command under the same key is a
conflict. The intent ID determines its correlation marker.

The pure `internal/domain/writeintent` package defines these transitions.

| From | Evidence or action | To |
| --- | --- | --- |
| `pending` | A worker claims the intent with a lease | `in_flight` |
| `in_flight` | The provider acknowledges the write | `done` |
| `in_flight` | A definite refusal with a bounded error code | `failed` |
| `in_flight` | Ambiguous response or expired lease | `uncertain` |
| `failed` | The domain authorizes a retry | `pending` |
| `uncertain` | One verified result (`reconcile_found`) | `done` |
| `uncertain` | Multiple matches (`reconcile_multiple`) | `uncertain` |
| `uncertain` | The domain accepts evidence of absence (`reconcile_absent`) | `pending` |

Only `done` is terminal. No worker can claim an `uncertain` intent directly.
A timeout or empty search alone never authorizes another write. The provider
workflow decides which evidence is sufficient and whether a human must intervene.
For domain-specific exceptions, see [ticket recovery](#ticket-completion-and-recovery)
and [publication recovery](docpublish-foundation.md#idempotency-and-uncertainty).

## Ticket scope and identity

Mappings attach an existing integration to one Project or one Engagement.
A manual link attaches an HTTPS URL to a finding without a provider connection.

Opening an intent verifies that its finding belongs to the requested engagement.
A project mapping must match that engagement's authoritative `ProjectID` through
the tenant's project analysis context. `AssessmentProjectID` is a separate visible
assessment association and cannot authorize a project mapping.
Finding responses return the latest 100 links and intents. Mapping queries filter
the authoritative scope before applying their bound.

## Ticket completion and recovery

Submission checks the preview digest and persists the final provider payload.
The worker uses the stored snapshot even when the finding changes. A claim
uses a version check and the outbound deadline is shorter than its lease.
For Jira, exactly one verified match for the original correlation label
completes the intent. Search lag, no result or an incomplete response leaves
it uncertain. Multiple matches record `multiple_matches` for human review.
An explicit administrator retry requires an audited reason and acknowledgement
of the residual duplicate risk. See [Resolve an uncertain ticket](ticket-providers.md#resolve-an-uncertain-ticket).

Acknowledgement and reconciliation-found transitions require a verified remote
ticket ID and canonical HTTPS URL. Both adapters persist these on the completed
intent and create its finding link in the same transaction or critical section.
A matching provider link is reused. A manual link to the same URL is promoted to
the verified provider identity, retaining its ID and creation time. A conflicting
provider identity aborts completion and leaves both intent and link unchanged.
An explicit later unlink removes the display association; the completed intent
retains the remote identity needed for recovery.

## Storage and rollout

The original mapping, link and intent tables use tenant-scoped composite
foreign keys and `synapse_enable_tenant_rls`. Credentials stay in the
integration vault. Audit records omit query data, raw provider responses
and credentials.

Service constructors require a store, finding and engagement readers, ID generator
and clock. The memory adapter requires its parent engagement and finding stores
so missing or foreign finding references fail consistently. Every operation
requires an explicit tenant; a missing tenant fails validation. Both adapters honor
context cancellation and use version checks to permit one successful claim per intent.
The PostgreSQL adapter commits each change in a tenant-scoped transaction; a new
connection reads the same intent and its current state after a restart.

Run the normal migrate-first deployment workflow to install migration `0230` before
using the PostgreSQL store. It adds tables without changing existing integrations.
Roll back application code while retaining these tables if ticket data has been
written. Schema rollback refuses to drop populated ticket tables; after an explicit
data retention decision and removal of ticket records, an empty schema can be rolled
back and installed again. Memory storage is non-durable development persistence;
PostgreSQL also validates references to existing integrations and scopes. A finding
or engagement referenced by a durable intent cannot be deleted; retained intent
history produces a conflict rather than silently discarding remote-write evidence.

The shared store conformance tests cover replay, mismatched commands, cancellation,
tenant boundaries, parent references, concurrent creation and claims, atomic remote
completion, classified rejection and multiple-match reconciliation. PostgreSQL tests
additionally cover unprivileged RLS, reopened connections, retained finding history
and fresh/upgrade/rollback migrations.

## Native ticket destinations

Ticket destinations are registered integrations with the `tickets` capability. Their
outbound IDs are deliberately separate from inbound forge integrations: GitHub Issues
is `github-issues` and GitLab Issues is `gitlab-issues`. The existing `github`
integration remains the inbound webhook provider; it does not become an outbound ticket
destination.

GitHub Issues accepts only a private repository with Issues enabled and a connector
identity that has push, maintain, or admin repository access. GitLab Issues creates
only confidential issues and requires project access. Both providers use the existing
tenant- and forge-host-scoped SCM connector credential. Ticketing never stores a second
GitHub or GitLab credential. SaaS requests use the documented API origins; a
self-hosted connector can be used only through its validated API base and the
operator's host and private-network rules. Repository/project privacy and access are
rechecked before each outward write. A connector change between that check and the
write fences the intent as `credential_changed` without sending the request.

[Provider setup](ticket-providers.md) covers endpoint and credential requirements.
Azure Boards, ServiceNow and Linear use sealed write-only credentials. The API
and audit log omit them.

Native providers serialize their exact request body during Preview. Synapse persists
that wire payload, its digest, and a code-owned correlation-marker location; Submit
only adds the marker to that frozen payload. A worker never rebuilds a payload from
current finding data. Native mappings use their discovered visibility policy
(`private_repository`, `confidential_issue`, or `provider_access`) and do not permit a
waiver. Grouping, status transitions, Jira labels, priority mappings, components, and
custom Jira fields are rejected for these providers because their serializers do not
support them.

Polling and reconciliation are read/propose-only. A terminal remote state can create a
reviewable local proposal, but it never changes a finding's triage or status directly.
Marker recovery is bounded and verifies provider-specific privacy, project/team, and
marker facts before it can settle an uncertain create. A missing, incomplete, malformed,
or duplicate search result remains uncertain rather than authorizing another write.

The ticket metadata endpoint is `GET /api/v1/integrations/{integrationID}/ticket-metadata`.
It returns the discovered destination, type, native visibility policy, and explicit
support flags. It is the provider-neutral alias; the existing `jira-metadata` route
remains for Jira callers.

## Polling and deployment

Inbound ticket polling claims due targets atomically by tenant and reserves their
next poll before provider I/O. A successful target has a one-minute minimum
interval; unavailable targets wait five minutes. A 429 waits at least five minutes
and never shortens a longer provider `Retry-After`, including a refusal during
integration-identity lookup. Other targets on the same integration are skipped
for that pass after a throttle. Deadlines survive restarts and stale completions
cannot shorten a newer claim or delay. This is per-target scheduling, not an
integration-wide quota limiter: previously unclaimed targets can still issue a
request on a later pass. Size the target set against the provider's quota, allowing
for privacy/access preflights, identity reads, discovery and outward writes.
A GitHub target normally requires both a repository preflight and the issue read.

Apply the provider retry-scheduling migration before upgrading APIs and workers,
and upgrade every worker before relying on the interval or throttle guarantees.
Older binaries do not observe the new due columns. Disable affected integrations
and drain workers before rollback; the migration refuses to remove future poll
claims or provider-directed deferrals. Prefer a forward repair when a delay is
still active.

Focused adapter and workflow tests cover request construction, privacy checks,
credential rotation, marker recovery and tenant boundaries. See the
[provider evidence](ticket-providers.md#provider-evidence) for the separate
sandbox results and their limits.
