# Documentation publishing foundation

For destination setup, report release and scheduled PDF delivery, see
[Governed document publishing](document-publishing.md). This reference
describes how a publication remains tied to its source and destination when
work resumes, a report changes or an operator removes it.

Publishing uses the [shared write lifecycle](ticketing-foundation.md#shared-write-lifecycle)
and an existing integration connection. It owns its own links, commands,
receipts and schedules. The CI scheduler, `integration_operations`, Project
bindings and ordinary notification deliveries do not track a publication.

## Links and intents

A **link** tracks the current remote object for one target. It stores the remote
identity, URL, version or opaque revision token, content hash and a local
`revision`. The local revision advances when a write changes the link.

An **intent** records a single release, republish or removal command. Completion
and the link change commit together in a PostgreSQL transaction or memory
critical section. If the store refuses the link change, completion also fails.
Each subsequent operation uses a new intent.

## What a target is

The identity within a tenant consists of the integration, source kind, source
reference, scope parent and container. Different parents never share a link
even if their source references and containers match.

| Source kind | Scope | Source reference |
| --- | --- | --- |
| `engagement_report` | Engagement | `engagement:<id>` |
| `assessment_closure_report` | Project | `assessment-cycle:<id>` for a completed cycle with an active closure manifest |
| `project_quality_summary` | Project | `project:<id>` |

Domain validation and a database constraint reject a source kind in the wrong
scope. The source reference stays stable across revisions. The stored artifact
identifies the actual report content. The container identifies the remote
location, such as a Confluence space. Publishing to another container creates
a different target. A page parent within that container is a creation attribute.

Scope parents use tenant-scoped composite foreign keys with `ON DELETE RESTRICT`.
A published document prevents deletion of its Engagement or Project.

## Actions

| Action | Effect on the target |
| --- | --- |
| `create` | Create the first remote object. The link starts at revision 1 with the intent ID as its ID. |
| `update` | Write a new version of the linked object. Its remote ID must stay the same. |
| `purge` | Permanently remove a managed publication and retire its link. A purged target cannot be recreated. |
| `snapshot` | Publish a new Notion page, retaining earlier snapshots and moving the current link to the new page. |
| `trash` | Move the current Notion page to recoverable Trash. A later snapshot can reactivate this link. |

The first Notion publication uses `create`. Only the
[destination-managed snapshot profile](document-publishing.md#configure-notion-destination-managed-snapshots)
can use `snapshot` and `trash`. Both require the current local link revision.

## Completion rules

Only `create` can complete without an existing link. Other actions must name the
correct link. The target and access profile must match. Only `snapshot` may
replace the page ID. Removal preserves the prior page ID, URL and remote
version or token, records the removal kind and advances the local revision.

For numeric versions a newer completion advances the link. An older completion
remains in intent history without changing the current link. Drive, SharePoint,
OneDrive and S3 use opaque tokens that are compared for exact equality. An
identical version or token with identical content is a replay. A different hash
under that same version or token is a conflict. The S3 token is the current
body ETag. A byte-for-byte restore can have the same ETag even when its
VersionID differs.

## Idempotency and uncertainty

The [shared lifecycle](ticketing-foundation.md#shared-write-lifecycle) applies
even when the original command finishes during a replay lookup. The command
identity covers the target, action, link, payload digest and content hash.
Workers checkpoint acknowledged steps with their lease and progress revisions.
A checkpoint can yield an unfinished command for the next worker pass.

For restricted destinations, recovery verifies the remote marker and the
specific operation's receipts and revision. A 404 alone cannot prove purge.
A partial purge stays uncertain until verified. An ambiguous Notion mutation
requires operator review and has no automatic reconciliation or resume.
See [Release and unpublish](document-publishing.md#release-and-unpublish)
for provider-specific checks.

## Listing

`ListLinks` returns the newest links in one scope with a limit of 1 to 100.

## Storage and rollout

Migration `0241` introduced `document_links` and `document_intents` with
`synapse_enable_tenant_rls` and tenant-scoped composite foreign keys. Every
operation requires an explicit tenant. Apply the full
[migration sequence](deployment.md#migration-rollout) before upgrading the
API and workers, including later release, schedule and snapshot migrations.

An intent has no foreign key to the link it wrote to, so the intent, which is the evidence of
a remote write, outlives the link.

Roll back application code while retaining these tables if document data has been written.
Schema rollback refuses to drop populated tables; after an explicit data retention decision
and removal of the records, an empty schema can be rolled back and installed again. Memory
storage is non-durable development persistence.

## Verification

One conformance suite, `internal/testutil/docpublishconformance`, runs against both adapters.
It covers replay and mismatched commands, cancellation, tenant boundaries, scope parents,
concurrent creation and claims, atomic completion for create and update, stale and
contradicting completions, and multiple-match reconciliation. The PostgreSQL tests add
unprivileged RLS, reopened connections, the CHECK and foreign-key guards, and fresh,
upgrade, rollback and re-apply migration runs.
