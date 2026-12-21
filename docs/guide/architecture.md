# Architecture

[Documentation home](README.md) · Previous: [CLI](cli.md) · Next: [Deployment](deployment.md)

Synapse is clean-architecture Go. Dependencies point inward only.

External CI/CD connections use the same rule: provider-neutral domain/use-case contracts depend on a code-owned registry, while Jenkins lives in infrastructure. See [External CI/CD integrations](integrations.md).

```
domain  <-  usecase  <-  adapter / infrastructure
```

## The dependency rule

| Layer | Path | May import |
| --- | --- | --- |
| domain | `internal/domain/*` | only domain and the standard library; `golang.org/x/net/idna` is the sole sanctioned pure-Go standards exception for canonical IDNA processing |
| usecase | `internal/usecase/*` | domain and the ports it defines |
| adapter | `internal/adapter/*` | usecase and domain |
| infrastructure | `internal/infrastructure/*` | the ports it implements, plus domain |
| platform | `internal/platform/*` | standard library, domain and ports |
| composition | `internal/composition/*` | usecase, infrastructure, and platform packages needed for shared composition |

All external I/O (database, tools, LLM, sandbox, storage) goes through ports, which are
interfaces in `internal/usecase/ports`. The domain stays pure, with no framework, database, or
tool types in it. `cmd/*` remains the composition root: it wires concrete implementations into the
interfaces in `main`, and holds no business logic. Shared wiring that is reused by multiple binaries
lives in `internal/composition/*`, above the platform and infrastructure packages it composes.

PR/MR decoration follows the same boundary. `ports.PRDecorator` carries only a normalized forge
target plus the quality-gate result, deterministic Markdown summary, and stored line annotations;
credentials stay outside the render payload. Project-analysis completion and the CLI gate finalize
path call the port fail-soft, and incomplete PR identity is skipped rather than guessed. The
server also passes the forge host from the project's git source (never from the CI payload); the
adapters resolve the credential for that host and, for GitHub Enterprise Server and self-managed
GitLab, send it only to the connector's operator-allowlisted API base on the same host.
Provider-specific network adapters and opt-in wiring are separate follow-up work, so this foundation
does not contact a forge by itself.

## Projects and engagements

A **Project** is a long-lived code-quality identity: it binds source and configuration and will
own its analysis history. An **Engagement** is a time-bounded security assessment whose scope,
authorization window, and lifecycle gate all execution. They are independent aggregates; neither
owns the other. Both may invoke the same analysis pipeline, while future project analyses reference
their Project instead of duplicating or forking that engine.

An **Assessment Cycle** owns rooted Assessment/Re-test ancestry and a frozen Asset/Project boundary. Immutable Snapshots own selected sealed run inputs; Comparisons own directional presence results. Closure manifests are built transactionally, sealed once, and thereafter may only be superseded. Their ordered path and typed immutable references remain tenant-scoped under forced PostgreSQL RLS. Lifecycle migrations and historical backfills are separate: API/worker startup never runs backfill commands, and all rollout gates default off.

## Notification event contracts

Notification producers append an immutable event and outbox record in the same tenant transaction. The event's `data` object holds the source facts that explain the action; projection may sanitize and select those facts for a template context, but does not fetch live display data. Event schemas and fixtures in `docs/guide/schemas/events/` are versioned public webhook contracts, and builders, built-in English/Vietnamese templates, and context goldens are kept in step by contract tests.

Engagement lifecycle and window events retain authorization boundaries and lead time. Finding comment events keep only a bounded excerpt; mention events retain validated user IDs, never a recipient's display text. Approval events retain their kind, status, and a public approver count; their immutable approver roster is stored separately by source identity for personal routing, while decisions remain console actions subject to `PermReview`. Incident updates and response completions record bounded immutable status facts and sanitized targets. An `evidence.chain_broken` event is critical and mandatory: it carries the affected engagement for reporting association but offers no rule filters, cannot be muted, and never makes a failed evidence chain reportable.

## Binaries

`cmd/` holds the service, operational, helper, and agent composition roots.

**Services**

| Binary | Role |
| --- | --- |
| `synapse-api` | HTTP API server, the primary service and largest composition root. |
| `synapse-worker` | Durable, lease-based job runner for recon, scheduled provider work, and background jobs. Leader-gated. `SYNAPSE_WORKER_PROFILE=control` runs the data-only kinds and every singleton; `execution` runs only the tool kinds. The ownership of every loop is inventoried in `docs/guide/background-ownership.md`. |
| `synapse-mcp` | Read and propose-only MCP integration. It has no executor and no gate, so it never executes. |

**Command line**

| Binary | Role |
| --- | --- |
| `synapse-cli` | CI-oriented scanner and code-quality gate using the same pipeline as the server. |

**Assessment lifecycle operations**

| Binary | Role |
| --- | --- |
| `synapse-assessment-backfill` | Resumable tenant-scoped historical singleton-Cycle backfill. |
| `synapse-assessment-snapshot-backfill` | Append-only projection of historical scan evidence into legacy Snapshots with explicit unknown coverage. |
| `synapse-finding-lineage-backfill` | Resumable conversion of legacy Findings into versioned Identities, immutable Observations, review Candidates, or explicit redacted Skip records. |
| `synapse-source-backfill` | Resumable, audited move of retained Project source from the local capture volume to the object store; never deletes the local copy. `verify-objects` reads object-backed captures back after a restore; `retire-lost` retires, with an audit entry, the source of an analysis whose local capture is lost. |
| `synapse-identity-backfill` | Fenced, resumable projection of legacy users into the identity model, plus shadow parity, rollback drill and person-audit delivery. `users` stays the writer of record. |
| `synapse-assessment-comparison-backfill` | Tenant-scoped shadow Comparison generation and deterministic failed-item repair. |
| `synapse-assessment-integrity` | Read-only Cycle integrity verification and deterministic repair-plan output. |
| `synapse-assessment-rollout-gate` | Offline fail-closed evaluator for canary, read-cutover, UI-default, and rollback evidence. |

Historical relationship review remains inside `synapse-api`: immutable candidates are derived from frozen Cycle, Snapshot, and Finding inputs. Confirmation creates only an append-only blocked repair plan; this slice has no graph-mutation executor.

**Sandboxed helpers**

Each isolates a capability-sensitive or untrusted-input workload out of the server process.

| Binary | Role |
| --- | --- |
| `synapse-callgraph` | `go/ssa` call-graph builder for reachability and taint. |
| `synapse-ast` | tree-sitter AST parsing of untrusted source. Exit code 3 means the backend is unavailable in a CGO-free build. |
| `synapse-cspm` | Cloud posture collection for AWS, Azure, and GCP. Read-only, with credentials passed by inherited file descriptor. |
| `synapse-dast-helper` | Governed DAST crawling and checks under kernel-enforced egress confinement. |
| `synapse-egress-broker` | The root-owned broker that attaches and configures a run's network namespace. It is the only component that runs `ip` and `iptables`, so the worker never holds that privilege. See [deployment](deployment.md). |
| `synapse-sandbox-check` | Conformance check for the sandbox on this host: filesystem confinement, effective capabilities, the memory limit, network isolation, and binary integrity. `-mode startup` on boot, `-mode full` to exercise every control, `-strict` to fail when one is unenforced. |

**Fleet agents**

| Binary | Role |
| --- | --- |
| `synapse-agent` | Host inventory and, on Linux, eBPF runtime detections. |
| `synapse-cluster-agent` | Kubernetes workload, exposure, and identity inventory. |

**AI-triage evaluation tools**

Offline governance utilities. None participates in a live scan.

| Binary | Role |
| --- | --- |
| `synapse-fptriage-eval` | Offline evaluation harness against golden datasets. |
| `synapse-fptriage-compare` | Deterministic candidate-versus-baseline promotion gate. |
| `synapse-fptriage-release` | Versioned promotion and rollback ledger. |
| `synapse-fptriage-curate` | Privacy- and label-reviewed reviewer-feedback curation. |
| `synapse-fptriage-drift` | Input distribution drift detection. |

## Tool integration

Light, pure-Go tools run in process as libraries. The SBOM producer and the advisory store are
among them: both are Synapse's own, so a stock scan shells out to no third-party scanner. Heavy or
capability-sensitive tools are shelled out to pinned binaries via argv arrays: the recon tools, and
Syft or Grype when an operator opts into either as a cross-check. The same rule isolates heavy analysis of untrusted source. The
call-graph builder runs only inside the sandboxed `synapse-callgraph` binary, never in the
server process.

## The AI analysis layer

The analysis layer is a cross-cutting concern that turns raw scanner and agent output into
confirmed findings. It is deterministic-first and gated. Every claim is a typed judgment with a
lifecycle of propose, verify, confirm. Gated capabilities promote only on a distinct verifier's
sealed verdict above the evidence threshold. The agent is propose-only, so it can never confirm
its own claim. No model ever sits in the report path.

## Persistence and migrations

Persistence is PostgreSQL when a DSN is set, and an in-memory store otherwise. Migrations are
numbered SQL files embedded in the binary. Development services apply them automatically; production
uses the dedicated `synapse-migrate` command with the owner credential before API, worker, and MCP
start with their runtime credential. A shipped migration is never edited. A new numbered file is appended.

Production rollouts are migrate-first and migrations must be backward-compatible and phased: apply the
schema expansion before deploying binaries that use it, and defer destructive changes until every older
binary is gone. The API remains live but reports stale schema through `/readyz`. A worker claims nothing
on stale schema: it waits up to `SYNAPSE_WORKER_DB_WAIT_TIMEOUT` and then exits with status 75. The MCP
server refuses startup, because it has no readiness endpoint to withdraw. Readiness
accepts only an applied database migration newer than the binary's embedded maximum, which permits
that migrate-first overlap while rejecting a missing, down, or divergent required migration.

When upgrading across migration 0288, [drain the fleet ingestion routes](fleet-blue-team.md#switching-coverage-writers)
before switching API versions. Schema readiness alone cannot tell whether an API can resume a pending
coverage repair.

With `SYNAPSE_PROJECT_SOURCE_STORE=object`, a worker scan uploads its captured source to the object store
first. It then commits the analysis, projections, audit entry, scan terminal state and queue terminal state in one tenant transaction that
requires the current claim fence and an unexpired lease. A worker whose claim was reclaimed cannot
finalize. Each analysis records the backend that holds its source, and readers never fall back from the
object store to the filesystem.

## Production topology

Production runs three process groups on two planes (#1559):

| Group | Plane | Artifact | Owns |
| --- | --- | --- | --- |
| API | Kubernetes | control image | admission, queries, dispatch, the grant authority, startup barriers and per-replica loops |
| Control worker (`SYNAPSE_WORKER_PROFILE=control`) | Kubernetes | control image | every data-only queue kind; its leader runs every singleton under `SYNAPSE_SINGLETON_OWNER=control` |
| Execution worker (`SYNAPSE_WORKER_PROFILE=execution`) | native EC2 hosts | worker package | the tool-running kinds, behind the launch gate, the drain contract and the Auto Scaling lifecycle hooks |

The migration Job runs from the control image and is the only workload with the owner credential. An API
with live response execution keeps its periodic response loop. [Background ownership](background-ownership.md)
lists every owner, [deployment](deployment.md) the packaging and host lifecycle, and
[topology cutover](topology-cutover.md) the move from the legacy layout.

Next: [Deployment](deployment.md)
