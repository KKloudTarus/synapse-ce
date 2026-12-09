# Synapse documentation

**Verify Everything. Trust Nothing.**

Synapse is a governed control plane for supply-chain, code, cloud, offensive, and runtime security
assessments. These guides cover the first scan, production operations, governance, integrations, and the
architectural boundaries that keep execution auditable.

[Landing page](https://synapse.kkloudtarus.net/) · [GitHub](https://github.com/KKloudTarus/synapse-ce) · [License](https://github.com/KKloudTarus/synapse-ce/blob/main/LICENSE)

## Get started

| Guide | What it covers |
| --- | --- |
| [Introduction](introduction.md) | The product model, safety principles, and assessment flow |
| [Installation](installation.md) | Supported platforms, requirements, tools, and install paths |
| [Quickstart](quickstart.md) | Run the dashboard and complete a first supported scan |
| [Features](features.md) | Shipped capabilities and honest platform limits |
| [Screen walkthrough](ui-walkthrough.md) | Find a dashboard screen and follow its controls on desktop or mobile |

## Assessment workflows

| Guide | What it covers |
| --- | --- |
| [Project code quality](project-code-quality.md) | Projects, analyses, issues, hotspots, profiles, gates, and source views |
| [Governed assessments](governed-assessment-workflows.md) | Engagement scope, evidence, imported artifacts, threat models, work orders, purple coverage, and write-ups |
| [Vulnerability intelligence](vulnerability-intelligence.md) | Sources, synchronization, reconciliation, risk changes, rollout, and recovery |
| [Cloud posture](cloud-posture.md) | Read-only AWS, Azure, and Google Cloud inventory, checks, and credential boundaries |
| [Fleet and runtime defense](fleet-blue-team.md) | Agent identity, inventory, detections, coverage, work, rollout, and decommissioning |
| [AI triage review](ai-triage-review.md) | Propose/verify/review flow, evidence requirements, independence, and promotion |
| [Remediation SLA governance](sla-governance.md) | Risk scoring, immutable deadlines, lifecycle transitions, and reassessment |

## Operate and integrate

### Deployment and recovery

| Guide | What it covers |
| --- | --- |
| [Deployment](deployment.md) | Containers, services, agents, Linux-only capabilities, and production checks |
| [Configuration](configuration.md) | Environment variables, defaults, dependencies, and production requirements |
| [Assessment Cycle and Snapshot rollout](assessment-lifecycle-operations.md) | Tenant canary, resumable backfills, integrity verification, read cutover, and rollback |
| [Topology cutover](topology-cutover.md) | Preconditions, canary order, abort thresholds, rollback floor and recovery for the control and execution split |
| [Backup, restore, and upgrade recovery](backup-restore-upgrade.md) | Quiesced paired backups, restore verification, active-write characterization, and safe upgrades |
| [Operations drill evidence](operations-drill-evidence.md) | Versioned, redacted evidence for backup, restore, and rollback-on-copy drills |
| [Fleet agent packaging](fleet-agent-packaging.md) | Package, identity, rollout, upgrade, and uninstall contracts |
| [Troubleshooting](troubleshooting.md) | Diagnose installation, API, worker, and scan failures |

### Identity, notifications, and routing

| Guide | What it covers |
| --- | --- |
| [Identity cutover](identity-cutover.md) | Roll out shared identity one tenant at a time |
| [Identity recovery](identity-recovery.md) | Restore organization identity administration when SSO is unavailable |
| [Finding ownership and team routing](finding-ownership.md) | Trusted CODEOWNERS mapping, policy rollout, triage, recovery, and scale limits |
| [Notifications and webhooks](notifications.md) | Tenant routing rules, signed webhooks, Slack, email, retry, and delivery history |
| [Notification channels](notification-channels.md) | Chat and pager providers, tenant SMTP OAuth, recipient policy and rollout |

### Integrations

| Guide | What it covers |
| --- | --- |
| [CLI](cli.md) | Scanning, code-quality gates, advisory maintenance, imports, and exit contracts |
| [Scan engine coverage](scan-coverage.md) | Engine outcomes, coverage semantics, CI gating, compatibility, and rollout |
| [MCP integration](mcp-integration.md) | Read/propose-only tool access scoped to one engagement |
| [External CI/CD integrations](integrations.md) | Jenkins onboarding, provider-neutral architecture, polling operations, correlation, and security boundaries |
| [SIEM streams](siem-stream.md) | Deliver security events to an external SIEM |
| [Jira ticketing](jira-ticketing.md) | Connect a Jira destination and track finding tickets |
| [Governed document publishing](document-publishing.md) | Publish stored reports to Confluence, Drive, SharePoint, OneDrive, or S3, and publish PDF snapshots to Notion manually |
| [Code quality rule authoring](code-quality-rules.md) | Clean-room rule packs, schemas, references, and golden coverage |

## Benchmarks and evaluation

| Guide | What it covers |
| --- | --- |
| [Engine-neutral benchmark core](benchmark-core.md) | How adapters submit observations and how the shared scorer grades them |
| [SCA accuracy benchmark](sca-accuracy-benchmark.md) | One-command trusted benchmark, frozen inputs, semantic repeat claims, and cleanup |
| [Reachability benchmark](reachability-benchmark-runbook.md) | Run the corpus and interpret reachability results |
| [AI triage evaluation](ai-triage-evaluation.md) | Offline datasets, comparison gates, promotion, rollback, and drift detection |

## Architecture and policy

| Guide | What it covers |
| --- | --- |
| [Architecture](architecture.md) | Clean-architecture layers, runtime topology, ports, and binaries |
| [Security model](security.md) | The safety invariants and their enforcement boundaries |
| [Telemetry store ADR](repository/telemetry-store-adr.md) | Why fleet telemetry is isolated behind a dedicated store port |
| [CSPM helper ADR](repository/cspm-helper-adr.md) | Why cloud SDKs and credentials live in an authorized sandbox helper |
| [Promotion rules](repository/promotion-rules.md) | Deterministic cross-pillar priority proposals and uncertainty handling |
| [Offensive policy](repository/offensive-policy.md) | Enforced technique classifications, approval, cleanup, and kill switch |

## Quick links

- Full local stack: `docker compose -f deploy/docker-compose.full.yml up --build`
- Native development: `SYNAPSE_API_TOKEN="$(openssl rand -hex 32)" make dev`
- CI scan: `./bin/synapse-cli scan . --fail-on high`
- Only required development setting: `SYNAPSE_API_TOKEN`

## Authorized use

Synapse is for authorized security testing. Every engagement enforces an explicit scope and legal
authorization window server-side before execution. Synapse validates those controls but cannot verify that
an operator holds legal permission. Keep written authorization for every target.
