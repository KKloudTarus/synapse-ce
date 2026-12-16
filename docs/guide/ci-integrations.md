# CI/CD and inbound webhooks

[Connect services](integrations.md) · [Worker ownership](background-ownership.md)

Use **Settings → Connections** to associate an external system with a Project.
A tenant administrator creates the connection and provides credentials or a
webhook secret. An integration administrator can also test, bind and enable
existing connections when the provider supports those actions.

| Task | Provider | Result |
| --- | --- | --- |
| Read builds on demand or on a schedule | [Jenkins](#jenkins-workflow) or [Azure Pipelines](#azure-pipelines-workflow) | External runs and their Project analysis matches |
| Receive repository events | [GitHub](#github-inbound-webhook-workflow), [GitLab](#gitlab-inbound-webhook-workflow) or [Bitbucket Cloud](#bitbucket-cloud-push-and-pull-request-webhooks) | Events routed to the single bound Git Project |

## Jenkins workflow

1. Open **Settings → Connections** and choose **Jenkins** in **Add integration**.
2. Enter a display name and an HTTPS Jenkins endpoint. Private-network access is off unless both a tenant administrator requests it and an operator enables `SYNAPSE_INTEGRATION_ALLOW_PRIVATE_NETWORK=true`. The operator can also limit which hosts integrations may use with `SYNAPSE_INTEGRATION_HOST_ALLOWLIST`, and which private ranges with `SYNAPSE_INTEGRATION_PRIVATE_CIDRS`; an endpoint outside them is refused when it is saved and again before every connection.
3. Save a Jenkins username and API token. Credentials are write-only: the browser clears them after save and the API returns only `credential_configured`.
4. Run **Test connection**. Synapse refuses to enable an integration until a test operation succeeds.
5. Run **Discover**, select a classic job, Pipeline, folder job, or multibranch job, and bind it to a Synapse Project.
6. Enable the integration, then use **Poll now** or the optional worker scheduler.
7. Review operation history and normalized external runs. Exact commit matches link to one Project analysis; missing or ambiguous matches remain visibly unlinked.

Use a Jenkins API token. Synapse performs authenticated GET requests only and never triggers builds or mutates Jenkins.

## Azure Pipelines workflow

Choose **Azure Pipelines** in **Settings → Connections**. The HTTPS endpoint must name exactly one cloud organization and project, for example https://dev.azure.com/example/My%20Project. Configure a PAT with the **Build: Read** scope only. After a successful connection test, discover build definitions and bind a numeric definition ID to an existing Synapse Project. Enable the integration and poll manually or with the leader-only scheduler.

The adapter uses authenticated GET requests to Azure DevOps Build REST API v7.1, bounded pagination, the shared SSRF-safe client and the operation request/response budget. It synthesizes console links from the trusted endpoint and numeric IDs, not from returned URL fields. Build IDs remain stable across queued, running and completed transitions; `partiallySucceeded` maps to unstable and `canceled` to aborted. Each poll materializes at most the newest 200 runs for a bound definition; deeper history is deliberately left unread instead of turning a long-lived pipeline into a permanent polling failure. Recent rows are re-read so queued and running builds can advance to completed. This adapter never starts, cancels or modifies builds.

## GitHub inbound webhook workflow

Use **GitHub** for inbound events and [GitHub Issues](ticket-providers.md#github-issues) for outbound tickets. Create a `github` integration, then bind it to exactly one existing Git-backed Project. The single-binding rule is deliberate: webhook payload repository URLs are never trusted for routing, so the authenticated integration must resolve to one server-owned Project unambiguously.

With `SYNAPSE_INBOUND_WEBHOOKS_ENABLED=true`, an administrator calls `POST /api/v1/integrations/{id}/inbound-webhook` with the webhook `secret` in the JSON request body. Use that same secret in GitHub. Synapse seals it immediately and never returns plaintext credential material; the response contains only the opaque relative hook path plus version/rotation metadata. Calling the route again with a new secret rotates the sealed credential while keeping the path. Provisioning is allowed while the integration is disabled, so configure GitHub first, then enable the integration when the hook is ready to receive deliveries. Configure GitHub to send `push` and `pull_request` events to the public Synapse origin plus that path.

Synapse verifies `X-Hub-Signature-256` over the exact raw body and durably deduplicates `X-GitHub-Delivery`. Pushes scan the delivered commit. Pull requests scan on `opened`, `reopened`, `synchronize`, and `ready_for_review`; other actions are acknowledged without scheduling work. The repository URL always comes from the bound Project's persisted source binding, never from the GitHub payload, and acquisition pins the exact webhook commit SHA.

Fork pull requests are treated as untrusted source. Synapse does not resolve or present a source-control connector credential for their clone/fetch path and disables Maven, Gradle, npm, manifest-resolver, and Go dependency-graph command execution. Static source analysis and SBOM inspection continue without executing repository-controlled build/dependency commands.

## GitLab inbound webhook workflow

Choose `gitlab` with the forge HTTPS endpoint and bind one Git Project.
Have the deployment operator provision the endpoint and secret for push
and merge request events. The provider has no polling credential or discovery
step. See [Configuration](configuration.md) for GitLab signing, delivery
identifiers and replay handling. To create confidential issues instead, use
[GitLab Issues](ticket-providers.md#gitlab-issues).

## Bitbucket Cloud push and pull-request webhooks

The Bitbucket Cloud provider receives repository pushes and open pull-request creation/update events for **one existing Git Project per integration**. It does not discover pipelines or poll Bitbucket, so no polling token is needed. In **Settings → Connections**, choose **Bitbucket Cloud** and create the connection. Under **Project bindings**, select the existing Git Project and choose **Bind Project**. A tenant administrator must then choose **Save webhook secret** under **Bitbucket webhook**. Configure the returned path and the same secret in Bitbucket Cloud before selecting **Enable**. Only a tenant administrator can rotate the secret.

Webhook scans pin the source SHA and use the Project's stored repository URL. Fork PR scans suppress Git credentials, build execution and forge writes. Fork commits that cannot be fetched anonymously from the stored origin fail closed. See [Bitbucket Cloud webhook configuration](configuration.md#bitbucket-cloud-inbound-webhooks) for headers, events, rotation, replay behavior and deployment requirements.

Local console screenshots and validation limits are recorded in [the Bitbucket webhook review evidence](bitbucket-webhook-evidence.md).

## Architecture

```text
HTTP API / Settings UI / leader-gated scheduler
                    |
           integrations.Service
                    |
       code-owned provider registry
          /          |          \
       test       discover      read runs
                    |
          Jenkins / Azure read-only adapters
                    |
     bounded SSRF-resistant HTTP client
```

The core model stores provider-neutral integrations, write-only credential references, Project bindings, durable operations, and normalized external runs. Provider slugs are validated opaque identifiers; adding another reviewed adapter does not change domain rules, persistence tables, or public API flow.

Operations and durable queue jobs are inserted atomically in PostgreSQL. At-least-once redelivery is safe because an operation has one durable identity, active operations are unique per integration, and external runs are upserted by tenant, integration, and provider key. Poll checkpoints advance only after successful materialization.

## Jenkins discovery and correlation

- Discovery recursively handles folders, organization folders, multibranch projects, Pipeline jobs, and classic jobs.
- Job paths are canonical relative Jenkins paths; returned cross-origin URLs are rejected.
- Jenkins must report its externally reachable URL with the same HTTPS origin and base path configured in Synapse. Explicit default port `:443` is treated as the same origin; reverse proxies that rewrite the origin or base path must set Jenkins' public URL accordingly.
- Polling reads the Jenkins queue and recent builds, normalizing queued, running, completed, success, failure, unstable, aborted, not-built, and unknown states.
- Revision extraction prefers `lastBuiltRevision`; a change-set fallback is accepted only when exactly one commit is present.
- Correlation requires the binding's Project and an exact commit. Zero matches produce `missing`; more than one produces `ambiguous`; Synapse never guesses.

## Operations

Manual test, discovery, and poll actions use the same durable worker path as scheduled polling. An operation may be `queued`, `running`, `succeeded`, `partial`, `failed`, or `cancelled`. Provider failures preserve the previous pipeline and run projections; the UI reports stale or error health from operation history.

Scheduled polling is off by default. To enable it, configure PostgreSQL workers with:

```bash
SYNAPSE_LEADER_ENABLED=true
SYNAPSE_INTEGRATION_SCHEDULER_ENABLED=true
SYNAPSE_INTEGRATION_SCHEDULER_POLL=1m
SYNAPSE_INTEGRATION_SCHEDULER_DISPATCH_LIMIT=10
SYNAPSE_INTEGRATION_SCHEDULER_MAX_QUEUE_DEPTH=100
```

The worker refuses to start when the integration scheduler is enabled without leader election. Dispatch also stops at the configured aggregate queue depth. The scheduler considers only registered providers advertising `read_runs` before sorting and limiting due integrations; write-only providers cannot consume dispatch slots or starve Jenkins polls. Other provider capabilities, including manual tests and discovery, remain independently gated by their descriptors.

When metrics are enabled on the worker, `synapse_integration_operations_total` exposes only `provider`, `operation`, and `outcome` labels. Tenant IDs, endpoints, pipeline names, job names, revisions, and credentials are never metric labels.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Enable is unavailable | A successful connection test must exist for the current integration. |
| Authentication failed | Replace the username/API token; Jenkins API-token requests do not need a crumb for these GET-only calls. |
| Endpoint rejected | Use HTTPS without userinfo, query, or fragment; explicitly approve private-network access only for an internal Jenkins origin. |
| No pipelines | Run **Discover** again after changing the connection or its credentials. Earlier results stay in history. Only results for the current revisions appear in **Project bindings**. |
| Could not refresh operation status | Choose **Retry status** to resume checking the same operation. This does not start a second operation. |
| Runs stay unlinked | Confirm Jenkins reports the exact source commit and the bound Project has exactly one matching analysis. |
| Scheduler does not start | Enable `SYNAPSE_LEADER_ENABLED` and verify PostgreSQL migrations/RLS readiness. |
| Health is stale | Inspect the latest poll operation, worker queue depth, and provider availability; last-known-good runs remain available. |

## Optional Jenkins LTS harness

`deploy/jenkins-integration` starts PostgreSQL, the migrator, `synapse-api`, `synapse-worker`, and an authenticated HTTPS Jenkins `2.568.2-lts-jdk21` container without installing plugins. The smoke creates a Project and integration through the public API, stores the write-only API token, executes durable test/discover/poll jobs through the worker, binds the core freestyle job, and proves exact-commit correlation against a PostgreSQL Project analysis:

```bash
./deploy/jenkins-integration/smoke.sh
```

Set `KEEP_JENKINS=1` to leave the fixture running on `http://localhost:18080` for manual Synapse API/UI testing. The fixture password and generated token are test-only and must never be reused outside this local harness.
