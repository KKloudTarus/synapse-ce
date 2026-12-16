# Connect services

<a id="external-cicd-integrations"></a>

Open **Settings → Integrations** to see which features the server offers
and which services your tenant has configured. Choose **Connections** to
add a provider or inspect an existing connection. An available feature can
have no connections, and an enabled connection can have no successful deliveries.

| I want to… | Where to start |
| --- | --- |
| Read build results | [Jenkins](ci-integrations.md#jenkins-workflow) or [Azure Pipelines](ci-integrations.md#azure-pipelines-workflow) |
| Receive repository events | [GitHub](ci-integrations.md#github-inbound-webhook-workflow), [GitLab](ci-integrations.md#gitlab-inbound-webhook-workflow) or [Bitbucket Cloud](ci-integrations.md#bitbucket-cloud-push-and-pull-request-webhooks) |
| Open finding tickets | [Jira Cloud or Data Center](jira-ticketing.md), [GitHub Issues](ticket-providers.md#github-issues), [GitLab Issues](ticket-providers.md#gitlab-issues), [Azure Boards](ticket-providers.md#azure-boards), [ServiceNow](ticket-providers.md#servicenow) or [Linear](ticket-providers.md#linear) |
| Publish or schedule a report | [Document destinations and verified email](document-publishing.md) or [Notion manual PDF snapshots](document-publishing.md#configure-notion-destination-managed-snapshots) |
| Send notifications or export events | [Notification channels and rules](notifications.md) or [SIEM streams](siem-stream.md) |

## Add and enable a connection

1. As a tenant administrator, open **Settings → Connections**. If the form is closed, choose **Add integration**.
2. Choose the provider first. Enter a descriptive name, its HTTPS endpoint and the provider-specific fields. Put secrets only in the write-only credential fields. Repository connectors supply the credentials for GitHub Issues and GitLab Issues.
3. Select **Create integration**. If credentials still need to be saved, open that connection and use **Add credentials**. The console never reads back a saved secret.
4. When **Test connection** is available, run it and check **Operation history** for success. If it fails, check the endpoint, credentials and [operator settings](configuration.md) before testing again.
5. Complete any Project binding or inbound webhook setup in the provider guide. Choose **Enable** when the destination is ready. Then map a ticket destination, publish a report or check the first external run in its own workflow.

An integration administrator (`integration_admin`) can operate existing
connections. Ask a tenant administrator (`admin`) to change an endpoint,
credential or mapping. Permission to operate a connection alone does not
authorize ticket submission or report release. See [Security boundaries](#security-boundaries).

## Ticket provider connections

Use **Settings → Jira** for [Jira mappings and signed webhooks](jira-ticketing.md).
Use **Settings → Tickets** for [other ticket providers](ticket-providers.md),
including [ServiceNow credential provisioning](ticket-providers.md#servicenow).
Open **Tickets** on an Engagement finding or a Project **Source findings** row
to review the destination and preview the ticket.

## Document publishing connections

Choose a [document destination](document-publishing.md#choose-a-destination)
and check who controls access before publishing. An approved Notion connection
supports manual snapshots only. Scheduled email uses a verified notification channel.

## CI/CD and inbound webhooks

<a id="jenkins-workflow"></a>
<a id="azure-pipelines-workflow"></a>
<a id="github-inbound-webhook-workflow"></a>
<a id="bitbucket-cloud-push-and-pull-request-webhooks"></a>

Follow the [Jenkins](ci-integrations.md#jenkins-workflow),
[Azure Pipelines](ci-integrations.md#azure-pipelines-workflow),
[GitHub](ci-integrations.md#github-inbound-webhook-workflow),
[GitLab](ci-integrations.md#gitlab-inbound-webhook-workflow) or
[Bitbucket Cloud](ci-integrations.md#bitbucket-cloud-push-and-pull-request-webhooks)
workflow.

<a id="architecture"></a>
<a id="jenkins-discovery-and-correlation"></a>
<a id="operations"></a>
<a id="troubleshooting"></a>
<a id="optional-jenkins-lts-harness"></a>

For existing deployments, see [polling architecture](ci-integrations.md#architecture),
[Jenkins correlation](ci-integrations.md#jenkins-discovery-and-correlation),
[operations](ci-integrations.md#operations), [troubleshooting](ci-integrations.md#troubleshooting)
or the [optional Jenkins LTS harness](ci-integrations.md#optional-jenkins-lts-harness).

## Security boundaries

- Integration reads require view permission. Enabling, disabling and archiving an integration, starting and cancelling operations, and editing bindings require `manage_integrations`, held by `admin` and `integration_admin`. Creating an integration, changing its endpoint or private-network setting, and replacing or deleting its credential require `administer`, which only `admin` holds. Machine roles hold neither.
- Every integration audit entry records the actor and the endpoint masked to `scheme://host`; an update also records `destination_changed` and, on a host change, the previous masked endpoint. The endpoint path is never written to the audit log.
- Every integration table carries `tenant_id`, uses forced PostgreSQL row-level security, and is accessed through tenant-bound contexts or transactions.
- Credential bundles use AES-256-GCM with additional authenticated data bound to tenant, integration, and credential identity.
- Secrets never enter durable job payloads, provider errors, audit metadata, logs, metrics, API responses, or stored browser state after save.
- Endpoints require HTTPS and reject userinfo, queries, fragments, redirects, cross-origin provider URLs, and invalid TLS.
- The connector resolves and validates addresses on every dial. Loopback, link-local, metadata, multicast, unspecified, carrier-grade NAT, IPv6 6to4 (`2002::/16`), and the well-known NAT64 prefix (`64:ff9b::/96`) are always blocked. Private destinations additionally require both the operator gate and the per-integration exception.
- Responses, discovery depth, discovered pipeline count, builds per pipeline, operation errors, and persisted JSON are bounded.

Private-network access is a deployment-level SSRF exception. Keep the operator gate off unless the deployment has an approved internal Jenkins origin and outbound network controls. Create/update audit entries record the normalized endpoint and whether this exception was requested; credential material is never audited.

Connections require a trusted certificate. Never disable TLS verification.
