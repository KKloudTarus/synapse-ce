# Ticket providers

Use **Settings → Tickets** to map a finding to [GitHub Issues](#github-issues),
[GitLab Issues](#gitlab-issues), [Azure Boards](#azure-boards),
[Linear](#linear) or [ServiceNow](#servicenow). For Atlassian projects,
use **Settings → Jira** and follow [Jira ticketing](jira-ticketing.md).
Both workflows return you to **Tickets** on the finding.

## Map a destination

Check [enabled capabilities](configuration.md#reading-the-enabled-set-back)
and the [worker ownership table](background-ownership.md) if ticketing is missing
or submitted work stays queued.

1. As a tenant administrator, open **Settings → Tickets**. Choose **Manage connections and credentials** to [add, test and enable a connection](integrations.md#add-and-enable-a-connection) using the provider requirements below.
2. Return to **Tickets**. Choose **Engagement** or **Project**, then select the specific scope. If you came from a finding, check that its scope is selected. An integration administrator can inspect mappings and operate an existing connection. Only a tenant administrator can change mappings.
3. Choose the enabled connection, then use the discovered project or repository and issue type. If discovery fails, check access to that destination and refresh before saving. Keep the provider's visibility policy. These providers have no privacy waiver.
4. Choose the data class and ticket language. Review any template changes, then choose **Create ticket mapping**. For an existing selection, use **Save ticket mapping**. Check the saved mapping under the same scope.
5. If you opened settings from a finding or batch, choose **Back to finding** or **Back to selected findings**. Check the selection and mapping before previewing.

## Preview and submit a ticket

Open **Engagement → Findings** or **Project → Source findings**, select the finding
and open **Tickets**. The Project **Issues** tab has no ticket actions. To link
an existing ticket with triage permission, enter its HTTPS URL and choose **Link**.
Synapse stores the link without fetching it. Removing a link leaves the remote
ticket intact.

1. With triage permission, select the **Ticket mapping**. If none is available, ask a tenant administrator to configure this scope in **Jira** or **Tickets**. The setup links for administrators retain the scope.
2. Choose **Preview ticket**. Check the finding, provider, endpoint, destination, issue type and the exact text and fields to be shared. If the destination cannot be resolved, refresh its connection and mapping before proceeding.
3. Choose **Submit ticket** once. Use **Refresh tickets** to follow the request until the verified ticket link appears. A queued request can still fail. For bulk submission on an Engagement, inspect each finding's result separately.

Administrators, consultants, members and reviewers can triage. An integration
administrator or read-only viewer can inspect existing links and status. Provider
observations can propose a retest. A reviewer decides what to do with the finding.

## Resolve an uncertain ticket

A timeout can leave a real ticket at the provider. Do not submit a replacement
while the first result is unknown.

- **Reconcile** searches the original destination for the stored correlation marker. A single verified match completes the request and records the link. A failed search or no match leaves the result uncertain. Multiple matches need human investigation.
- For a definite refusal, fix the cause first. For an uncertain result, review the provider's records and allow for search delays. Only a tenant administrator can select **Retry…**, acknowledge that a duplicate may be created, enter a reason and choose **Retry ticket request**.
- If the approved destination, credential or policy changed, review a fresh preview before authorizing a replacement. For a blocked Jira destination, see [Jira recovery](jira-ticketing.md#recover-a-blocked-destination).

The [ticketing foundation](ticketing-foundation.md) describes how Synapse
preserves the approved payload, isolates each scope and records remote identities.

## GitHub Issues

Choose `github-issues` and enter the HTTPS forge host and `owner/repository`.
Use the tenant's existing SCM connector for that exact host. The repository
must be private, have Issues enabled and grant the connector push, maintain
or admin access. The [inbound GitHub provider](ci-integrations.md#github-inbound-webhook-workflow)
receives repository events separately.

## GitLab Issues

Choose `gitlab-issues`, the HTTPS forge host and the project path, including
any nested namespaces. The tenant's SCM connector for that host needs project
access. Synapse creates confidential issues only. No second forge token is needed.

## Azure Boards

Choose `azure-boards`, enter `https://dev.azure.com/{organization}/{project}`,
select a work-item type and supply the personal access token in the credential field.

Azure Boards renders the canonical message subset as safe HTML while building the
preview's native JSON Patch. Paragraphs, line breaks, lists, emphasis and code are
preserved; body-supplied HTML and links remain literal, with explicit URL forms
defanged. Only separately supplied, validated HTTPS links become anchors. The
rendered wire is frozen with the preview and is not rendered again during dispatch.
This uses the existing email fragment renderer; email's layout and severity stay
unchanged. Native Azure rendering acceptance still requires an authorized sandbox.

## Linear

Choose `linear`, enter `https://api.linear.app/graphql`, the destination team ID
and the API token. Verify the team in the mapping and preview. The
[personal sandbox record](#provider-evidence) covers issue creation with a key
limited to read and create access.

## ServiceNow

Choose `servicenow`, enter the SaaS instance endpoint and either the
`incident` or `sn_vul_vulnerable_item` table. Supply the API token only
in the credential field.

ServiceNow identifies its authenticated principal through the standard Table API using
`GET /api/now/table/sys_user` with the fixed query
`sys_id=javascript:gs.getUserID()`, fields `sys_id`, and limit `2`. Exactly one
32-character user ID is required. An empty, ambiguous, or malformed result fails
closed; a username or display name is never substituted.

Provision ServiceNow credentials for GET collection/record and POST collection on
the selected ticket table, plus GET collection on `sys_user` for the authenticated
user's own identity. Enforce own-row
read access independently with a Deny-Unless ACL for the dedicated machine user,
preserving other callers' existing access. Do not grant user-directory writes.

For OAuth, enable **Enforce Token Restrictions**, use a client-specific
authentication profile and table- and method-specific API access policies, and
preserve the endpoint's existing authentication profiles. A policy profile alone
does not deny unlinked endpoints. On instances with Machine Identity Access
Control, link the web-service-only machine user to exactly those policies and
tables; leave child tables and SOAP disabled. Verify explicit authorization denials
for other tables, resources and write methods with the actual token. An empty
200 response is not proof of endpoint isolation. Do not change shared scope mappings
or other clients to make this connection work. The tested personal instance uses
client-specific Broadly scoped OAuth together with this machine boundary; never
use Broadly scoped alone as proof of restricted access. Client Credentials also
requires ServiceNow's documented instance property, not a Synapse environment variable.

Field ACLs must permit every approved payload field during insert. ServiceNow can
silently omit fields that lack write permission. The personal incident sandbox
needed a parallel `incident.description` write Allow-If ACL with
`UserIsAuthenticated` and a script requiring the exact machine user ID and
`current.isNewRecord()`. It has no required roles and preserves the existing
same-target ACL's Admin overrides value; existing native ACLs remain unchanged.
Verify full description, summary and correlation readback after creating a
synthetic record. Descriptions render the message subset as plain text. Punctuation
and literal hostile markup are preserved without Markdown backslashes, while
server-built links remain separate. Keep existing-record update/delete methods denied; do not grant
`itil`, `sn_incident_write` or admin merely to satisfy field access. This sandbox
configuration proves the incident profile only; a vulnerability table needs its
own policy, field-permission and native acceptance checks.

## Provider evidence

The [October 2026 sandbox results](https://github.com/KKloudTarus/synapse-ce/blob/139268f0751a9073cc8f1ae621accb4b8331c259/docs/evidence/remaining-providers/live/README.md)
record selected GitHub Issues, GitLab Issues, Linear and ServiceNow incident
deliveries with synthetic findings. They do not cover Azure Boards, the ServiceNow
vulnerability table or all recovery scenarios. See the
[integration evidence index](notification-delivery-acceptance.md) for related runs.
