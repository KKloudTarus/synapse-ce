# Jira delivery acceptance evidence

The October 15, 2026 [sandbox results](security-selection.json) cover ticket
creation and preview parity in Cloud and Data Center. The [image manifest](manifest.json)
at [`43e5fea2`](https://github.com/KKloudTarus/synapse-ce/commit/43e5fea2a273093aa878206eac5eadfa87863d0e)
records each capture's source and SHA-256. Jump to [Cloud](#jira-cloud--english),
[Data Center](#jira-data-center--english), [read-only access](#actual-readonly-role),
[local faults](#controlled-local-api-faults) or [simulated recovery](#simulated-playground-recovery).
See [Jira ticketing](../../guide/jira-ticketing.md) for setup.

These dedicated sandbox captures cover Jira Cloud and Data Center in English and Vietnamese, exact provider-ready previews, finding links, settings and the console state matrix in Light and Dark themes. The original 82 captures and 20 additional selected-security-level captures are indexed below; the manifest pins all 102 published PNG files. PNG conversion preserved the original decoded JPEG pixels.

Actual Jira captures establish rendered content and completed delivery. The readonly views use a real restricted role. Controlled local API faults exercise console loading, empty and error states. Playground captures illustrate recovery controls with simulated records; automated fake-provider and durable-store tests establish timeout, crash and uncertain recovery behavior.

The first four actual intents demonstrate audited administrator security waivers. Cloud uses the optional provider default Medium in those historical examples; Data Center maps High and resolves its required Reporter from the authenticated identity. Four additional restricted tickets select security level 10000 (Synapse Restricted) and map priority High in both deployments. Each has one intent, one attempt, one unique correlation match and one finding link. Mapping version 2 governs these new commands; the previous completed snapshots remain unchanged.

The selected-security-level captures show actual Cloud and Data Center tickets and exact console previews in English and Vietnamese, in Light and Dark. Cloud displays its checked security-level popover; Data Center displays the level in Details. [Recorded REST/API observations](security-selection.json) independently compare summary, provider-ready description, priority, project, issue type, labels and security against the stored preview. Cloud ADF is compared structurally with object key order ignored; Data Center wiki text is compared exactly. The record identifies the acceptance runtime binaries and distinguishes live create evidence from later breaker-reset tests. Preview screenshots were captured after delivery by recomputing the same unchanged mapping/finding preview; they are not a recording of a pre-submit browser click.

No customer data or configured credential is included. Production recovery objectives, broad browser coverage and assistive-technology conformance are outside this evidence.


## Selected issue security level

These new synthetic findings use the reporter-only Synapse Restricted level, without a waiver. In `security-selection.json`, `checks.waiver: true` means the assertion that no waiver was used passed; it is not a raw waiver value. All four records select security level `10000`. The older waiver samples below retain their original provenance. No screenshot was composed, cropped, recolored or otherwise altered; PNG conversion preserves decoded JPEG pixels.

### Jira Cloud — English

![cloud-security-linked-en-dark.png](cloud-security-linked-en-dark.png)

![cloud-security-preview-en-dark.png](cloud-security-preview-en-dark.png)

![cloud-security-preview-en-light.png](cloud-security-preview-en-light.png)

![cloud-ticket-security-en-dark.png](cloud-ticket-security-en-dark.png)

![cloud-ticket-security-en-light.png](cloud-ticket-security-en-light.png)

### Jira Cloud — Vietnamese

![cloud-security-linked-vi-light.png](cloud-security-linked-vi-light.png)

![cloud-security-preview-vi-dark.png](cloud-security-preview-vi-dark.png)

![cloud-security-preview-vi-light.png](cloud-security-preview-vi-light.png)

![cloud-ticket-security-vi-dark.png](cloud-ticket-security-vi-dark.png)

![cloud-ticket-security-vi-light.png](cloud-ticket-security-vi-light.png)

### Jira Data Center — English

![dc-security-linked-en-light.png](dc-security-linked-en-light.png)

![dc-security-preview-en-dark.png](dc-security-preview-en-dark.png)

![dc-security-preview-en-light.png](dc-security-preview-en-light.png)

![dc-ticket-security-en-dark.png](dc-ticket-security-en-dark.png)

![dc-ticket-security-en-light.png](dc-ticket-security-en-light.png)

### Jira Data Center — Vietnamese

![dc-security-linked-vi-light.png](dc-security-linked-vi-light.png)

![dc-security-preview-vi-dark.png](dc-security-preview-vi-dark.png)

![dc-security-preview-vi-light.png](dc-security-preview-vi-light.png)

![dc-ticket-security-vi-dark.png](dc-ticket-security-vi-dark.png)

![dc-ticket-security-vi-light.png](dc-ticket-security-vi-light.png)

## Jira Cloud — English

![cloud-clicked-deeplink-en-dark.png](cloud-clicked-deeplink-en-dark.png)

![cloud-console-bulk-first-body-en-dark.png](cloud-console-bulk-first-body-en-dark.png)

![cloud-console-bulk-first-body-en-light.png](cloud-console-bulk-first-body-en-light.png)

![cloud-console-bulk-preview-en-dark.png](cloud-console-bulk-preview-en-dark.png)

![cloud-console-bulk-preview-en-light.png](cloud-console-bulk-preview-en-light.png)

![cloud-console-bulk-second-body-en-dark.png](cloud-console-bulk-second-body-en-dark.png)

![cloud-console-bulk-second-body-en-light.png](cloud-console-bulk-second-body-en-light.png)

![cloud-console-linked-en-dark.png](cloud-console-linked-en-dark.png)

![cloud-console-linked-en-light.png](cloud-console-linked-en-light.png)

![cloud-console-preview-body-en-dark.png](cloud-console-preview-body-en-dark.png)

![cloud-console-preview-body-en-light.png](cloud-console-preview-body-en-light.png)

![cloud-console-preview-en-dark.png](cloud-console-preview-en-dark.png)

![cloud-console-preview-en-light.png](cloud-console-preview-en-light.png)

![cloud-ticket-en-light.png](cloud-ticket-en-light.png)

![cloud-ticket-labels-en-light.png](cloud-ticket-labels-en-light.png)

## Jira Cloud — Vietnamese

![cloud-clicked-deeplink-vi-dark.png](cloud-clicked-deeplink-vi-dark.png)

![cloud-console-linked-vi-dark.png](cloud-console-linked-vi-dark.png)

![cloud-console-linked-vi-light.png](cloud-console-linked-vi-light.png)

![cloud-console-preview-body-vi-dark.png](cloud-console-preview-body-vi-dark.png)

![cloud-console-preview-body-vi-light.png](cloud-console-preview-body-vi-light.png)

![cloud-console-preview-vi-dark.png](cloud-console-preview-vi-dark.png)

![cloud-console-preview-vi-light.png](cloud-console-preview-vi-light.png)

![cloud-ticket-labels-vi-light.png](cloud-ticket-labels-vi-light.png)

![cloud-ticket-vi-light.png](cloud-ticket-vi-light.png)

## Jira Data Center — English

![dc-clicked-deeplink-en-light.png](dc-clicked-deeplink-en-light.png)

![dc-console-linked-en-dark.png](dc-console-linked-en-dark.png)

![dc-console-linked-en-light.png](dc-console-linked-en-light.png)

![dc-console-preview-body-en-dark.png](dc-console-preview-body-en-dark.png)

![dc-console-preview-body-en-light.png](dc-console-preview-body-en-light.png)

![dc-console-preview-en-dark.png](dc-console-preview-en-dark.png)

![dc-console-preview-en-light.png](dc-console-preview-en-light.png)

![dc-ticket-en-light.png](dc-ticket-en-light.png)

## Jira Data Center — Vietnamese

![dc-clicked-deeplink-vi-light.png](dc-clicked-deeplink-vi-light.png)

![dc-console-linked-vi-dark.png](dc-console-linked-vi-dark.png)

![dc-console-linked-vi-light.png](dc-console-linked-vi-light.png)

![dc-console-preview-body-vi-dark.png](dc-console-preview-body-vi-dark.png)

![dc-console-preview-body-vi-light.png](dc-console-preview-body-vi-light.png)

![dc-console-preview-vi-dark.png](dc-console-preview-vi-dark.png)

![dc-console-preview-vi-light.png](dc-console-preview-vi-light.png)

![dc-ticket-vi-light.png](dc-ticket-vi-light.png)

## Console configuration and metadata

![console-jira-connections-en-dark.png](console-jira-connections-en-dark.png)

![console-jira-connections-en-light.png](console-jira-connections-en-light.png)

![console-jira-metadata-en-dark.png](console-jira-metadata-en-dark.png)

![console-jira-metadata-en-light.png](console-jira-metadata-en-light.png)

![console-jira-metadata-fields-en-dark.png](console-jira-metadata-fields-en-dark.png)

![console-jira-metadata-fields-en-light.png](console-jira-metadata-fields-en-light.png)

## Actual readonly role

![console-bulk-permission-denied-en-dark.png](console-bulk-permission-denied-en-dark.png)

![console-bulk-permission-denied-en-light.png](console-bulk-permission-denied-en-light.png)

![console-jira-settings-permission-denied-en-dark.png](console-jira-settings-permission-denied-en-dark.png)

![console-jira-settings-permission-denied-en-light.png](console-jira-settings-permission-denied-en-light.png)

![console-ticket-panel-permission-denied-en-dark.png](console-ticket-panel-permission-denied-en-dark.png)

![console-ticket-panel-permission-denied-en-light.png](console-ticket-panel-permission-denied-en-light.png)

## Controlled local API faults

![console-bulk-empty-en-dark.png](console-bulk-empty-en-dark.png)

![console-bulk-empty-en-light.png](console-bulk-empty-en-light.png)

![console-bulk-error-en-dark.png](console-bulk-error-en-dark.png)

![console-bulk-error-en-light.png](console-bulk-error-en-light.png)

![console-bulk-loading-en-dark.png](console-bulk-loading-en-dark.png)

![console-bulk-loading-en-light.png](console-bulk-loading-en-light.png)

![console-jira-settings-empty-en-dark.png](console-jira-settings-empty-en-dark.png)

![console-jira-settings-empty-en-light.png](console-jira-settings-empty-en-light.png)

![console-jira-settings-error-en-dark.png](console-jira-settings-error-en-dark.png)

![console-jira-settings-error-en-light.png](console-jira-settings-error-en-light.png)

![console-jira-settings-loading-en-dark.png](console-jira-settings-loading-en-dark.png)

![console-jira-settings-loading-en-light.png](console-jira-settings-loading-en-light.png)

![console-ticket-panel-empty-en-dark.png](console-ticket-panel-empty-en-dark.png)

![console-ticket-panel-empty-en-light.png](console-ticket-panel-empty-en-light.png)

![console-ticket-panel-error-en-dark.png](console-ticket-panel-error-en-dark.png)

![console-ticket-panel-error-en-light.png](console-ticket-panel-error-en-light.png)

![console-ticket-panel-loading-en-dark.png](console-ticket-panel-loading-en-dark.png)

![console-ticket-panel-loading-en-light.png](console-ticket-panel-loading-en-light.png)

## Simulated playground recovery

![console-ticket-done-en-dark.png](console-ticket-done-en-dark.png)

![console-ticket-done-en-light.png](console-ticket-done-en-light.png)

![console-ticket-failed-en-dark.png](console-ticket-failed-en-dark.png)

![console-ticket-failed-en-light.png](console-ticket-failed-en-light.png)

![console-ticket-in-flight-en-dark.png](console-ticket-in-flight-en-dark.png)

![console-ticket-in-flight-en-light.png](console-ticket-in-flight-en-light.png)

![console-ticket-pending-en-dark.png](console-ticket-pending-en-dark.png)

![console-ticket-pending-en-light.png](console-ticket-pending-en-light.png)

![console-ticket-retry-ack-en-dark.png](console-ticket-retry-ack-en-dark.png)

![console-ticket-retry-ack-en-light.png](console-ticket-retry-ack-en-light.png)

![console-ticket-uncertain-en-dark.png](console-ticket-uncertain-en-dark.png)

![console-ticket-uncertain-en-light.png](console-ticket-uncertain-en-light.png)
