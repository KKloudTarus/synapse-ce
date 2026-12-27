# Evidence inventory

Start with [Integration evidence and limits](../guide/notification-delivery-acceptance.md)
for dates, revisions and results. For current operator tasks, use the
[guide](../guide/README.md). For identity provider checks, see the separate
[certification records](identity-certification/).

## Find the original record

| Question | Evidence | Boundary |
| --- | --- | --- |
| Did Bitbucket deliver the webhook? | [Bitbucket review](bitbucket-webhooks/README.md) and [signed delivery manifest](../guide/assets/ui/bitbucket-webhooks/live/manifest.json) | Public Cloud repository. The [console states](../guide/assets/ui/bitbucket-webhooks/manifest.json) use a mocked API. |
| Which notification did a user receive? | [Event receipts](../guide/notification-events-e2e.md), [lifecycle matrices](notification-lifecycle/README.md) and [preview and digest manifests](../guide/notification-delivery-acceptance.md#acceptance-ledger) | Match the event and delivery attempt with the receipt. The [quarantine gallery](notification-quarantine/README.md) uses synthetic sources. |
| Where are the Inbox, picker and contact screenshots? | [Console state matrices](../guide/notification-delivery-acceptance.md#console-state-matrices) and [original gallery](https://github.com/KKloudTarus/synapse-ce/blob/a55a314aab8eb6e5979f7d886c82a0729776949f/docs/guide/notification-delivery-acceptance.md#personal-inbox-and-bell-state-matrix-on-2026-10-18) | The four original reviews link to [75 captures](../guide/assets/ui/ws4-console/). The gallery identifies the two browser fixtures. |
| Was a ticket created or synchronized? | [Jira creation](jira/README.md), [Jira sync](jira-sync-report-publishing/README.md#current-jira-evidence) and [other ticket providers](remaining-providers/live/README.md) | Separate native destination results from simulated recovery and preview states. |
| Did the report arrive? | [Confluence and email](jira-sync-report-publishing/README.md#current-confluence-and-schedule-evidence), [Drive](remaining-providers/live/README.md#drive-native-sharing-settings), [S3](s3-document-destination/README.md) and [Notion](../guide/assets/ui/notion-publication/README.md) | Each run checks a particular destination and sharing contract. Notion supports manual snapshots only. |
| Did a report notification arrive? | [Event payloads](report-generated/README.md) and [delivery receipts](report-generated/live-acceptance.md) | Publishing a document and delivering the notification are independent outcomes. |
| Do both SBOM exports match the pnpm lockfile? | [pnpm direct requests](pnpm-direct-requests/README.md) and its [offline checker](pnpm-direct-requests/checker.go) | Two pinned `web/` files only. CycloneDX carries endpoints and pairs, not requests. |
| Does an advisory import account for each record, and in which order do versions stand? | [Advisory catalog](advisory-catalog/README.md) and its [version table](advisory-catalog/versions.csv) | Synthetic documents and chosen version pairs, compared with one older revision. |
| Does the full Compose image render Helm charts and Kustomize overlays? | [Helper coverage](compose-helper-coverage/README.md) and its [per-run results](compose-helper-coverage/comparisons.csv) | One locally built amd64 image and the in-repo helper panel. Covers installed and missing helpers, not broken ones. |

## Reproduce a preview

Use a disposable Linux checkout at the revision in the table. The scripts
overwrite their output files and depend on the UI at that revision. The
[October 20 environment record](remaining-providers/verification-summary.json)
pins Node 22.23.3 and pnpm 9.15.9 for the ticket and document checks.

1. In `web/`, run `pnpm install --frozen-lockfile`. The October 21 scripts
   expect `/usr/bin/chromium`. The channel script uses Playwright's Chromium.
2. For a Vite capture, set `VITE_API_PROXY_TARGET` to an isolated local API
   to disable the playground worker. Run `pnpm dev --host 127.0.0.1 --port 5188 --strictPort`,
   substituting port 5177 for the channel script.
3. In another terminal under `web/`, run `node scripts/<file>` with the
   filename below. Compare the output with the manifest before retaining it.

| Script in `web/scripts/` | Recorded revision and local input | Output |
| --- | --- | --- |
| [notification-channel-evidence.mjs](../../web/scripts/notification-channel-evidence.mjs) | Oct 13, 2026 · `567e8716` · Vite on port 5177, synthetic API | [Channel state results](../guide/assets/ui/notification-channels/capture-results.json) |
| [remaining-providers-evidence.mjs](../../web/scripts/remaining-providers-evidence.mjs) | Oct 21, 2026 · `139268f0` · Vite on 5188 | [Ticket settings](remaining-providers/console/manifest.json) |
| [ticket-entry-previews.mjs](../../web/scripts/ticket-entry-previews.mjs) | Oct 21 · `139268f0` · Vite on 5188 | [Single and bulk entry](remaining-providers/ticket-entry/manifest.json) |
| [ticket-description-previews.mjs](../../web/scripts/ticket-description-previews.mjs) | Oct 21 · `139268f0` · stored Azure HTML | [Description rendering](remaining-providers/ticket-rendering/manifest.json) |
| [document-provider-previews.mjs](../../web/scripts/document-provider-previews.mjs) | Oct 21 · `139268f0` · Vite on 5188 and local HTML | [Publication previews](remaining-providers/publication-console/manifest.json) and [document renders](remaining-providers/documents/) |
| [document-configuration-previews.mjs](../../web/scripts/document-configuration-previews.mjs) | Oct 21 · `139268f0` · Vite on 5188 and stored provider descriptors | [Configuration](remaining-providers/configuration/manifest.json) |

The preview scripts use synthetic data or stored rendering inputs. Keep
provider credentials out of the browser and inspect the images, URLs and
metadata before sharing. The [notification payload check](report-generated/README.md)
runs offline. Its separate live test can send real messages.

## Compare a capture

1. Check the source revision, destination, data class, locale and fixture notes
   before comparing a screenshot with the [event schemas](../guide/schemas/events/README.md)
   or [webhook envelope](../guide/schemas/notification-webhook.v1.schema.json).
2. Resolve repository paths from the root and relative names from the manifest
   directory. Compare the exact bytes with the SHA-256 where supplied. For
   example, run `sha256sum cloud-clicked-deeplink-en-dark.png`
   in `docs/evidence/jira/` and compare with the [Jira manifest](jira/manifest.json).
   For a published crop, use `crop_sha256`. The original frame can remain private.
3. Preserve each referenced path, including equivalent files. The same PDF can
   be both an email source and a scheduled download. Different client links
   can reach the same view. A matching digest establishes identical bytes,
   while the receipt identifies the journey.

The guide publishes its JSON and image files under [assets](../guide/assets/).
Those paths also serve old review links and relative references inside the
manifests. The dated run records live here so they can be read independently
of current setup instructions.
