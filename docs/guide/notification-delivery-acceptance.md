# Integration evidence and limits {#notification-delivery-acceptance}

Use this index to check what a particular run established. For setup, start with
[connections](integrations.md), [notifications](notifications.md),
[Jira](jira-ticketing.md) or [document publishing](document-publishing.md).

## Current acceptance scope

The [implementation closed][closure] with gaps in external acceptance.
The [remaining environments](notification-events-e2e.md#remaining-environments)
describe the accounts needed for those checks. [#1576][backlog] tracks progress,
including [preview pairs][preview] and [digest receipts][digest].

The dates below are from 2026. A revision identifies the commit that recorded
the evidence. Individual manifests identify the tested builds where available.
A fixture checks a controlled input, a lab run exercises Synapse services and
a native receipt confirms what a particular destination accepted or displayed.

| Journey | Date and revision | Evidence and limit |
| --- | --- | --- |
| [Bitbucket webhooks](bitbucket-webhook-evidence.md) | Oct 4 · `74bed7db` | Signed deliveries from a public Cloud repository into a PostgreSQL lab, including a retry. Private forks were outside the run. |
| [Notification events](notification-events-e2e.md) | Oct 13 · `b4034729` | The lab recorded 251 deliveries and nine cancellations before dispatch. [Follow-up receipts](notification-events-e2e.md#functional-follow-up) through Oct 30 distinguish native clients from fixtures. |
| [Lifecycle and mentions](notification-lifecycle-events.md#local-evidence-artifacts) | Oct 14–15 · `b88812e1` | PostgreSQL restart and delivery records, client matrices and a personal Slack mention. Some client posts used synthetic facts. |
| [Templates and digests](#acceptance-ledger) | Oct 16–17 · `f09f542b` | Local preview states, controlled digest windows and selected native receipts. |
| [Inbox, routing and contacts](#console-state-matrices) | Oct 18–20 · `a55a314a` | Browser runs with an API and PostgreSQL, plus two explicitly staged loading states. |
| [Jira delivery][jira] and [sync, Confluence and email][sync] | Oct 15–18 · `43e5fea2`, `17d2e496` | Cloud and Data Center sandboxes. Outlook received an attachment but failed to display the PDF. |
| [Other ticket and document destinations][providers] | Oct 20–21 · `139268f0` | Provider sandboxes and separate console fixtures. The run excluded Notion. |
| [S3-compatible publishing][s3] | Oct 23–25 · `46ada634` | MinIO lab and a later safety check. Other S3 implementations need separate verification. |
| [Report notifications][reports] | Oct 25–26 · `07661dc5` | Stored report, local mailbox and selected native receipts. A generated payload alone cannot establish arrival. |
| [Notion snapshots](assets/ui/notion-publication/README.md) | Oct 26 · `00054e7c` | Manual publish and PDF readback in a sandbox. The scheduler rejected Notion. The workspace owner controls sharing. |

## Acceptance ledger

| Surface | What to inspect |
| --- | --- |
| Console preview and send test | The [client pairs](assets/notification-preview-client-evidence.json) compare previews with native receipts. [Preview states](assets/notification-preview-state-evidence.json) cover loading, errors and missing compatible channels. Tests use an immutable template snapshot. Raw-event webhooks bypass templates. |
| Hourly and daily digests | The [finding-only receipt](assets/notification-live-delivery-evidence.json) covers 24 Slack, Telegram and Google Chat deliveries and a worker restart. The [mixed-event receipt](assets/notification-mixed-delivery-evidence.json) covers several event types. Both used synthetic subjects and controlled windows. |
| Email and Discord | The [native receipt manifest](assets/notification-mail-delivery-evidence.json) matches Gmail and Outlook Message-IDs and Discord provider IDs. The sender used Google OAuth SMTP. Receiving a message in Outlook leaves Microsoft SMTP untested. |
| Local verification | The [lab record](assets/notification-delivery-evidence.json) identifies the build, stack, transport and regression checks. The [channel captures](assets/ui/notification-channels/capture-results.json) use synthetic API responses. See the [provider retest](assets/ui/notification-channels/live/provider-retest-receipt.json) and [follow-up](assets/ui/notification-channels/live/ready-review-receipt.json) for separate client evidence. |

## Console state matrices

The [full ledger][archive] links the 75 original captures under
`assets/ui/ws4-console/`. These are dated browser observations. They cannot
establish current screen layout or receipt in a personal channel.

| Original matrix | Images | Review and provenance |
| --- | ---: | --- |
| [Inbox and bell][inbox] | 21 | [#1591](https://github.com/KKloudTarus/synapse-ce/pull/1591) · `839a7274` · Administrator notices, read-only access, links and a mobile view |
| [Rule pickers][pickers] | 14 | [#1592](https://github.com/KKloudTarus/synapse-ce/pull/1592) · `5fba5855` · API-created users, engagements and teams |
| [Verified contacts][contacts] | 12 | [#1594](https://github.com/KKloudTarus/synapse-ce/pull/1594) · `9bdf001c` · Browser and API rejection, pending verification and unavailable relay |
| [Canonical assignees][assignees] | 28 | [#1593](https://github.com/KKloudTarus/synapse-ce/pull/1593) · `a55a314a` · Assignments and review. The two user-search loading images used a browser fixture that held the request pending. |

For [artifact paths, capture scripts and integrity checks][inventory], use the
repository inventory. When comparing a new run, match the source, event,
attempt and receipt before inspecting the client view and link destination.

[closure]: https://github.com/KKloudTarus/synapse-ce/issues/1327#issuecomment-7122553225
[backlog]: https://github.com/KKloudTarus/synapse-ce/issues/1576
[preview]: https://github.com/KKloudTarus/synapse-ce/issues/1374
[digest]: https://github.com/KKloudTarus/synapse-ce/issues/1377
[archive]: https://github.com/KKloudTarus/synapse-ce/blob/4c851d90902a7db8925351d1f579b70064258fa3/docs/guide/notification-delivery-acceptance.md
[inbox]: https://github.com/KKloudTarus/synapse-ce/blob/839a7274161cfe464d6f817c481c2d59420b8780/docs/guide/notification-delivery-acceptance.md#personal-inbox-and-bell-state-matrix-on-2026-10-18
[pickers]: https://github.com/KKloudTarus/synapse-ce/blob/5fba58555b439314078c263a183c7a909a20bb84/docs/guide/notification-delivery-acceptance.md#rule-builder-picker-state-matrix-on-2026-10-18
[contacts]: https://github.com/KKloudTarus/synapse-ce/blob/9bdf001c80df953237833d5f4e59f792088967d1/docs/guide/notification-delivery-acceptance.md#verified-contact-state-matrix-on-2026-10-18
[assignees]: https://github.com/KKloudTarus/synapse-ce/blob/a55a314aab8eb6e5979f7d886c82a0729776949f/docs/guide/notification-delivery-acceptance.md#canonical-assignee-state-matrix-on-2026-10-18
[jira]: https://github.com/KKloudTarus/synapse-ce/blob/43e5fea2a273093aa878206eac5eadfa87863d0e/docs/evidence/jira/README.md
[sync]: https://github.com/KKloudTarus/synapse-ce/blob/17d2e496884c817712e66152b2fdff6f0ffdfb5a/docs/evidence/jira-sync-report-publishing/README.md
[providers]: https://github.com/KKloudTarus/synapse-ce/blob/139268f0751a9073cc8f1ae621accb4b8331c259/docs/evidence/remaining-providers/live/README.md
[s3]: https://github.com/KKloudTarus/synapse-ce/blob/46ada6347b37ac2d0cec95e8fb2b8b8f9225c214/docs/evidence/s3-document-destination/README.md
[reports]: https://github.com/KKloudTarus/synapse-ce/blob/07661dc5763f1f0dcc39c671d6d4728be2b355f1/docs/evidence/report-generated/live-acceptance.md
[inventory]: https://github.com/KKloudTarus/synapse-ce/blob/main/docs/evidence/README.md
