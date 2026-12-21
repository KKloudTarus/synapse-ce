# Lifecycle notification delivery

This record covers the October 14–15, 2026 notification run on PostgreSQL 17,
an API, a notification worker and a browser console. [PR #1583](https://github.com/KKloudTarus/synapse-ce/pull/1583)
recorded the results in `b88812e1`. Use the [event catalog](notification-content.md#event-catalog)
to distinguish template keys, routable events and internal events. The
[Integration evidence index](notification-delivery-acceptance.md) covers other runs.

## Design constraints

A source operation records display facts when it commits. The worker checks
recipient access again before delivery. A mention goes only to the named
recipient. An approval notification cannot make an approval decision.
The [event schemas and fixtures](schemas/events/README.md) describe the payloads.
See [routing](notification-channels.md#configure-routing) for channel selection.

## Rollout and recovery

The [original migration and recovery checks][rollout] refer to migration 238.
For a current deployment, follow [upgrade instructions](backup-restore-upgrade.md)
and [capture rollout](notification-operations.md#identity-capture-rollout). Workers
must recognize an event before producers emit it. An older worker can reject
the entire tenant batch, delaying unrelated messages.

## Scope and acceptance

The team recorded 13 sources across 12 event types. Real operations exercised
engagements, windows, comments, mentions, approvals and incidents.
The client matrices for `response.finished` and `evidence.chain_broken`
used **synthetic facts**. The desktop captures alone cannot establish execution
or an actual custody failure. A separate [personal mention](assets/ui/notification-lifecycle/personal-mention-runtime.json)
reached the recipient's inbox and Slack DM without a shared delivery.

[Report notifications][reports] have a separate record. The later
[Teams test suite][teams] covers Adaptive Card rendering. The
[work-tenant journey](notification-events-e2e.md#remaining-environments)
still requires a real account, link and delivery history.

## Verification ledger

| Run | Observation |
| --- | --- |
| [Build](assets/ui/notification-lifecycle/candidate-runtime-build.json) and [restart](assets/ui/notification-lifecycle/runtime-evidence.json) | 244 of 288 deliveries completed. The other 44 reached dead letters after HTTP 429. |
| [Approvals](assets/ui/notification-lifecycle/current-approval-runtime.json) and [fresh receiver](assets/ui/notification-lifecycle/fresh-receiver-source-runtime.json) | A separate run delivered all 144 attempts and verified 24 webhook signatures. The earlier failures remain in the original record. |
| [Webhook transport](assets/ui/notification-lifecycle/webhook-captured-fact-transport.json) | The loopback receiver verified 44 signed bodies. Locale variants share the same JSON contract. |
| [Chat fixture](assets/ui/notification-lifecycle/captured-fact-transport-fixture.json) and [Jira Service Management](assets/ui/notification-lifecycle/jsm-captured-fact-transport.json) | The senders used captured facts. These tests exercised transport without creating fresh business operations. |

The [full run record][record] preserves the event-by-event results, failed
checks, reruns and environment limits. SMTP, Teams and PagerDuty were outside
this run's live client matrix.

## Local evidence artifacts

Each shared-channel manifest identifies the 88 event, locale, data class
and theme combinations checked for that channel. Read its provenance before
comparing delivery acknowledgements with screenshots. The
[console inventory](assets/ui/notification-lifecycle/console-evidence.json)
covers separate browser states.

| Destination | What the capture represents |
| --- | --- |
| [Slack](assets/ui/notification-lifecycle/slack-native-matrix.json) and [Discord](assets/ui/notification-lifecycle/discord-native-matrix.json) | Native client views correlated with existing acknowledgements |
| [Jira Service Management](assets/ui/notification-lifecycle/jsm-native-matrix.json) | Native alert, notes and detail views |
| [Mattermost](assets/ui/notification-lifecycle/mattermost-native-matrix.json) and [Rocket.Chat](assets/ui/notification-lifecycle/rocket-chat-native-matrix.json) | Native views of corrected fixture posts |
| [Telegram](assets/ui/notification-lifecycle/telegram-native-matrix.json) and [Google Chat](assets/ui/notification-lifecycle/google-chat-native-matrix.json) | Client captures and clicked destinations for fixture deliveries |
| [Webhook](assets/ui/notification-lifecycle/webhook-native-matrix.json) | Local receiver envelopes and destination checks |

[record]: https://github.com/KKloudTarus/synapse-ce/blob/main/docs/evidence/notification-lifecycle/README.md
[rollout]: https://github.com/KKloudTarus/synapse-ce/blob/5cdba8e7db07478a05cb779fcd2d5962ba3f83f4/docs/guide/notification-lifecycle-events.md#rollout-and-recovery
[reports]: https://github.com/KKloudTarus/synapse-ce/blob/07661dc5763f1f0dcc39c671d6d4728be2b355f1/docs/evidence/report-generated/live-acceptance.md
[teams]: https://github.com/KKloudTarus/synapse-ce/pull/1608
