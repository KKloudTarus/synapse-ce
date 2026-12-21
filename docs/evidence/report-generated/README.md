# report.generated evidence (#1410)

The [October 25–26, 2026 delivery record](#native-functional-run) identifies
the destinations that received a message. The [payloads](payloads/) show what the channel
formatter produced for one `report.generated` event in English and Vietnamese.

From the repository root, compare the fixtures offline with
`go test ./test/notifylive -run '^TestReportGeneratedPayloadCaptures$'`.
Adding `-update-captures` rewrites the fixtures. Review the changes before
replacing an earlier baseline.

| File | What it is |
| --- | --- |
| `webhook-<locale>.json` | The receiver's parsed body: the versioned envelope with the class-filtered context. This is one of the artifacts the issue asks for, and the only one that needs no third-party workspace. |
| `slack`, `teams`, `discord`, `google-chat`, `telegram`, `pagerduty` | The wire payload each client renders. |
| `email-<locale>.json` | The subject, the plain-text body and the HTML alternative. |

The timestamps are pinned to `2026-10-23T09:00:00Z` so a capture changes only when the content
does; a live run stamps the real time.

## What these are not

The payloads cannot establish delivery or rendering. The separate
`TestNotificationLiveClients` test sends to configured workspaces. It
requires authorization for each destination and a dedicated test account.

## Open observation

`email-vi.json` opens with `🟠 Severity: high` before the Vietnamese body. The email formatter
composes that line in English at `internal/infrastructure/messageformat/email.go:159` and receives
no locale, so every non-English email carries it. It predates this event and affects all of them;
fixing it means threading the locale into the formatters.

## Native functional run

The [live acceptance ledger](live-acceptance.md) separates local transport
checks from native receipt and link inspection. The [receipt manifest](receipts/manifest.json)
binds the published captures to their file hashes.
