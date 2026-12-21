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

## How close these are to a delivered message

The capture test renders the shipped template and passes the result straight to each channel
formatter. The delivery path (`internal/usecase/notification/render.go`) does more first, so a
delivered message differs from these files:

- Email and chat formatters receive the channel locale. A Vietnamese recipient sees the severity
  label in Vietnamese; the `-vi` captures show it in English.
- The duplicate severity line is removed from shipped chat and email bodies.
- Chat labels are bold, and timestamps read `2026-10-23 09:00 UTC`.
- PagerDuty receives the signal class only, so its summary has no engagement, title or content hash.
- The email HTML shows the shipped fields as a label and value table rather than lines of text.
- `webhook-<locale>.json` shows `event.occurred_at` as the zero time; a delivered envelope carries the event time.

Use the captures to review formatter changes, not as a copy of what a client displays.

## Native functional run

The [live acceptance ledger](live-acceptance.md) separates local transport
checks from native receipt and link inspection. The [receipt manifest](receipts/manifest.json)
binds the published captures to their file hashes.
