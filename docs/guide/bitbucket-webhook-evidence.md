# Bitbucket Cloud inbound webhook review evidence (#1453)

The October 4, 2026 [review][record] covered signed pushes and pull requests
from a **public** Bitbucket Cloud repository. The evidence shipped in
[`74bed7db`][original]. See [connections](ci-integrations.md#bitbucket-cloud-push-and-pull-request-webhooks)
for setup and [Integration evidence and limits](notification-delivery-acceptance.md)
for other providers.

## Real provider verification (2026-10-04)

Bitbucket sent real requests to a local Synapse API backed by PostgreSQL 17.
A proxy returned a 503 after Synapse had accepted a delivery. Bitbucket
retried the same request, received a 202 and produced one analysis in total.
The [delivery manifest](assets/ui/bitbucket-webhooks/live/manifest.json)
correlates the original requests, attempts and completed analyses.

| Check | Browser evidence |
| --- | --- |
| Signed deliveries | [Delivery history](assets/ui/bitbucket-webhooks/live/delivery-history.jpg) and [enabled integration](assets/ui/bitbucket-webhooks/live/integration-light.jpg) |
| Retry | [First attempt](assets/ui/bitbucket-webhooks/live/retry-attempt-one.jpg) and [second attempt](assets/ui/bitbucket-webhooks/live/retry-attempt-two.jpg) |
| Public repository | [Bilingual PR description](assets/ui/bitbucket-webhooks/live/pull-request-bilingual.jpg) and completed analysis in [light](assets/ui/bitbucket-webhooks/live/console-light.jpg) and [dark](assets/ui/bitbucket-webhooks/live/console-dark.jpg) themes |
| Public fork | [Pull request](assets/ui/bitbucket-webhooks/live/fork-pull-request.jpg) and [completed analysis](assets/ui/bitbucket-webhooks/live/fork-console-dark.jpg) |

The bilingual text was user content in an English client. The run did not
exercise private repositories, private forks or outbound PR decoration.

## Verification on October 4, 2026 {#current-verification-2026-10-04}

The [dated check results][checks] separate the original failed package run
from the passing reruns. No privileged kernel execution was claimed.

## Local console evidence

The [console manifest](assets/ui/bitbucket-webhooks/manifest.json) covers
ten states in two themes using Chromium, Vite and synthetic HTTP responses.
The [gallery][gallery] includes loading, empty, permission and save-error states.

## Security and persistence checks

The [review record][persistence] covers signed delivery, replay, transaction
rollback, tenant boundaries and bindings on the tested branch.

## Review history

The migration numbers identify historical test runs on the reviewed branch.

| Review stage | Result |
| --- | --- |
| <a id="validation-before-rebase"></a>Before rebase | [Tool versions, baseline, skips and reruns][baseline] |
| <a id="validation-before-the-0207-allocation-2026-10-02"></a>October 2, before 0207 | [Receiver and binding checks][before] |
| <a id="validation-after-the-0207-allocation-2026-10-02"></a>October 2, after 0207 | [Upgrade and rollback][after] |
| <a id="validation-after-the-0219-allocation-2026-10-03"></a>October 3, after 0219 | [PostgreSQL regression and retest][database] |
| <a id="current-merge-allocation"></a>October 4, final allocation | [Migration 0221][allocation] |

## Review disposition

The [review table][review] links the original comments and resolutions for
[PR #1544](https://github.com/KKloudTarus/synapse-ce/pull/1544).

## Reproducing provider verification

The [original procedure][procedure] required an authorized test repository and
a reachable deployment. A console fixture alone cannot confirm provider delivery.

[record]: https://github.com/KKloudTarus/synapse-ce/blob/main/docs/evidence/bitbucket-webhooks/README.md
[original]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md
[checks]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#current-verification-2026-10-04
[gallery]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#local-console-evidence
[persistence]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#security-and-persistence-checks
[baseline]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#validation-before-rebase
[allocation]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#current-merge-allocation
[before]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#validation-before-the-0207-allocation-2026-10-02
[after]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#validation-after-the-0207-allocation-2026-10-02
[database]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#validation-after-the-0219-allocation-2026-10-03
[review]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#review-disposition
[procedure]: https://github.com/KKloudTarus/synapse-ce/blob/74bed7db9491634b509ec4124385ea57fce1f143/docs/guide/bitbucket-webhook-evidence.md#reproducing-provider-verification
