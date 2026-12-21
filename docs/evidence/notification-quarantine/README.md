# Notification source quarantine

The [September 29, 2026 review](https://github.com/KKloudTarus/synapse-ce/pull/1528)
recorded these fixtures in [`34941c30`](https://github.com/KKloudTarus/synapse-ce/tree/34941c300210e198ae31ce87c37fda5c78de7946/docs/evidence/1343).
For current recovery steps, see [source quarantine](../../guide/notification-operations.md#source-coverage-and-deduplication).

These screenshots show the `QuarantinedSources` component inside the Delivery history card, rendered with the console's actual light and dark theme styles. The captured source and API responses are synthetic; no tenant data or credentials were used.

| State | Light | Dark |
| --- | --- | --- |
| Quarantined source | [Screenshot](light-loaded.png) | [Screenshot](dark-loaded.png) |
| Loading | [Screenshot](light-loading.png) | [Screenshot](dark-loading.png) |
| Empty | [Screenshot](light-empty.png) | [Screenshot](dark-empty.png) |
| API error | [Screenshot](light-error.png) | [Screenshot](dark-error.png) |
| Permission denied response | [Screenshot](light-denied.png) | [Screenshot](dark-denied.png) |
