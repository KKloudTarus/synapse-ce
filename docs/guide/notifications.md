# Notifications and webhooks

Open **Notifications** (`/inbox`) to read your messages. To change where they
go, start with the guide for your role.

| I want to… | Where to start | Access |
| --- | --- | --- |
| Verify my contacts and choose which messages I receive | [My profile and inbox](notification-personal.md) | Signed-in human user |
| Test a channel, select events or set a digest schedule | [Channels and routing rules](notification-channels.md) | `admin` or `integration_admin`. Only `admin` can create a channel or change its destination. |
| Preview a translation or roll back a template | [Templates and translations](notification-content.md) | `admin` or `integration_admin` |
| Enable notifications, inspect a failed delivery or recover a paused channel | [Notification operations and recovery](notification-operations.md) | Deployment operator for services. Both administrator roles can investigate. Only `admin` can redrive a delivery. |

The inbox is personal. A tenant rule can also send to a shared channel, which has
its own [delivery history](notification-operations.md#delivery-history). An inbox
entry or a queued test alone cannot confirm that a provider received a message.

## [Personal notifications](notification-personal.md)

- <a id="personal-inbox"></a>[Personal inbox](notification-personal.md#personal-inbox)
- <a id="personal-email-contacts"></a>[Personal email contacts](notification-personal.md#personal-email-contacts)
- <a id="slack-direct-messages"></a>[Slack direct messages](notification-personal.md#slack-direct-messages)
- <a id="microsoft-teams-personal-delivery"></a>[Microsoft Teams personal delivery](notification-personal.md#microsoft-teams-personal-delivery)

## [Channels and routing rules](notification-channels.md)

- <a id="who-can-manage-notifications"></a>[Who can manage notifications](notification-channels.md#who-can-manage-notifications)
- <a id="configure-routing"></a>[Configure routing](notification-channels.md#configure-routing)
- <a id="recipient-roles-and-engagement-leads"></a>[Recipient roles and engagement leads](notification-channels.md#recipient-roles-and-engagement-leads)
- <a id="tenant-defaults"></a>[Tenant defaults](notification-channels.md#tenant-defaults)
- <a id="digests-and-explicit-recipients"></a>[Digests and explicit recipients](notification-channels.md#digests-and-explicit-recipients)
- <a id="chat-channels-teams-telegram-google-chat-and-discord"></a>[Teams, Telegram, Google Chat and Discord](notification-channels.md#chat-channels-teams-telegram-google-chat-and-discord)
- <a id="slack-app-channels-bot-token"></a>[Slack app channels (bot token)](notification-channels.md#slack-app-channels-bot-token)

## [Templates and translations](notification-content.md)

- <a id="language-and-time-zone"></a>[Language and time zone](notification-content.md#language-and-time-zone)
- <a id="custom-message-templates"></a>[Custom message templates](notification-content.md#custom-message-templates)
- <a id="template-preview"></a>[Template preview](notification-content.md#template-preview)
- <a id="how-a-message-renders"></a>[How a message renders](notification-content.md#how-a-message-renders)
- <a id="data-classes"></a>[Data classes](notification-content.md#data-classes)
- <a id="webhook-contract"></a>[Webhook contract](notification-content.md#webhook-contract)

## [Notification operations and recovery](notification-operations.md)

- <a id="enable-the-framework"></a>[Enable the framework](notification-operations.md#enable-the-framework)
- <a id="disable-a-channel-type-deployment-wide"></a>[Disable a channel type deployment-wide](notification-operations.md#disable-a-channel-type-deployment-wide)
- <a id="retry-and-cutover-behavior"></a>[Retry and cutover behavior](notification-operations.md#retry-and-cutover-behavior)
- <a id="redrive-a-delivery"></a>[Redrive a delivery](notification-operations.md#redrive-a-dead-lettered-delivery)
- <a id="channel-health-and-automatic-pause"></a>[Channel health and automatic pause](notification-operations.md#channel-health-and-automatic-pause)
- <a id="source-coverage-and-deduplication"></a>[Source coverage and deduplication](notification-operations.md#source-coverage-and-deduplication)
- <a id="recovering-snapshot-sources"></a>[Recovering snapshot sources](notification-operations.md#recovering-snapshot-sources)
- <a id="secret-rotation-and-retention"></a>[Secret rotation and retention](notification-operations.md#secret-rotation-and-retention)
- <a id="rolling-out-personal-slack-and-teams-delivery"></a>[Rolling out personal Slack and Teams delivery](notification-operations.md#rolling-out-personal-slack-and-teams-delivery)
- <a id="rolling-out-redrive"></a>[Rolling out redrive](notification-operations.md#rolling-out-redrive)
- <a id="removed-legacy-incident-webhook"></a>[Removed legacy incident webhook](notification-operations.md#removed-legacy-incident-webhook)

## Reference

- [Event catalog and template keys](notification-content.md#event-catalog)
- [Versioned event schemas and fixtures](schemas/events/README.md)
- [Lifecycle events](notification-lifecycle-events.md)
- [Delivery evidence and limits](notification-delivery-acceptance.md#acceptance-ledger)
