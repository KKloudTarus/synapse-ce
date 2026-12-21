# Personal notifications

[Notifications and webhooks](notifications.md)

Sign in with your own human account on a deployment with notifications enabled.
Open the bell or visit `/inbox`. You should see your messages or an empty inbox
and your **Delivery preferences**. If the inbox is unavailable, ask the operator
to [check the deployment](notification-operations.md#enable-the-framework).
A personal inbox does not require a shared channel or an email account.

## Personal inbox

1. Open a notification to follow its link, or use **Mark read**. If an unread
   filter hides a message, clear the filter. **Mark all read** uses the time of
   the request. Messages arriving later stay unread.
2. Under **Delivery preferences**, expand an event. Choose **Use the default**,
   **Enabled** or **Disabled** for each available channel. Changes save individually.
   If a save fails, reload that choice and check it before trying again.
3. Leave in-app delivery on for any event you want to receive by email, Slack
   or Teams. Verify the relevant contact in **My profile** (`/profile`). A verified
   contact makes delivery possible. It does not subscribe you to every event.

Mandatory notices take priority, then your choice, then the
[tenant default](notification-channels.md#tenant-defaults). Initially in-app
delivery is on and the other channels are off. Muting an event in the inbox
also stops personal copies outside Synapse. It has no effect on recipients of a
[tenant email channel](notification-channels.md#tenant-smtp-relay).

Events can name you directly through an assignment, team, validated mention or
approval. A [rule](notification-channels.md#recipient-roles-and-engagement-leads)
can also select you. Synapse uses stored user IDs, never a display name or a
free-text address. Multiple matches produce one inbox entry per person and event.

Before a personal message leaves Synapse, the worker rechecks your account,
permissions, preferences, the [engagement policy](notification-content.md#data-classes)
and the verified contact version captured for that event. An outdated job ends
without switching to another contact. Messages sent before a change cannot be recalled.

## Personal email contacts

1. In **My profile**, enter your address and select **Add email**. It appears
   under **Email contacts** as pending.
2. Select **Send verification code**. This queues a security message independently
   of your preferences and tenant rules. Check the mailbox for the newest code.
3. Enter the eight digits and choose **Verify**. Check for **Verified** before
   enabling personal email in your inbox or asking an administrator to use this
   address in a channel.

The code expires in 10 minutes and allows five attempts. Wait at least 60 seconds
between requests. Each user has up to five requests per hour. Requesting a
replacement invalidates the previous code. Deleting the contact, disabling the
account or changing the email also invalidates a pending challenge.

If the request returns `503`, ask the operator to check SMTP on the API and
worker. The [tenant relay](notification-channels.md#tenant-smtp-relay) serves
tenant channels. Personal email and verification use the operator relay.
A worker retry after a lost SMTP acknowledgement can send a duplicate message.

Use **Remove** for contacts you manage. For a contact managed by your identity
provider, update your account there. Only a verified email and a boolean
`email_verified: true` in the signed OIDC ID token establish verification.
A later unverified claim revokes it. Changing the address creates a new contact
version. Your issuer and subject identify your account, so matching addresses
cannot merge accounts.

## Slack direct messages

1. In **My profile → Slack**, select the workspace. A tenant administrator must
   first set up a [Slack app channel](notification-channels.md#slack-app-channels-bot-token).
2. In your Slack profile, use **More → Copy member ID**. Add that ID to the
   selected workspace with **Add Slack account**. Synapse checks that the ID represents an
   active person and stores the workspace and member IDs as an unverified contact.
3. Choose **Send code in Slack**. Enter the eight digits from the app's direct
   message. The [email code limits](#personal-email-contacts) also apply here.
   Once the account shows as verified, enable Slack for the events you want.

If the workspace list fails to load, retry the personal links section. If no
workspace is available, ask the administrator to check the app channel. A queued
request does not confirm delivery. If no code arrives, ask the operator to check
[Slack permissions and worker errors](notification-operations.md#personal-delivery-checks).

## Microsoft Teams personal delivery

Your operator must configure the [Teams bot](notification-operations.md#personal-delivery-checks)
and make its personal app available. A channel webhook cannot deliver to your chat.

1. Open a chat with the app and send any message.
2. The bot replies with a ten-character link code, valid once for 10 minutes.
   At most three codes can be active in one conversation.
3. In **My profile → Microsoft Teams**, enter the code and choose **Link Teams**.
   Each attempt counts against the five verification requests per user per hour.
   If you receive `403`, check for a mistyped, used or expired code.

Check for a verified Teams contact, then enable Teams under the event in your inbox.
Linking the same Teams account again replaces its previous connection. If the
bot was removed or your conversation was deleted, reinstall the app if necessary
and link it again.

## Administrator notices

Tenant administrators receive mandatory inbox notices for channel destination
changes, automatic pauses and broken evidence chains. A channel creation or
destination host change creates one notice per revision. A path-only change,
a rename or secret rotation does not. Email notices report changes to the set
of recipient domains, including the initial set. They omit individual addresses.
The HTTP notice includes only the scheme and host for the destination.

See [automatic pause](notification-operations.md#channel-health-and-automatic-pause)
for the recovery steps. A broken evidence chain still blocks reporting regardless
of whether the notification reaches its recipients.

## Personal API

These routes use the authenticated tenant and user. Machine accounts cannot
manage a personal inbox. User pickers omit addresses and verification details.

| Action | Request |
| --- | --- |
| Read messages or the unread count | `GET /api/v1/me/inbox` or `GET /api/v1/me/inbox/unread` |
| Mark one or all read | `POST /api/v1/me/inbox/{id}/read` or `POST /api/v1/me/inbox/read` |
| Read or change a preference | `GET` or `PUT /api/v1/me/notification-preferences`. Use `inherit`, `enabled` or `disabled` for `in_app`, `email`, `slack` or `teams`. |
| List or add contacts | `GET` or `POST /api/v1/me/contacts` |
| Request a code or verify it | `POST /api/v1/me/contacts/{id}/verification` or `POST /api/v1/me/contacts/{id}/verify` |
| Remove a manual contact | `DELETE /api/v1/me/contacts/{id}` |
| Link a Teams conversation | `POST /api/v1/me/contacts/teams` |

Synapse encrypts the challenge code at rest. The verification job contains only
its challenge ID. The inbox entry commits with the event and requires no delivery
job. Replaying an event after retention does not recreate a deleted entry.
The bell checks the unread count every 30 seconds while the tab is visible and
stops polling if the inbox returns `404`.
