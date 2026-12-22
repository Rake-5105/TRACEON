# Local roles and permissions

Roles come from the protected `owner_roles` mapping in local connector settings. Entries must reference existing local identities. Existing owners without a role entry retain the original owner capabilities through the `ADMIN` default. Role changes require reloading the API configuration. Each session uses its owner's configured role.

| Permission | ADMIN | SECURITY_ANALYST | VIEWER |
| --- | --- | --- | --- |
| Read owned resources and subscribe to their events | Yes | Yes | Yes |
| Change owned mailbox settings, process mail and update investigation records | Yes | Yes | No |
| Export owned investigation or intelligence records | Yes | Yes | No |
| Read operations status and own audit events | Yes | No | No |
| End own session with CSRF validation | Yes | Yes | Yes |

Every grant also requires the existing resource ownership and consent checks. Even administrators receive no cross-owner mailbox access. Provider callbacks check the write permission before completing consent. Administrative user and role provisioning stays with the local operator. The product has no web role editor or cross-owner mailbox assignment.
