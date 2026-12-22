# Local quarantine and restoration

1. On an owned dedicated test mailbox, expand **Local threat response** and load its recent acquisitions.
2. Select an acquisition and preview **Quarantine**. The preview performs a read-only check and shows the target and policy restrictions.
3. In human approval mode, enter a reason, request the action, approve the request, and execute it.
4. Verify that TRACEON shows the acquisition under **Local quarantine**. Manual reacquisition of the same provider message is blocked while the local flag is active. Existing investigations and evidence remain available.
5. Select the acquisition for restore. Preview, request, approve and execute **Restore**. This clears only the TRACEON flag and preserves request and incident history. The local acquisition must still exist and the authorized mailbox generation must match.

No provider folder, label, unread state or mail bytes are changed. The background read-only monitoring pipeline remains separate. Quarantine creates no new raw evidence copy. Preserve evidence explicitly through the existing Phase 14 vault workflow.

## Provider capability and mandatory follow-up

- **Gmail** currently grants `gmail.readonly`. Label changes require a write grant such as `gmail.modify`. Any future implementation must remember and alter only the labels TRACEON owns or changed. [Gmail message modification reference](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages/modify)
- **Microsoft Graph** currently grants `Mail.Read`. Moving a message requires `Mail.ReadWrite` and returns a destination message resource. A future implementation needs to account for the move result and restore only the original folder state it can verify. [Microsoft Graph message move reference](https://learn.microsoft.com/en-us/graph/api/message-move?view=graph-rest-1.0)
- **IMAP** currently opens the Inbox read-only. Safe restoration depends on server support, permissions and stable destination UID mapping. TRACEON has no writable IMAP adapter or fallback that copies and expunges messages. [IMAP MOVE, RFC 6851](https://datatracker.ietf.org/doc/html/rfc6851)

Phase 18 must demonstrate live local quarantine and restore with an explicitly authorized dedicated test mailbox. Confirm that its provider folder, labels and unread state remain unchanged, and verify evidence bytes and response history. Provider-side acceptance remains unavailable until there is an explicitly authorized write adapter. For any such adapter, Phase 18 must verify the separate grant, precise scoped restore, missing-message handling, concurrent independent mailbox changes, audit-failure blocking, provider rate limiting, reconciliation after a timeout and replay after a worker restart. No permanent deletion or unattended response is in scope.
