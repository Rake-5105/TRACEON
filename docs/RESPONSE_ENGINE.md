# Local response recommendations

TRACEON evaluates records already stored for an owned acquisition. It never fetches message links or runs inference at recommendation time. It reuses the verdict and sanitized scores, thresholds and versions from the latest stored content, URL, metadata and fusion result. The recorded confidence stays in its original research score scale.

The engine uses fresh, scoped intelligence, consented campaign membership and behavioral anomalies, selected SPF, DKIM and DMARC observations from a consented forensic result, and existing evidence and attachment scan references. It distinguishes the presence of a scan from a finding that the attachment is malicious. Below-threshold is advisory. Missing evidence is unknown. Conflicting observations call for escalation. An allowlist match remains an additional signal and cannot suppress strong threat evidence. A blocklist match increases review priority, without triggering an action.

The versioned rules suggest monitoring, investigation, local quarantine, escalation, restoration or dismissal. Restoration and dismissal require analyst context. Recommendations include the acquisition ID, model version when available, policy version, score summary, limitations, scoped evidence references and evaluation timestamp. The engine does not authorize execution.

## API

All routes below are under `/api/v1/mailboxes/response/{cid}`. Reads use the local owner session and read permission. Writes also require a CSRF token and a write-capable role. Policy changes require the administrator's operations permission.

| Method and route | Purpose |
| --- | --- |
| `GET /` | Recent acquisitions, requests, active quarantine, incidents, exact lists and history. |
| `GET /recommendations/{aid}` | Recompute a recommendation from the stored observations. |
| `GET /preview/{aid}?action=quarantine` | Preview the local action, approval requirements and current restrictions. Also accepts `restore`. |
| `GET /history` | Read bounded, cursor-paginated history. Optionally filter by acquisition. |
| `POST /policy` | Create the next mailbox policy revision. |
| `POST /requests/{aid}` | Propose a local operation with an idempotency key. |
| `POST /requests/{rid}/{decision}` | Approve, reject, cancel or execute a local request. |
| `POST /incidents/{aid}` | Open or update the acquisition's incident. |
| `POST /incidents/{aid}/related/{other}` | Link a second acquired message from the same mailbox. |
| `POST /feedback/{aid}` | Append separate analyst classification feedback. |
| `POST /indicators`, `POST /indicators/{iid}` | Add an exact list entry, or enable or disable it. |
