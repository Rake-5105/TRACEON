# Response policy and approval

Every mailbox defaults to monitoring policy version zero. Recommendation and dry-run modes allow review without allowing an execution request. An administrator must explicitly select human approval mode to allow local quarantine and restore.

Policies are immutable revisions scoped to one mailbox. An administrator can require high-risk evidence for quarantine or separate approval. Current ownership is single-principal, so requiring another approver blocks approval until delegated mailbox access exists. The default permits the same authorized local owner to perform separate request, approve and execute steps.

Requests bind a mailbox generation, acquisition, action, reason, requester, current policy version and recorded model version. They expire after 15 minutes. A changed mailbox generation, changed policy, changed model version, revoked permission, wrong scope, expired request or invalid quarantine state blocks execution. The backend uses the current role configuration and checks the recorded approver at execution. An owner may reject or cancel an eligible request.

Execution is a single PostgreSQL transaction with the mailbox row locked. It writes the local state, output status, response history and durable operations audit together. Failure to persist either audit record rolls back the local change. Retrying a successful request returns its recorded result and does not repeat execution. Reusing an idempotency key with different request details is rejected.
