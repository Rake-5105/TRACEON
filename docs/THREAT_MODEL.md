# Threat model

## Scope and assumptions

Assets: OAuth credentials; email bodies/headers/attachments; indicators and identity data; evidence manifests; model/data artifacts; verdicts/cases; tenant configuration; webhook trust; availability and analytic integrity. Actors include mailbox owner, tenant admin/analyst, compromised user, malicious sender, hostile attachment/URL, malicious or compromised provider/integration, external TI service, insider and internet attacker. Mail providers and GeoIP/TI sources are external trust dependencies, not absolute authorities.

The design assumes the host, database and key-management layer may be misconfigured or compromised; controls reduce exposure but do not prove integrity against a fully privileged host administrator. Threat model is preliminary and must be revisited against actual deployment and data flows.

## Main abuse cases and controls

| Threat | Impact | Planned controls / evidence |
|---|---|---|
| Stolen OAuth token or overbroad scope | Mailbox exfiltration or unauthorized response | Least privilege, encryption, rotation/revocation, scope inventory, consent records, redaction, access audit. |
| Forged/replayed webhook or account mix-up | False intake, missed mail, cross-tenant processing | Authenticated callbacks, subscription binding, replay IDs, schema limits, durable queue, reconciliation and mailbox-scoped IDs. |
| Malicious MIME/parser input or archive bomb | RCE, resource exhaustion, corrupted evidence | Isolated parser, patched libraries, bounds/timeouts, signature validation, no execution, hostile corpus checks. |
| SSRF via email URL/domain lookup | Internal service/metadata access | No automatic navigation, restricted egress, address/redirect/DNS revalidation, bounded fetch worker. |
| Stored/reflected XSS in email preview | Analyst session theft | Sanitized text preview, HTML isolation/sanitization, remote image blocking, CSP, output encoding. |
| Cross-tenant IDOR/cache or WebSocket leak | Private mail exposure | Tenant/mailbox checks on every operation, tenant cache keys, scoped subscriptions, negative authorization testing. |
| Token/body leakage to logs, telemetry, TI APIs | Privacy breach | Structured redaction, minimal logging, opt-in enrichment, no content upload, data-flow review. |
| Evidence mutation or provenance loss | Invalid investigation conclusions | Hash on acquisition/export, append-only custody events, signed manifest option, independent verifier, key/storage assumptions. |
| Poisoned labels/model/artifact | False negatives or manipulated verdicts | Reviewed feedback, provenance, signed/versioned artifact promotion, isolated training, holdout governance, rollback. |
| Common host causes false campaign relation | Misleading attribution | Edge provenance/weights, common-infrastructure suppression, analyst lead wording, no attribution claim. |
| API/TI outage or dropped notification | Blindness or stale decision | Graceful offline rules, checkpoints, retries/backoff, polling reconciliation, health/lag dashboards. |
| Unauthorized quarantine/write | Mail disruption or evidence loss | Read-only default, extra scopes, explicit policy/approval, reversible action, audit, recovery; no permanent deletion. |
| GeoIP overclaim | Harmful misidentification | Show approximate source and accuracy radius; distinguish relay and phishing host from person; no identity/GPS claims. |

## Trust boundaries

1. Public internet/provider to webhook API.
2. Provider API and OAuth token store to connector.
3. Uploaded/provider mail to parser and evidence vault.
4. Analysis workers to DNS/GeoIP/TI/AV services.
5. Backend APIs to browser and rendered email content.
6. Tenant/user boundary across DB, cache, queue, files, exports and WebSockets.
7. Model training/data to promoted production artifacts.

## Residual risks and validation

OAuth scopes/public app verification, provider availability/quotas, malicious file parser zero-days, cloud/host compromise, GeoIP error, TI disclosure, dataset bias/label noise and model drift remain. Before deployment, map controls to implementation, perform abuse-case testing and security review, document data retention/consent, and review findings. This document is a design baseline, not a completed security assessment.

## Phase 11 scanner boundary

Threats include malformed parser input, archive traversal and expansion, active documents, QR payload leakage, slow jobs, compromised helpers and forged scan responses. The network-denied non-root scanner, single job, child kill, bounded MIME/ZIP/image/PDF limits, generated anonymous scratch, strict allowlisted replies, source hash binding, encrypted findings and owner-scoped API reduce those risks. A scanner crash or limit yields incomplete coverage. No static finding establishes benignness. See the [Phase 11 static contract](ATTACHMENT_ANALYSIS_SPEC.md).
## Phase 12 threat intelligence

Untrusted feed rows can poison results, exhaust memory or inject oversized or misleading values. Fixed destination, bounded non-redirecting fetch, typed field validation, explicit expiry and source-preserving assessments limit those effects. Source conflicts are visible. A provider outage leaves previous observations and local analysis intact. Owner filters derive from authenticated acquisition joins. Redacted exports omit mail identities and feed rows. Reassessment carries only internal lease IDs through the broker. Feed compromise can still produce false advisories. Equality keys conceal plaintext from a database-only reader but reveal repeat occurrences.

## Phase 13 risk boundaries

Unverified sender/thread claims, shared infrastructure and repetitive templates can mislead correlation. Admission requires current corroboration, and graph construction, candidate generation and model evaluation are bounded. Scoped encrypted profiles and review logs avoid exposing communication patterns across owners or account generations. High volume, delayed collection and deliberately poisoned history can still influence an advisory profile. Treat findings as investigation leads and retain analyst review.
