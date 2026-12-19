# Product requirements

## Requirement conventions

MUST is required for the MVP or the relevant phase; SHOULD is preferred with a documented exception; MAY is optional. All runtime features must operate on real acquired input and must distinguish unavailable evidence from benign evidence.

## A. Acquisition and provider-neutral connectors

- MUST define a common mailbox connector contract with provider adapters, mailbox identity, scopes, health, pause/disconnect, token lifecycle, subscription renewal, checkpoint and reconciliation capabilities.
- MUST support multiple authorized mailboxes and idempotent event handling. Provider-specific OAuth, scopes, API restrictions, quotas and recovery limits must be explicit.
- Final core scope MUST include Gmail/Google Workspace, Outlook/Microsoft 365 and generic IMAP-compatible providers. One live provider is sufficient for the first live-monitoring milestone. Yahoo, Zoho, iCloud, custom server variants and Proton Bridge configurations remain conditional on provider policy, endpoint configuration, user plan and/or Bridge availability. Do not promise unconditional compatibility.
- MUST provide manual single/bulk EML intake. Both paths call the same versioned analysis pipeline.

## B. Monitoring and event processing

- MUST monitor in backend workers independent of frontend sessions.
- Prefer push/webhook notifications, then provider delta/history synchronization. Use IMAP IDLE where reliable and polling as fallback/reconciliation. Notifications are hints, not authoritative message records.
- MUST persist subscription state and sync cursors; acknowledge only after durable intake; deduplicate; retry with backoff; expose dead-letter/failure state; recover missed events; bound queues and payload size.
- MUST report provider notification, queue, retrieval, preliminary inference, full investigation and dashboard latencies separately.
- MUST identify this as near-real-time post-delivery monitoring, except for separately approved gateway operation.

## C. Detection and analysis

- Content: establish TF-IDF word/character baselines (e.g. Logistic Regression, Multinomial NB, Linear SVM); evaluate contextual DistilBERT only if dataset quality and resource budget justify it.
- URLs: lexical/structural features and tree/boosted baselines; DNS/reputation enrichment is separately sourced, time-stamped, cache-aware and privacy-gated.
- Metadata: parser and deterministic forensic rules first. Compare Random Forest/XGBoost only if adequate labels, provenance and non-leaking split exist.
- Unsupervised: cosine/MinHash/SimHash and DBSCAN for investigative similarity; Isolation Forest as an anomaly lead only after sufficient baseline. Never call clusters attribution.
- Adaptive: analyst-reviewed labels; controlled, versioned retraining and rollback; drift monitoring (ADWIN may be evaluated); active learning must not auto-train from unreviewed user clicks.
- Analysis pipeline MUST have bounded stages: cheap checks, structured evidence, optional costly contextual/enrichment tasks, calibrated fusion, explanation. Emit preliminary and final states where asynchronous work occurs.
- Calibration, missingness, confidence, contradictions and threshold policy must be explicit. Unknown intelligence cannot lower risk as if clean.

## D. Evidence and explanations

- Every verdict records model/rule versions, score components, confidence/calibration status, evidence sources/timestamps and missing features.
- Separate learned-model explanation, deterministic rule match, provider authentication result and external intelligence observation.
- Preserve acquired original EML and attachment hashes, acquisition source/time, system observation time, chain-of-custody events, verification result and export manifest under access control and retention policy.
- Hash verification establishes byte integrity relative to a recorded digest, not source authenticity or sender identity.

## E. Forensics and enrichment

Parse SPF/DKIM/DMARC/ARC results and raw headers cautiously. Distinguish historical Authentication-Results from fresh DNS lookups and establish trusted receiving boundaries before interpreting them. Parse Received chains as claims with trust limits.

Extract public IPv4/IPv6 indicators and investigate DNS, RDAP, ASN, certificate and reputation data. Show accuracy radius/source/time when available. Separate sender, SMTP relays, URL hosts and shared infrastructure. Never infer GPS, exact address, or identity from IP location.

Detect text and image/PDF/QR signals where feasible. Validate MIME and file signatures, enforce decompression/size/time limits, hash files, scan in an isolated service or local engine. Never execute attachments on the developer host. Never navigate to extracted URLs automatically.

## F. Intelligence and correlation

Cache indicators with source, observed/updated/expiry times, confidence, licensing and query outcome; provide basic offline detection when APIs fail. No confidential content is sent to third parties by default. Support authorized historical re-evaluation when new indicators/models appear, retaining prior verdict versions.

Correlate email, sender/domain, URL, IP, hash, body similarity, thread and time. Reduce common-infrastructure bias, record why edges exist and present relationships as leads, not attribution. Cross-mailbox correlation requires tenant authorization.

## G. Response, users and dashboard

Role/tenant/mailbox authorization, audit, incident cases and live status are required before multi-user use. Dashboard data must come from backend results; demo fixtures must be isolated and labeled. Read-only default, explicit consent for label/quarantine/write scopes, reversible action where possible, approval gates and false-positive recovery. No automatic permanent delete.

## H. Security, privacy and reliability

Authentication and RBAC; Argon2id for application passwords if password login is implemented; secure sessions; encrypted OAuth tokens and evidence; PKCE/state; least privilege; webhook verification/replay defense; tenant isolation; CSRF/XSS/SSRF controls; parameterized persistence; rate and resource limits; sanitized previews; remote images off; archive bomb defenses; log redaction; retention/deletion; dependency review; health monitoring; checkpoints; retry; graceful degradation. See `SECURITY_POLICY.md` and `THREAT_MODEL.md`.

## I. Performance and acceptance targets

Initial engineering targets (not results): preliminary local verdict under 2 seconds after retrieval for an ordinary-sized message; UI update under 1 second after verdict; deep analysis asynchronous; CPU-capable operation. Define ordinary message and benchmark hardware, workload and warm/cold state before claiming any result. Measure each stage independently.

## J. Non-functional research requirements

Use accuracy, precision, recall, F1, PR-AUC, ROC-AUC, FPR/FNR, confusion matrix, calibration, latency, memory and CPU/GPU utilization. Report class balance and confidence intervals where appropriate. Compare single models and fusion, ablate features, evaluate chronological and unseen-campaign/cross-dataset generalization. No fabricated results.
