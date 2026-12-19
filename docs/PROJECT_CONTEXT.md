# Project context

## Identity and purpose

Official title: **AI-Powered Email Threat Detection, GeoLocation and Forensic Intelligence Platform**. This is a final-year B.E. Cyber Security major project intended to grow into a functional security product. Its research claim must be supported by reproducible experiments, not by architecture prose or fabricated metrics.

## Mission

Develop an authorized, multi-provider email security platform following **MONITOR → DETECT → INVESTIGATE → CORRELATE → RESPOND → ADAPT**. It combines mailbox monitoring and manual EML intake with hybrid ML, deterministic forensics, intelligence enrichment, explainable outcomes, campaign leads, evidence preservation, and audited incident handling.

## Product boundary

- Continuous monitoring is performed by backend services while the browser is closed.
- Provider-native events are often near-real-time change signals; the platform retrieves and reconciles messages afterward. Delivery latency and completeness are provider-dependent. One provider is sufficient for the first live-monitoring milestone; the final core scope includes Gmail/Google Workspace, Outlook/Microsoft 365 and generic IMAP-compatible providers.
- Manual EML and mailbox acquisition converge on one versioned analysis pipeline, while retaining distinct acquisition provenance.
- Read-only, least-privilege monitoring is the default. Any write capability requires explicit account-owner authorization and narrowly scoped policy. No automatic permanent deletion.
- This platform is post-delivery monitoring unless deployed as a separately authorized mail gateway. It does not promise blocking before mailbox delivery.
- IP/domain geolocation describes infrastructure estimates. A mail relay, link host, or hosting provider location does not establish the sender's physical location or identity.
- An ML/rule verdict is triage evidence, not attribution or a guarantee of safety. Missing evidence is unknown.

## Environment and constraints

Windows 11, PowerShell, Google Antigravity, Codex, Git, Ryzen 5 7235HS, 24 GB RAM, RTX 3050. Prefer a CPU-capable local modular monolith; GPU inference is optional. Docker Desktop/WSL 2 hosts Linux-dependent workers. Initial deployment is single-user local development with explicit ownership boundaries and a multi-user-ready architecture. Local encrypted evidence storage is proposed, but key lifecycle, retention and deletion must be approved before real email acquisition.

## Product priorities

Real-time authorized monitoring; provider portability; hybrid ML with explainability; forensic integrity; cautious infrastructure enrichment; privacy and least privilege; measured performance; maintainability; reproducible research.

## Scope tiers

**MVP:** EML ingestion, shared parsing and evidence pipeline, one or more viable connectors after consent setup, durable event recovery, baseline content/URL/rule analysis, explainable verdicts, dashboard/case visibility, access control and audit. A narrower provider set is acceptable when validated and explicitly documented.

**Research contribution:** leakage-resistant cross-dataset/chronological evaluation of content, URL and structured forensic features; calibrated hybrid decisioning; explainability; campaign generalization and resource benchmarks.

**Advanced:** broader provider adapters, OCR/QR/PDF and safe static attachment analysis, threat-feed retro-hunt, campaign graph, mailbox behavior profiling, authorized quarantine.

**Future:** browser extension, SIEM, multilingual detection, awareness simulations, dynamic malware sandbox, controlled gateway. These do not delay the MVP.

## Truth and source policy

All performance goals are targets until measured. Data and feature availability varies by provider and acquisition method. Document provider behavior and policies at implementation time; linked official sources in specs were consulted for this blueprint and must be rechecked before integration. Never portray a planned component as implemented.
