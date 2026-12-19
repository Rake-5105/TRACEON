# Development rules

- Use Windows 11 and PowerShell-compatible instructions; document Docker Desktop/WSL requirements only where needed. CPU must remain supported.
- Follow `AGENTS.md` session-start and phase-gate rules. Inspect current implementation and repository status before editing.
- Keep a modular monolith; avoid premature service/database/broker proliferation. Record significant choices and alternatives in `DECISIONS.md`.
- Keep provider adapters behind stable interfaces; normalization must preserve raw source evidence and provenance.
- Validate data at trust boundaries; cap bytes, nesting, parsing time and extracted indicators. Treat filenames, MIME declarations, HTML and OCR as attacker-controlled.
- Never fetch a user-provided URL from a privileged server without strict SSRF controls. Do not automatically open URLs, remote images or attachments.
- Do not execute untrusted attachments or enable dynamic analysis on the host. External intelligence lookups must be configurable, provenance-aware and privacy-reviewed.
- Secrets go in local secret storage/environment only; `.env.example` uses names/placeholders. Logs must not contain tokens, full email bodies, attachments, or sensitive addresses by default.
- Keep raw/private data, model outputs and evidence out of Git. Use synthetic fixtures only in isolated tests, label them, and never present them as system results.
- Use deterministic preprocessing, dataset manifests, fixed seeds where meaningful, versioned splits and pinned model artifacts for reproducibility. Record deviations from split protocol.
- Explain verdict evidence and uncertainty. Preserve prior verdict versions after model/intelligence reassessment.
- Run phase-relevant tests/checks when requested by the task; report command and outcome. Do not create test results from plans or claim tests ran if they did not.
- Update documentation and `PROGRESS.md` with actual state. Avoid unrelated edits.
