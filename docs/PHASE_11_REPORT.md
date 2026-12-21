# TRACEON Phase 11 · Static attachments, OCR and QR

**Overall acceptance is PARTIAL.** TRACEON can inspect authorized test attachments and local EMLs inside a network-denied Linux helper. It records scoped hashes, static indicators, actual raster OCR and QR classifications. Scanned-PDF rendering, attachment-specific learned URL scoring, local antivirus, and live provider verification remain open.

| Requirement | Status | Evidence or limit |
| --- | --- | --- |
| Prerequisites | PASS | Phase 10 local validation remains documented. Its owner-supplied GeoLite source check and Phase 08's two-mailbox/live ML checks remain open. Phase 09 provenance and transient raw policies continue. |
| Intake and hashing | PASS for fixture coverage | Used exact decoded bytes, MIME paths, sanitized names, inline classification, size, declared/detected types and explicit coverage. Hashes compared with independently decoded fixture parts. |
| Isolation and cleanup | PASS for local boundary | Actual UID 10001, network `none`, only loopback, no capabilities, no-new-privileges, seccomp mode 2, read-only root, 384 MiB RAM cap, one CPU, 24 PIDs, and 8 MiB scratch. The harmless forced timeout returned a time-limit state, killed its process group and left scratch empty. A route probe sent no traffic and verified network denial. |
| Static format coverage | PARTIAL | Real fixture text, PNG, text PDF, OOXML and nested ZIP succeeded. The encrypted PDF and unsafe archive member returned restricted coverage. Image-only PDF rendering, legacy OLE and several archive formats remain unavailable. |
| OCR and QR | PASS for raster fixture | Real English Tesseract OCR identified the test host. ZXing decoded two codes in the single fixture, including a rotated Wi-Fi code. Only classification survived for the Wi-Fi payload. |
| Extracted URLs and ML | PARTIAL | Reused shared Phase 04 normalization with source MIME index, PDF page where applicable, and duplicate group. Dashboard displays defanged hosts. Frozen scoring on attachment-specific URL occurrences remains deferred and no features or thresholds changed. |
| Optional antivirus | DEFERRED | Returns disabled. No ClamAV engine installation or signature scan was attempted. |
| API, worker and database | PARTIAL | Scoped API and fixture integrations exercised the validated socket channel, consent, durable encrypted results and acquisition restart. Manual Windows mailbox requests indicate unavailable when the host API has no socket. The explicit local EML path works through the running helper. |
| Browser | PASS for fixture smoke | Authenticated sign-in, mailbox selection, actual scanner via a test-only bridge, lazy result panel and defanged hosts. The tab made no external requests. |
| Live test Gmail | NOT RUN | Existing live services and consent were left in place. No private mailbox acquisition or external destination visit was performed. |
| Protected research inputs | PASS | 44 SHA-256 values matched the saved baseline. No models were retrained. |

## Delivered implementation

`backend/static_scan/scan.py` handles bounded MIME, signatures, documents and raster extraction. `server.py` supervises a single child job through a framed socket channel. `backend/Dockerfile.attachments`, its restricted context and `compose.phase11.yaml` define the dedicated runner. The backend's `app/attachments.py`, mailbox routes and monitoring processing supply scoped settings, typed replies and committed references. Additive Alembic revision `0007_phase11_attachments` follows `0006_phase10_infrastructure`. The panel lives in `frontend/src/Attachments.tsx` and is reused by the current mailbox, monitoring and activity views. See the [schema and boundary](ATTACHMENT_ANALYSIS_SPEC.md) and the [exact PowerShell commands](ATTACHMENT_ANALYSIS_SETUP.md).

Scanner dependencies are Pillow 13.0.0 (MIT-CMU), pypdf 7.4.2 (BSD-3-Clause), zxing-cpp 3.2.2 (Apache-2.0), filetype 1.2.0 (MIT) and defusedxml 0.7.1 (PSF). The running Debian Tesseract engine reported 5.3.0 (`5.3.0-2`) and English data package `1:4.1.0-2`. The English file SHA-256 is `7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2`. The publisher-reported licenses were checked. OSV returned zero matches for the five exact PyPI versions when queried. This did not cover Debian transitive packages or constitute a comprehensive vulnerability audit. [Tesseract trained data](https://tesseract-ocr.github.io/tessdoc/Data-Files.html) · [Pillow](https://pypi.org/project/pillow/) · [pypdf](https://pypi.org/project/pypdf/) · [ZXing-C++](https://pypi.org/project/zxing-cpp/)

## Fixture manifest

The generated fixtures in `backend/tests/phase11_fixture.py` belong to the project test corpus. They are inert and use reserved sample domains. EML bytes stay in an ignored local cache or process memory.

| Fixture | Expected and observed findings |
| --- | --- |
| Plain text | One parsed normalized example host and exact decoded digest. |
| Inline PNG | Two QR payload types, URL and Wi-Fi. OCR located the printed `example.net` host. Neither full text nor the Wi-Fi marker appears in the output. |
| Text PDF / encrypted PDF | Parsed the printed URL from the first PDF. The password-protected fixture reported encrypted. |
| DOCX | Recognized as OOXML after bounded ZIP inspection. Extracted normalized external relationship and text observations. The inert macro filename marker was reported as macro presence. |
| ZIP | Reported and excluded the traversal-labelled member without extracting it. Inspected the bounded nested text member. |
| Malformed transfer | Reported invalid encoding without a decoded hash. |

## Executed validation

- 147 backend checks passed, six integration cases deselected. Ruff and strict mypy passed. Frontend TypeScript, lint and production build passed.
- Hidden Chrome smoke proved a real helper-produced, scope-authorized fixture result could load from the UI. The bridge existed only in the test harness.
- Runtime verification observed the advertised Linux UID, namespace, capability and memory constraints. The forced timeout and network-denial cases ran in the isolated container. The base worker infrastructure continued to run.
- Final integration rerun passed **6** cases, with 147 deselected. The initial run failed on a random multipart boundary in the equal-digest fixture and a benchmark response that lacked scan timing while validation shared the helper. The fixture uses a fixed boundary and the test retries bounded `busy` replies before counting a completed sample. The rerun passed the actual PDF/Office/image/QR/text corpus and old worker/model regressions.
- The Linux worker performed six acquisitions across the two test mailboxes. It committed three encrypted attachment results for the opted-in mailbox and zero for the opted-out mailbox. Positive results carried exact decoded hashes and normalized test hosts. Three plain worker scan stages were 7.60, 11.45 and 22.10 ms. The isolated schema upgrade preserved the previous cursor and acquisition while adding `0007_phase11_attachments`. The same additive migration applied on local development.
- The final pinned image passed a separate valid corpus, truncated multipart refusal and inert XML DTD refusal check. No untrusted active content was used.

Benchmarks cover small synthetic files and this Windows/Docker host. The wall-time column includes Docker exec transport and the local scan child; it excludes live provider retrieval and mailbox queue latency. The reported stage includes static scan and OCR when enabled.

| Fixture | Samples | Scanner p50 / p95 | PowerShell-equivalent Docker IPC wall p50 / p95 |
| --- | ---: | ---: | ---: |
| Plain text | 8 | 8.79 / 13.34 ms | 1,489.75 / 1,896.87 ms |
| Raster OCR and two QR codes | 8 | 339.16 / 427.25 ms | 1,965.09 / 2,413.09 ms |
| Mixed EML corpus | 8 | 343.65 / 570.37 ms | 1,990.34 / 2,708.00 ms |

P95 uses nearest rank for these small samples. An in-run scanner snapshot showed 22.41% CPU and 12.16 MiB resident container memory against a 384 MiB limit. That snapshot is not peak memory. Separate peak temporary usage and an OCR-specific live queue latency delta were unmeasured.

Phase 12 awaits explicit approval.
