# Phase 11 static inspection boundary and evidence

## Boundary and threat model

A Linux helper holds only untrusted scan data and trusted read-only tools. The named volume is used for a Unix socket. Only the authorized scanner and worker mount the channel, with the worker mount read-only. The scanner runs as UID/GID 10001, network namespace `none`, no capabilities, no-new-privileges, default Docker seccomp, read-only root, an 8 MiB noexec/nosuid/nodev tmpfs, 384 MiB container memory, one CPU, 24 PIDs and 64 open file descriptors. There are no host bind mounts, mailbox/database/broker credentials, persistent payload spools or Docker socket. A single supervisor job forks an isolated subprocess. The supervisor kills the process group after seven seconds. Attachment formats run only in that subprocess. Anonymous tmpfs holds bounded reply output and is released on close.

The caller caps the request at 1 MiB MIME and the reply at 64 KiB. The subprocess validates the MIME tree up to 100 parts, depth 10, 20 candidates and a 768 KiB per-decoded-part ceiling. This lower stage cap reflects the existing connector MIME ceiling. Images are limited to PNG/JPEG, one frame, four million pixels per decode, eight million total and 1800 pixels per analysis dimension. ZIP inspection allows two levels, 60 aggregate entries, 128 KiB per streamed entry, 2 MiB inflated total and a 100:1 ratio. PDFs use at most five pages for extraction. Nested expansion and archive paths are never written to disk. The scan worker uses a strict seven-second wall budget, six-second soft CPU limit and 320 MiB address-space limit. Slow work occupies one scanner slot. A second request can receive `busy` and acquisition can finish with a coverage-limited reference.

| Family | Implemented |
| --- | --- |
| Text | Bounded UTF-8 transformation and URL host extraction. Binary and uncertain formats stay unsupported. |
| PNG/JPEG | Pillow guarded single-frame raster decoding, ZXing QR classification and optional Tesseract English OCR with actual word confidence where available. |
| PDF | Bounded text PDF extraction, inert URI annotations and structural action/form/script/embedded flags. Encrypted PDFs are excluded from deeper inspection. Raster page rendering and scanned-PDF OCR are deferred. |
| ZIP/OOXML | Bounded read-only entry expansion, nested archives, safe XML allowlist, macro/embedded markers and external relationship findings. Archive filenames are never accessed on disk. Legacy OLE, RAR and 7z stay unsupported. |

Runnable or script-like observations, mismatched metadata, archive path warnings, and macro or automatic-action markers are advisory. Legitimate document authoring and mail relay transformations can create suspicious-looking structure. The helper never executes a document, follows a URL, activates a QR payload or tests whether a target exists.

## Evidence and permissions

`attachment-static-1` binds exact acquisition SHA-256 to indexed MIME parts. Retained fields include display filename, declaration, detected format, transfer encoding, decoded length/digest where known, limits/status, independent OCR/QR results and advisory rule codes. Indicator rows carry MIME index, optional PDF page, method, scheme, normalized host, and within-scan duplicate group. URL paths, QR payloads, full OCR text, body text and document content are omitted. The typed mailbox-side response validator bounds every field and verifies acquisition SHA-256, OCR preference and part references. The UI defangs normalized hosts and shows scope.

The mailbox worker checks generation-scoped consent before analysis and rechecks it during the acquisition transaction. The manual API requires an explicit request flag. Findings are encrypted through the connector vault and attached to the existing committed event stream as minimal status and reference. No raw attachments travel in Redis. There is no automatic retry path independent of the existing acquisition queue or historical re-fetch service. An unavailable helper or optional stage failure does not change an ML verdict. The Phase 04 shared URL normalization is reused. The frozen URL scorer on attachment-specific extracted URLs remains deferred; no new feature is sent to the Phase 05 classifier.

For owner use and limits, see the [PowerShell setup](ATTACHMENT_ANALYSIS_SETUP.md). [OWASP file handling](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) · [Pillow image limits](https://pillow.readthedocs.io/en/stable/reference/Image.html) · [pypdf extraction limits](https://pypdf.readthedocs.io/en/stable/user/extract-text.html)
