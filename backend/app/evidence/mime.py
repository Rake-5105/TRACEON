"""Preserve the acquired representation and inert decoded attachment copies."""

import re
from dataclasses import dataclass
from email import policy
from email.message import MIMEPart
from email.parser import BytesParser

from app.connectors.contract import Secret, Unavailable
from app.forensics.headers import date, extract
from app.mime_transport import transfer_bytes

from .integrity import MAX_OBJECT


@dataclass(frozen=True)
class Object:
    kind: str
    part: str
    data: bytes
    details: Secret


def signature(raw: bytes) -> str | None:
    for prefix, label in (
        (b"%PDF-", "pdf"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"\xff\xd8\xff", "jpeg"),
        (b"PK\x03\x04", "zip"),
        (b"PK\x05\x06", "zip"),
        (b"MZ", "pe_like"),
        (b"\x7fELF", "elf_like"),
    ):
        if raw.startswith(prefix):
            return label
    return None


def extract_objects(raw: bytes, filename: str | None, *, local: bool) -> list[Object]:
    if not 1 <= len(raw) <= MAX_OBJECT or raw.count(b"\n") > 20000:
        raise Unavailable("evidence_size_limit", 413)
    headers = extract(raw)
    if local and (
        not headers.complete or not headers.fields or not any(f.name for f in headers.fields)
    ):
        raise Unavailable("invalid_eml", 422)
    timestamps: list[Secret] = []
    ids: list[str] = []
    for field in headers.fields:
        if field.name == "message-id" and len(ids) < 4:
            ids.append(field.value[:512])
        if field.name in {"date", "received"} and len(timestamps) < 24:
            value = field.value if field.name == "date" else field.value.rsplit(";", 1)[-1]
            value = value[:256]
            parsed = date(value)
            timestamps.append(
                dict(
                    field=field.name,
                    index=field.index,
                    original=value,
                    normalized=parsed["utc"] if parsed else None,
                )
            )
    details: Secret = dict(
        filename=filename,
        declared_mime="message/rfc822",
        header_sha256=headers.digest,
        timestamps=timestamps,
        message_ids=ids,
        coverage="complete",
    )
    output = [Object("eml", "root", raw, details)]
    issues = []
    try:
        root = BytesParser(policy=policy.default).parsebytes(raw)
        stack: list[tuple[MIMEPart, str, int]] = [(root, "1", 0)]
        visited = 0
        while stack:
            part, path, depth = stack.pop()
            visited += 1
            if visited > 100 or depth > 10 or len(output) > 20:
                issues.append("part_limit")
                break
            name = part.get_filename()
            mime = part.get_content_type()
            candidate = bool(name) or part.get_content_disposition() == "attachment"
            candidate = candidate or (depth > 0 and mime.startswith("image/"))
            if part.defects:
                issues.append(f"{path}:malformed")
                continue
            if part.is_multipart() and not candidate and part.get_content_maintype() == "multipart":
                stack.extend(
                    (child, f"{path}.{index}", depth + 1)
                    for index, child in reversed(list(enumerate(part.iter_parts(), 1)))
                )
            if not candidate:
                continue
            try:
                data = transfer_bytes(part)
            except (ValueError, TypeError):
                issues.append(f"{path}:unsupported_transfer")
                continue
            if len(data) > 786432:
                issues.append(f"{path}:size_limit")
                continue
            kind = signature(data)
            expected = {"application/pdf": "pdf", "image/png": "png", "image/jpeg": "jpeg"}
            output.append(
                Object(
                    "attachment",
                    path,
                    data,
                    dict(
                        filename=str(name)[:256] if name is not None else None,
                        declared_mime=mime if re.fullmatch(r"[\w.+-]+/[\w.+-]+", mime) else None,
                        signature=kind,
                        signature_mismatch=mime in expected and expected[mime] != kind,
                        derivation="mime_transfer_decoded",
                    ),
                )
            )
    except (ValueError, TypeError, IndexError, RecursionError):
        issues.append("malformed_mime")
    details["issues"] = issues[:24]
    if issues or not headers.complete:
        details["coverage"] = "partial"
    return output
