"""Bounded snapshot features from the existing MIME and indicator contracts."""

import re
from collections.abc import Callable
from email import policy
from email.headerregistry import AddressHeader
from typing import cast

from app.connectors.contract import Secret
from app.features import Message, normalize
from app.forensics.headers import domain, extract
from app.intelligence.indicators import observed

TOKEN = re.compile(r"[^\W\d_][\w-]{1,31}", re.UNICODE)
MESSAGE_ID = re.compile(r"<([^\s<>@]{1,128})@([^\s<>@]{1,120})>")
SIGNATURE = re.compile(r"(?m)^(?:--[ \t]*|unsubscribe(?:\s.*)?|sent from my .*)$")
PREFIX = re.compile(r"^(?:(?:re|fw|fwd)\s*:\s*){1,5}", re.I)
VERSION = "mail-insights-1"


def snapshot(
    raw: bytes,
    parsed: Message | None,
    scan: Secret | None,
    key: Callable[[str, str], str],
    ioc_key: Callable[[str, str], str],
    *,
    campaigns: bool,
    behavior: bool = True,
    links: tuple[str, ...],
) -> Secret:
    header = extract(raw)

    def addresses(name: str, cap: int) -> list[tuple[str, str]]:
        fields = [f.value for f in header.fields if f.name == name]
        if not header.complete or len(fields) != 1:
            return []
        try:
            signal = cast(AddressHeader, policy.default.header_factory(name, fields[0]))
            if getattr(signal, "defects", ()) or not 1 <= len(signal.addresses) <= cap:
                return []
            return [
                (key("address", f"{addr.username}@{host}"), host)
                for addr in signal.addresses
                if addr.username and (host := domain(addr.domain))
            ]
        except (ValueError, TypeError, RecursionError, IndexError):
            return []

    sender = addresses("from", 1)
    reply = addresses("reply-to", 1)
    recipients = addresses("to", 12) + addresses("cc", 12) if behavior else []
    thread: set[str] = set()
    if header.complete:
        for field in header.fields:
            if field.name in ("message-id", "references", "in-reply-to"):
                for local, host_value in MESSAGE_ID.findall(field.value)[:8]:
                    if host := domain(host_value):
                        thread.add(key("thread", f"{local}@{host}"))
                    if len(thread) >= 12:
                        break
            if len(thread) >= 12:
                break

    def fingerprint(value: str, n: int, limit: int) -> list[str]:
        words = TOKEN.findall(normalize(value))[: limit + n - 1]
        return sorted({key("text", " ".join(words[i : i + n])) for i in range(len(words) - n + 1)})

    subject: list[str] = []
    body: list[str] = []
    if campaigns and parsed:
        subject = fingerprint(PREFIX.sub("", (parsed.subject or "")[:512]), 1, 24)
        text = SIGNATURE.split(parsed.body[:8192], maxsplit=1)[0]
        body = fingerprint(text, 3, 96)
    scanned = bool(scan and scan.get("status") in {"observed", "partial"})
    parts = scan.get("parts", []) if scan and scanned else []
    # Only a validated, complete helper result can establish absence.
    attachment_known = bool(scan and scanned and not scan.get("coverage_limited", True))
    return dict(
        version=VERSION,
        sender=sender[0][0] if sender else None,
        domain=sender[0][1] if sender else None,
        reply=reply[0][0] if reply else None,
        recipients=sorted({addr for addr, _ in recipients}),
        thread=sorted(thread),
        subject=subject,
        body=body,
        url_count=len(links) if parsed else None,
        attachment_count=len(parts) if attachment_known else None,
        attachment_types=sorted({part["detected"] for part in parts if part.get("detected")}),
        attachment_bytes=sum(p.get("decoded") or 0 for p in parts) if attachment_known else None,
        indicators=[
            (item.kind, ioc_key(item.kind, item.value), source)
            for item, source in observed(links, scan if scanned else None)
        ],
    )
