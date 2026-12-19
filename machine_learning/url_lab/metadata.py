"""Versioned observations of untrusted message headers. No authentication verification."""

import re
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser, HeaderParser
from typing import Literal

from app.features import parse_message

from signals import registered

VERSION = "email-observation-1.0"
Status = Literal["match", "no_match", "missing", "invalid", "not_applicable"]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    status: Status
    reason: str
    provenance: str
    trust: str = "untrusted_report"
    count: int | None = None
    version: str = VERSION


def address(mail, field):
    values = mail.get_all(field, [])
    if not values:
        return "missing", None
    if len(values) != 1:
        return "invalid", None
    if field == "Return-Path" and str(values[0]).strip() == "<>":
        return "not_applicable", None
    try:
        header = values[0]
        if field == "Return-Path":
            if not re.fullmatch(r"<[^<>\r\n]+>", str(header).strip()):
                return "invalid", None
            header = HeaderParser(policy=policy.default).parsestr("From: " + str(header))["From"]
        if header.defects or len(header.addresses) != 1:
            return "invalid", None
        addr = header.addresses[0]
        host = addr.domain.rstrip(".").encode("idna").decode().lower()
        if (
            not addr.username
            or len(host) > 253
            or not all(
                re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in host.split(".")
            )
        ):
            return "invalid", None
        return "match", host
    except (AttributeError, ValueError, UnicodeError, IndexError):
        return "invalid", None


def observations(raw, psl):
    msg = parse_message(raw)
    mail = BytesParser(policy=policy.default).parsebytes(raw)
    status, sender = address(mail, "From")
    result = [
        Finding("from_single", status, "single_sender" if sender else "sender_" + status, "From")
    ]
    relay = any(k in mail for k in ("List-Id", "List-Post", "Resent-From", "Sender"))
    for field, tag in (("Reply-To", "reply"), ("Return-Path", "return")):
        state, other = address(mail, field)
        for depth in ("host", "site"):
            left, right = sender, other
            outcome = state if sender else status
            reason = ("sender_" if not sender else "comparison_") + outcome
            if sender and other:
                if depth == "site":
                    left, right = registered(sender, psl), registered(other, psl)
                if not left or not right:
                    outcome, reason = "not_applicable", "unregistrable"
                elif left == right:
                    outcome, reason = "no_match", "same_" + depth
                else:
                    outcome = "match"
                    reason = (
                        "list_or_forwarding_possible"
                        if relay
                        else "bounce_domain_possible"
                        if tag == "return"
                        else "different_" + depth
                    )
            result.append(
                Finding(tag + "_" + depth + "_difference", outcome, reason, "From / " + field)
            )
    count = msg.received_count
    result.append(
        Finding(
            "received_present",
            "match" if count else "missing",
            "observed_count" if count else "no_trace",
            "Received",
            count=count,
        )
    )
    attachments = sum(
        1
        for p in mail.walk()
        if p.get_content_disposition() == "attachment" or p.get_filename() is not None
    )
    result.append(
        Finding(
            "attachment_present",
            "match" if attachments else "no_match",
            "disposition_or_filename",
            "MIME structure",
            count=attachments,
        )
    )
    auth = mail.get_all("Authentication-Results", [])
    for method in ("spf", "dkim", "dmarc", "arc"):
        claims = [
            token.lower()
            for header in auth
            for token in re.findall(
                r"(?:^|;)\s*" + method + r"\s*=\s*([a-z]+)\b", str(header), re.I
            )
        ]
        if not claims:
            state, reason = "missing", "no_report"
        elif len(set(claims)) > 1:
            state, reason = "invalid", "conflicting_reports"
        elif claims[0] in {
            "pass",
            "fail",
            "softfail",
            "neutral",
            "none",
            "temperror",
            "permerror",
            "policy",
        }:
            state, reason = "match", "reported_" + claims[0]
        else:
            state, reason = "invalid", "unknown_report"
        result.append(Finding("reported_" + method, state, reason, "Authentication-Results"))
    return msg.links, result
