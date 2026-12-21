"""Versioned, deterministic analysis of one acquired MIME representation."""

import hashlib
import time
from datetime import UTC, datetime

from app.connectors.contract import Secret

from .authentication import (
    DmarcPolicy,
    FixtureKeys,
    ReceiverEvidence,
    arc,
    bound_receiver,
    dmarc,
    report,
    signatures,
    verify_dkim,
)
from .headers import extract, identity
from .routing import route

VERSION = "headers-1"
POLICY = "traceon-offline-1"
REPORT_FIELDS = {"authentication-results", "received-spf", "arc-authentication-results"}


def rules(identity_info: Secret, reported: list[Secret], routing: Secret) -> list[Secret]:
    output: list[Secret] = []

    def add(
        code: str,
        indices: list[int],
        explanation: str,
        uncertainty: str,
        strength: str = "informational",
    ) -> None:
        output.append(
            dict(
                code=code,
                field_indices=sorted(set(indices)),
                explanation=explanation,
                uncertainty=uncertainty,
                strength=strength,
                applicability="observed",
                source="derived_heuristic",
                advisory=True,
            )
        )

    names = identity_info["fields"]
    if identity_info["author_status"] != "valid":
        add(
            "author_identity_unavailable",
            [entry["index"] for entry in names["from"]],
            "A single valid author identity could not be established.",
            "Missing or malformed fields can result from parsing or format differences.",
        )
    if identity_info["duplicate_singletons"]:
        add(
            "duplicate_singleton_headers",
            [r["index"] for k in identity_info["duplicate_singletons"] for r in names[k]],
            "A field expected once appears multiple times.",
            "Transport rewriting or malformed mail can create duplicates.",
            "review",
        )
    for mechanism in ("spf", "dkim", "dmarc", "arc"):
        # Compare only the same asserted identity, since different signatures may differ.
        group: dict[tuple[object, ...], list[Secret]] = {}
        for item in (r for r in reported if r["mechanism"] == mechanism):
            key = (
                item["header"],
                item["authserv_id"],
                tuple(sorted(item["identifiers"].items())),
                item["trust"],
            )
            group.setdefault(key, []).append(item)
        for entries in group.values():
            if len({r["result"] for r in entries}) > 1 and len(output) < 20:
                add(
                    "conflicting_" + mechanism + "_claims",
                    [r["index"] for r in entries],
                    "Reported results disagree for the same available context.",
                    "Untrusted claims can be fabricated; some receivers assess different paths.",
                )
    trusted_fail = [
        item["index"]
        for item in reported
        if item["mechanism"] == "dmarc"
        and item["trust"] == "verified_boundary"
        and item["result"] == "fail"
    ]
    if trusted_fail:
        add(
            "receiver_reported_dmarc_fail",
            trusted_fail,
            "A trusted receiver reported DMARC fail.",
            "Forwarding and transport transformations can cause failures.",
            "review",
        )
    odd_hops = [hop["index"] for hop in routing["hops"] if hop["warnings"]]
    if odd_hops:
        add(
            "routing_claim_needs_review",
            odd_hops,
            "One or more relay claims have a parser warning.",
            "Relay clocks and formats can differ; the sender's origin is unknown.",
        )
    return output[:24]


def analyse(
    raw: bytes,
    source: str,
    acquired_at: str,
    *,
    mailbox: str | None = None,
    receiver: ReceiverEvidence | None = None,
    keys: FixtureKeys | None = None,
    policy: DmarcPolicy | None = None,
) -> Secret:
    start = time.perf_counter()
    digest = hashlib.sha256(raw).hexdigest()
    header = extract(raw)
    header_sha = header.digest
    receiver = bound_receiver(receiver, mailbox, digest, header)
    identity_info, author = identity(header.fields, complete=header.complete)
    timing_header = time.perf_counter()
    routing = route(header.fields, receiver)
    reported: list[Secret] = []
    report_defects: list[int] = []
    for field in (field for field in header.fields if field.name in REPORT_FIELDS):
        claims = report(field, receiver)
        if not claims:
            report_defects.append(field.index)
        reported.extend(claims)
        if len(reported) >= 64:
            break
    reported = reported[:64]
    signed = signatures(header.fields)
    dkim_start = time.perf_counter()
    verify_dkim(raw, header, signed, keys)
    dkim_end = time.perf_counter()
    alignment = dmarc(author, policy, signed)
    arc_result = arc(header.fields)
    rule_start = time.perf_counter()
    findings = rules(identity_info, reported, routing)
    rule_end = time.perf_counter()
    return dict(
        status="available" if header.complete else "partial",
        parser=VERSION,
        policy=POLICY,
        advisory_only=True,
        provenance=dict(
            acquisition_sha256=digest,
            header_sha256=header_sha,
            acquired_at=acquired_at,
            representation=source,
            size=len(raw),
            analysed_at=datetime.now(UTC).isoformat(),
            source_time_semantics="analysis_clock",
            header_boundary=header.boundary,
            complete=header.complete,
            header_size=len(header.raw) if header.raw is not None else None,
            raw_header_retention="memory_only",
        ),
        defects=header.defects,
        field_indices=[
            dict(index=f.index, name=f.name or "malformed")
            for f in header.fields
            if f.name
            in REPORT_FIELDS
            | {
                "received",
                "dkim-signature",
                "arc-seal",
                "arc-message-signature",
                "x-originating-ip",
            }
            or not f.name
        ],
        identity=identity_info,
        authentication=dict(
            reported=reported,
            malformed_report_indices=report_defects,
            report_limit_reached=len(reported) == 64,
            spf=dict(
                status="not_evaluated",
                source="unavailable",
                reason="authenticated_smtp_session_and_dns_unavailable",
            ),
            dkim=dict(
                signatures=signed,
                signature_limit_reached=sum(f.name == "dkim-signature" for f in header.fields)
                > len(signed),
                profile="RFC6376_RSA_SHA256_fixture_only",
            ),
            dmarc=alignment,
            arc=arc_result,
        ),
        routing=routing,
        findings=findings,
        timing_ms=dict(
            header=round((timing_header - start) * 1000, 3),
            verification=round((dkim_end - dkim_start) * 1000, 3),
            rules=round((rule_end - rule_start) * 1000, 3),
            forensic_total=round((rule_end - start) * 1000, 3),
        ),
    )
