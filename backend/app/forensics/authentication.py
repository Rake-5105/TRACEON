"""Report transport claims separately from bounded offline verification."""

import logging
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass

from app.connectors.contract import Secret

from .headers import Field, Header, domain

METHODS = ("spf", "dkim", "dmarc", "arc")
OUTCOMES = {
    "pass",
    "fail",
    "softfail",
    "neutral",
    "none",
    "temperror",
    "permerror",
    "policy",
    "hardfail",
    "bestguesspass",
}
RESULT = re.compile(r"(?i)^(spf|dkim|dmarc|arc)(?:/[0-9]+)?\s*=\s*([a-z]+)(?:\s|$)")
PROPERTY = re.compile(r'(?i)(?:^|\s)([a-z][a-z0-9_.-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s;"]+))')
IDENTIFIERS = {
    "smtp.mailfrom",
    "smtp.helo",
    "header.d",
    "header.i",
    "header.from",
    "envelope-from",
    "helo",
    "client-ip",
    "identity",
}
TAG = re.compile(r"[a-z][a-z0-9_]{0,31}", re.I)
UNSIGNED = ("length_tag_present", "only_listed_headers_are_signed")
MAX_SIGNATURES = 8
MAX_ARC_SETS = 10


@dataclass(frozen=True)
class ReceiverEvidence:
    """Internal input from an independently authenticated receiving integration.

    No current provider adapter or HTTP request constructs this object.
    """

    mailbox: str
    acquired_sha256: str
    context_ref: str
    field_indices: frozenset[int]
    observed_at: str
    ingress_index: int | None = None
    ingress_ip: str | None = None


def bound_receiver(
    receiver: ReceiverEvidence | None,
    mailbox: str | None,
    digest: str,
    header: Header,
) -> ReceiverEvidence | None:
    if (
        receiver
        and mailbox
        and receiver.mailbox == mailbox
        and receiver.acquired_sha256 == digest
        and header.complete
        and not {"malformed_field", "invalid_header_control", "orphan_fold"}.intersection(
            header.defects
        )
    ):
        return receiver
    return None


def clauses(value: str) -> list[str]:
    """Split at field-level semicolons and withhold comments and quoted delimiters."""
    parts: list[str] = []
    section: list[str] = []
    quoted = False
    depth = 0
    escaped = False
    for char in value:
        if escaped:
            escaped = False
            if not depth:
                section.append(char)
            continue
        if char == "\\" and (quoted or depth):
            if quoted:
                section.append(char)
            escaped = True
            continue
        if char == '"' and not depth:
            quoted = not quoted
        elif not quoted and char == "(":
            if not depth:
                section.append(" ")
            depth += 1
            continue
        elif depth and char == ")":
            depth -= 1
            continue
        elif not quoted and not depth and char == ";":
            parts.append("".join(section).strip())
            section.clear()
            continue
        if not depth:
            section.append(char)
    return [] if depth or quoted or escaped else [*parts, "".join(section).strip()]


def attrs(value: str) -> Secret:
    result: Secret = {}
    for match in PROPERTY.finditer(value):
        key = match[1].lower()
        raw = match[2] if match[2] is not None else match[3]
        if key not in IDENTIFIERS or len(raw) > 255:
            continue
        if key not in result:
            result[key] = raw
        else:
            result[key] = None
    return result


def report(field: Field, receiver: ReceiverEvidence | None) -> list[Secret]:
    pieces = clauses(field.value)
    if not pieces:
        return []
    repo: list[tuple[str, str, str]] = []
    if field.name == "received-spf":
        match = re.match(r"(?i)^([a-z]+)(?:\s|$)", pieces[0])
        if match:
            repo.append(("spf", match[1].lower(), " ".join(pieces)))
    else:
        for clause in pieces[1:]:
            match = RESULT.match(clause)
            if match:
                repo.append((match[1].lower(), match[2].lower(), clause))
    trusted = (
        receiver is not None
        and field.index in receiver.field_indices
        and field.name != "arc-authentication-results"
    )
    result = []
    for mechanism, outcome, values in repo[:16]:
        props = attrs(values)
        domains = {
            key: domain(val.rsplit("@", 1)[-1]) if isinstance(val, str) else None
            for key, val in props.items()
            if key not in ("client-ip", "identity")
        }
        ip = None
        if isinstance(props.get("client-ip"), str):
            from .routing import address

            candidate = address(props["client-ip"])
            ip = str(candidate) if candidate else None
        result.append(
            dict(
                mechanism=mechanism,
                index=field.index,
                header=field.name,
                authserv_id=domain(pieces[0].split()[0])
                if pieces[0].split() and field.name == "authentication-results"
                else None,
                result=outcome if outcome in OUTCOMES else "unsupported",
                status=outcome if outcome in OUTCOMES else "unsupported",
                identifiers=domains,
                connecting_ip=ip,
                envelope_null=(
                    props.get("envelope-from") == "<>" or props.get("smtp.mailfrom") == "<>"
                ),
                source="receiver_reported" if trusted else "untrusted_claim",
                trust="verified_boundary" if trusted else "untrusted",
                reason="attested_raw_field" if trusted else "no_authenticated_receiving_boundary",
                context_ref=receiver.context_ref if trusted and receiver else None,
                observed_at=receiver.observed_at if trusted and receiver else None,
                time_semantics="receipt_context" if trusted else "unknown_claim_time",
            )
        )
    return result


def tags(value: str) -> tuple[dict[str, str], bool]:
    parsed: dict[str, str] = {}
    valid = True
    for piece in value.split(";"):
        if not piece.strip():
            continue
        name, sep, raw = piece.strip().partition("=")
        name = name.strip().lower()
        if not sep or not TAG.fullmatch(name) or name in parsed:
            valid = False
        else:
            parsed[name] = raw.strip()
    return parsed, valid


def number(value: str | None) -> int | None:
    return int(value) if value and re.fullmatch(r"[0-9]{1,12}", value) else None


def signatures(fields: tuple[Field, ...]) -> list[Secret]:
    output = []
    for position, field in enumerate(f for f in fields if f.name == "dkim-signature"):
        if position == MAX_SIGNATURES:
            break
        item, unique = tags(field.value)
        signed = [name.strip().lower() for name in item.get("h", "").split(":")]
        signed = [name for name in signed if re.fullmatch(r"[a-z0-9-]{1,64}", name)]
        algorithm = item.get("a", "").lower()
        normal_d, selector = domain(item.get("d")), domain(item.get("s"))
        lengths_valid = all(k not in item or number(item[k]) is not None for k in ("t", "x", "l"))
        canonicalization = item.get("c", "simple/simple").lower()
        canonicalization_ok = canonicalization in {
            "relaxed",
            "simple",
            "relaxed/relaxed",
            "relaxed/simple",
            "simple/simple",
            "simple/relaxed",
        }
        signed_at, expires_at = number(item.get("t")), number(item.get("x"))
        valid = (
            unique
            and normal_d
            and selector
            and "from" in signed
            and lengths_valid
            and canonicalization_ok
            and set(item) >= {"v", "d", "s", "a", "h", "b", "bh"}
            and item["v"] == "1"
            and bool(item["b"])
            and bool(item["bh"])
            and (signed_at is None or expires_at is None or signed_at <= expires_at)
        )
        status = "not_evaluated"
        reason = "no_offline_key_context"
        if not valid:
            status, reason = "permerror", "malformed_or_duplicate_tags"
        elif algorithm != "rsa-sha256":
            status, reason = "unsupported", "algorithm_not_enabled"
        output.append(
            dict(
                index=field.index,
                position=position,
                domain=normal_d,
                selector=selector,
                algorithm=algorithm if re.fullmatch(r"[a-z0-9-]{1,32}", algorithm) else None,
                canonicalization=canonicalization if canonicalization_ok else None,
                signing_identity_domain=domain(item.get("i", "").rsplit("@", 1)[-1]),
                signed_headers=signed[:40],
                signed_at_epoch=signed_at,
                expires_at_epoch=expires_at,
                body_length=number(item.get("l")),
                time_semantics="signature_claim",
                limitations=list(UNSIGNED if "l" in item else UNSIGNED[1:]),
                status=status,
                reason=reason,
                source="untrusted_claim",
                trust="untrusted",
            )
        )
    return output


@dataclass(frozen=True)
class FixtureKeys:
    """Finite injected fixture TXT records. The application has no network resolver."""

    records: Mapping[bytes, bytes]
    failed: frozenset[bytes] = frozenset()
    reference: str = "offline_fixture_dns"


def verify_dkim(raw: bytes, header: Header, items: list[Secret], keys: FixtureKeys | None) -> None:
    if keys is None:
        return
    import dkim  # type: ignore[import-untyped]

    # Library diagnostics may contain the selector, DNS name or key record.
    verifier_log = logging.Logger("traceon.dkimpolicy", level=logging.CRITICAL + 1)
    budget = MAX_SIGNATURES
    now = time.time()
    for item in items:
        if item["status"] != "not_evaluated":
            continue
        if not header.complete or header.boundary != "crlf" or header.defects:
            item.update(reason="exact_complete_crlf_representation_required")
            continue
        item.update(
            verification_context=keys.reference,
            verified_at_epoch=now,
            verification_source="independently_verified",
        )
        if item["expires_at_epoch"] is not None and item["expires_at_epoch"] < now:
            item.update(status="permerror", reason="expired_signature")
            continue
        expected = f"{item['selector']}._domainkey.{item['domain']}.".encode("ascii")
        reason = "invalid_signature_or_key"
        resolved = False

        def dns(name: bytes, timeout: int = 0, *, expected: bytes = expected) -> bytes | None:
            nonlocal reason, budget, resolved
            if budget <= 0 or name.lower() != expected:
                reason = "dns_fixture_budget_or_scope"
                return None
            budget -= 1
            if expected in keys.failed:
                reason = "dns_fixture_temporary_error"
                return None
            answer = keys.records.get(expected)
            if not answer:
                reason = "key_missing"
                return None
            if len(answer) > 1400:
                reason = "key_policy_limit"
                return None
            try:
                tags = dkim.parse_tag_value(answer)
                if tags.get(b"p") == b"":
                    reason = "key_revoked"
                    return None
                if tags.get(b"k", b"rsa") != b"rsa":
                    reason = "key_algorithm_unsupported"
                    return None
                hashes = tags.get(b"h", b"sha256").split(b":")
                services = tags.get(b"s", b"*").split(b":")
                if b"sha256" not in hashes or not {b"*", b"email"}.intersection(services):
                    reason = "key_policy_restriction"
                    return None
                _, size, _, _ = dkim.evaluate_pk(name, answer)
                if size < 1024:
                    reason = "weak_key"
                    return None
            except Exception:
                reason = "malformed_key"
                return None
            resolved = True
            return answer

        try:
            verifier = dkim.DKIM(raw, minkey=1024, logger=verifier_log)
            valid = verifier.verify(idx=item["position"], dnsfunc=dns)
            key_size = getattr(verifier, "keysize", 0)
        except Exception:
            valid, key_size = False, 0
        if valid and resolved:
            item.update(
                status="pass",
                reason="fixture_key_and_signature_valid",
                key_bits=key_size,
                trust="verified_signature_scope",
            )
        elif reason == "dns_fixture_temporary_error":
            item.update(status="temperror", reason=reason)
        elif reason in {"dns_fixture_budget_or_scope", "key_missing"}:
            item.update(status="not_evaluated", reason=reason)
        else:
            item.update(status="fail" if resolved else "permerror", reason=reason)


@dataclass(frozen=True)
class DmarcPolicy:
    domain: str
    preference: str
    aspf: str = "r"
    adkim: str = "r"
    sp: str | None = None
    np: str | None = None
    psd: str | None = None


def dmarc(
    author: str | None,
    policy: DmarcPolicy | None,
    dkim_results: list[Secret],
    spf_domain: str | None = None,
) -> Secret:
    result: Secret = dict(
        profile="strict_exact_author_subset",
        reference="RFC9989",
        status="not_evaluated",
        source="derived_heuristic",
        reason="policy_unavailable",
    )
    if author is None:
        return dict(result, reason="single_valid_author_required")
    if policy is None:
        return result
    if (
        policy.preference not in {"none", "quarantine", "reject"}
        or policy.aspf not in {"r", "s"}
        or policy.adkim not in {"r", "s"}
        or any(
            p is not None and p not in {"none", "quarantine", "reject"}
            for p in (policy.sp, policy.np)
        )
    ):
        return dict(result, status="permerror", reason="invalid_policy")
    result.update(
        p=policy.preference, sp=policy.sp, np=policy.np, aspf=policy.aspf, adkim=policy.adkim
    )
    if policy.psd is not None or domain(policy.domain) != author:
        return dict(result, status="unsupported", reason="policy_tree_walk_unavailable")
    passing = {
        "dkim": [
            x["domain"]
            for x in dkim_results
            if x["status"] == "pass" and x.get("verification_source") == "independently_verified"
        ],
        "spf": [spf_domain] if spf_domain else [],
    }
    if any(author in values for values in passing.values()):
        return dict(result, status="pass", reason="exact_authenticated_alignment", passing=passing)
    if (passing["dkim"] and policy.adkim == "r") or (passing["spf"] and policy.aspf == "r"):
        return dict(
            result,
            status="unsupported",
            reason="relaxed_alignment_tree_walk_needed",
            passing=passing,
        )
    return dict(
        result,
        reason="no_aligned_passing_identifier"
        if any(passing.values())
        else "authenticated_identifiers_unavailable",
        passing=passing,
    )


def arc(fields: tuple[Field, ...]) -> Secret:
    names = {"arc-seal", "arc-message-signature", "arc-authentication-results"}
    groups: dict[int, dict[str, Secret]] = {}
    positions = []
    defects: set[str] = set()
    for field in fields:
        if field.name not in names:
            continue
        value = (
            field.value
            if field.name != "arc-authentication-results"
            else (field.value.partition(";")[0])
        )
        item, valid = tags(value)
        instance = number(item.get("i"))
        if not valid or instance is None or not 1 <= instance <= MAX_ARC_SETS:
            defects.add("invalid_or_capped_instance")
            continue
        positions.append(instance)
        group = groups.setdefault(instance, {})
        if field.name in group:
            defects.add("duplicate_component")
            continue
        group[field.name] = dict(
            index=field.index,
            domain=domain(item.get("d")),
            cv=item.get("cv") if item.get("cv") in {"none", "pass", "fail"} else None,
        )
    if positions != sorted(positions, reverse=True):
        defects.add("instance_order")
    if groups and set(groups) != set(range(1, max(groups) + 1)):
        defects.add("instance_gap")
    for instance, group in groups.items():
        if set(group) != names:
            defects.add("missing_component")
        cv = group.get("arc-seal", {}).get("cv")
        if cv not in ({"none"} if instance == 1 else {"pass", "fail"}):
            defects.add("invalid_cv_claim")
    return dict(
        status="not_evaluated",
        reason="arc_crypto_verifier_unavailable",
        profile="RFC8617_structure_only",
        trust="untrusted",
        source="untrusted_claim",
        structure="defective" if defects else "present" if groups else "missing",
        defects=sorted(defects),
        sets=[dict(instance=i, components=c) for i, c in sorted(groups.items())],
    )
