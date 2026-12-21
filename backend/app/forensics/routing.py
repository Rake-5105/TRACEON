"""Observed header order and conservative Phase 10 IP eligibility."""

import re
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import TYPE_CHECKING

from app.connectors.contract import Secret

from .headers import Field, date, domain

if TYPE_CHECKING:
    from .authentication import ReceiverEvidence

IP = IPv4Address | IPv6Address
MAX_HOPS = 24
PART = re.compile(r"(?i)(?:^|\s)(from|by|with|id|for)(?=\s)")
BRACKET = re.compile(r"\[([^\[\]]{1,80})\]")
RANGES = tuple(
    (ip_network(prefix), label)
    for prefix, label in (
        ("192.0.2.0/24", "documentation"),
        ("198.51.100.0/24", "documentation"),
        ("203.0.113.0/24", "documentation"),
        ("2001:db8::/32", "documentation"),
        ("3fff::/20", "documentation"),
        ("100.64.0.0/10", "shared"),
        ("10.0.0.0/8", "private"),
        ("172.16.0.0/12", "private"),
        ("192.168.0.0/16", "private"),
        ("fc00::/7", "private"),
        ("192.0.0.0/24", "special_use"),
        ("192.88.99.0/24", "special_use"),
        ("198.18.0.0/15", "special_use"),
        ("0.0.0.0/8", "special_use"),
        ("64:ff9b::/96", "special_use"),
        ("64:ff9b:1::/48", "special_use"),
        ("100::/64", "special_use"),
        ("100:0:0:1::/64", "special_use"),
        ("2001::/23", "special_use"),
        ("2002::/16", "special_use"),
        ("fec0::/10", "special_use"),
        ("5f00::/16", "special_use"),
    )
)


def address(raw: str) -> IP | None:
    value = raw.strip()
    if value.startswith("[") != value.endswith("]"):
        return None
    if value.startswith("["):
        value = value[1:-1]
    ipv6_literal = value.lower().startswith("ipv6:")
    if ipv6_literal:
        value = value[5:]
    if "%" in value or len(value) > 45:
        return None
    try:
        item = ip_address(value)
        if isinstance(item, IPv6Address):
            return item.ipv4_mapped or item
        return None if ipv6_literal else item
    except ValueError:
        return None


def classification(ip: IP) -> str:
    for attr in ("unspecified", "loopback", "link_local", "multicast"):
        if getattr(ip, f"is_{attr}"):
            return attr
    for network, label in RANGES:
        if ip in network:
            return label
    if ip.is_reserved:
        return "reserved"
    if not ip.is_global:
        return "other_non_global"
    return "public"


def peer(value: str) -> tuple[str | None, IP | None, bool]:
    # Parse peer literals from the from clause only; a queue id may look like an address.
    first = value.split(maxsplit=1)[0] if value.split() else ""
    host = None if first.startswith("[") else domain(first)
    bracketed = BRACKET.findall(value)
    ips = {ip for literal in bracketed if (ip := address(literal)) is not None}
    direct = address(first)
    if direct:
        ips.add(direct)
        host = None
    malformed = (bool(bracketed) and not ips) or ("[" in value and not bracketed) or len(ips) > 1
    return host, next(iter(ips)) if len(ips) == 1 else None, malformed


def trace_parts(value: str) -> dict[str, str]:
    # Keep tokens inside a comment from acting as Received clause delimiters.
    masked = []
    depth = 0
    quoted = False
    escaped = False
    for char in value:
        if escaped:
            escaped = False
            masked.append("_")
        elif char == "\\" and (depth or quoted):
            escaped = True
            masked.append("_")
        elif char == '"' and not depth:
            quoted = not quoted
            masked.append("_")
        elif char == "(" and not quoted:
            depth += 1
            masked.append("_")
        elif char == ")" and depth:
            depth -= 1
            masked.append("_")
        else:
            masked.append("_" if depth or quoted else char)
    spans = list(PART.finditer("".join(masked)))
    found: dict[str, str] = {}
    for i, match in enumerate(spans):
        end = spans[i + 1].start() if i + 1 < len(spans) else len(value)
        found.setdefault(match[1].lower(), value[match.end() : end].strip())
    return found


def indicator(ip: IP, index: int, role: str, trusted: bool, timestamp: str | None) -> Secret:
    category = classification(ip)
    return dict(
        schema="ip-indicator-v1",
        address=str(ip),
        family=ip.version,
        field_index=index,
        role=role,
        classification=category,
        trust="verified_boundary" if trusted else "untrusted",
        source="receiver_reported" if trusted else "untrusted_claim",
        observed_at=timestamp if trusted else None,
        eligible=trusted and category == "public" and role == "observed_ingress_peer",
        exclusion_reason=category
        if category != "public"
        else (None if trusted and role == "observed_ingress_peer" else "unverified_origin"),
    )


def route(fields: tuple[Field, ...], receiver: "ReceiverEvidence | None") -> Secret:
    hops: list[Secret] = []
    indicators: list[Secret] = []
    timestamps: set[str] = set()
    previous: datetime | None = None
    received = [field for field in fields if field.name == "received"]
    for field in received[:MAX_HOPS]:
        trace, sep, date_value = field.value.rpartition(";")
        tokens = trace_parts(trace if sep else field.value)
        host, ip, malformed = peer(tokens.get("from", ""))
        via = tokens.get("with", "").split()
        transport = via[0] if via and re.fullmatch(r"[A-Za-z0-9-]{1,24}", via[0]) else None
        when = date(date_value) if sep else None
        warnings = ["ambiguous_or_malformed_peer"] if malformed else []
        if when:
            timestamp = when["utc"]
            observed = datetime.fromisoformat(timestamp)
            if timestamp in timestamps:
                warnings.append("duplicate_claimed_timestamp")
            if previous is not None and observed > previous:
                warnings.append("claimed_timestamp_order_or_clock_skew")
            timestamps.add(timestamp)
            previous = observed
        else:
            warnings.append("missing_or_invalid_claimed_timestamp")
        by = tokens.get("by", "").split()
        trusted = bool(
            receiver
            and ip
            and not malformed
            and field.index == receiver.ingress_index
            and receiver.ingress_ip
            and address(receiver.ingress_ip) == ip
        )
        hops.append(
            dict(
                index=field.index,
                order=len(hops) + 1,
                claimed_from=host,
                claimed_by=domain(by[0]) if by else None,
                transport=transport,
                has_queue_id="id" in tokens,
                has_recipient_clause="for" in tokens,
                peer=str(ip) if ip else None,
                time=when,
                warnings=warnings,
                trust="verified_boundary" if trusted else "untrusted",
            )
        )
        if ip:
            indicators.append(
                indicator(
                    ip,
                    field.index,
                    "observed_ingress_peer" if trusted else "relay",
                    trusted,
                    receiver.observed_at if receiver and trusted else None,
                )
            )
    for field in (f for f in fields if f.name == "x-originating-ip"):
        if len(indicators) >= MAX_HOPS * 2:
            break
        ip = address(field.value)
        if ip:
            indicators.append(indicator(ip, field.index, "claimed_client", False, None))
    return {
        "order": "top_to_bottom_newest_claimed_first",
        "hops": hops,
        "hop_limit_reached": len(received) > MAX_HOPS,
        "indicators": indicators,
        "boundary": receiver.context_ref if receiver else None,
        "origin_status": "observed_ingress"
        if any(i["eligible"] for i in indicators)
        else "unknown",
    }
