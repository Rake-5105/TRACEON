"""Exact offline matching keys; no DNS or destination requests."""

import re
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from app.connectors.contract import Secret
from app.features import parse_url

Kind = Literal["url", "domain", "ip", "sha256"]
Classification = Literal["malicious", "benign", "suspicious", "unknown"]
VERSION = "ti-exact-1"
MAX_VALUE = 2048


@dataclass(frozen=True)
class Indicator:
    kind: Kind
    value: str
    original: str


def normalize(kind: Kind, value: str) -> Indicator:
    if (
        not 1 <= len(value) <= MAX_VALUE
        or any(c.isspace() or not c.isprintable() for c in value)
        or "\\" in value
    ):
        raise ValueError("invalid_indicator")
    if kind == "sha256":
        if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
            raise ValueError("invalid_sha256")
        return Indicator(kind, value.lower(), value)
    if kind == "ip":
        from app.infrastructure.provider import eligible

        ip = eligible(value)
        if ip is None:
            raise ValueError("nonpublic_ip")
        return Indicator(kind, str(ip), value)
    if kind == "domain":
        if any(c in value for c in "/:@[]?#%"):
            raise ValueError("invalid_domain")
        host, features = parse_url("https://" + value)
        if features.ip_literal or "." not in host or host.rsplit(".", 1)[-1].isdigit():
            raise ValueError("invalid_domain")
        return Indicator(kind, host, value)
    host, features = parse_url(value)
    parsed = urlsplit(value)
    if features.userinfo or "%" in (parsed.hostname or ""):
        raise ValueError("invalid_url")
    host = normalize("ip" if features.ip_literal else "domain", host).value
    authority = f"[{host}]" if ":" in host else host
    if parsed.port is not None and parsed.port != {"http": 80, "https": 443}[parsed.scheme]:
        authority += f":{parsed.port}"
    lookup = urlunsplit((parsed.scheme, authority, parsed.path or "/", parsed.query, ""))
    if len(lookup) > MAX_VALUE:
        raise ValueError("invalid_url")
    return Indicator(kind, lookup, value)


def observed(links: tuple[str, ...], scan: Secret | None) -> list[tuple[Indicator, str]]:
    found: list[tuple[Indicator, str]] = []
    seen: set[tuple[Kind, str]] = set()

    def add(kind: Kind, value: object, origin: str) -> Indicator | None:
        if not isinstance(value, str):
            return None
        try:
            indicator = normalize(kind, value)
        except (ValueError, UnicodeError):
            return None
        identity = (kind, indicator.value)
        if identity not in seen:
            found.append((indicator, origin))
            seen.add(identity)
        return indicator

    def add_host(host: str, origin: str) -> None:
        try:
            ip_address(host)
        except ValueError:
            add("domain", host, origin)
        else:
            add("ip", host, origin)

    for position, link in enumerate(links[:32], 1):
        origin = f"message-link:{position}"
        if indicator := add("url", link, origin):
            host = urlsplit(indicator.value).hostname
            if host is not None:
                add_host(host, origin)
    if scan and scan.get("status") in ("observed", "partial"):
        for part in scan["parts"]:
            add("sha256", part.get("sha256"), f"attachment:{part['part']}")
        for item in scan["urls"]:
            if item.get("status") == "normalized" and isinstance(item.get("host"), str):
                add_host(item["host"], f"attachment:{item['part']}:{item['method']}")
    return found
