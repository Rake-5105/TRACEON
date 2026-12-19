"""Pure offline lexical contract and non-reversible grouping keys."""

import re
from dataclasses import astuple, fields
from ipaddress import ip_address
from urllib.parse import urlsplit

from app.features import MAX_URL, URLFeatures, parse_url
from research.grouping import Suffixes, key
from research.sources import RAW, verify

SCHEMA = "url-1.0"
ORDER = [f.name for f in fields(URLFeatures)] + [
    "path_length",
    "subdomain_depth",
    "delimiters",
    "unusual_port",
    "unicode",
]
BATCH_LIMIT = 256


def suffixes():
    path = RAW / "suffixes.dat"
    verify("suffixes.dat", path)
    return Suffixes(path)


def registered(host, psl):
    """Apply Phase 02 grouping but withhold site comparisons for bare public suffixes."""
    if "." not in host or host in psl.rules:
        return None
    if "*." + host.split(".", 1)[1] in psl.rules and "!" + host not in psl.rules:
        return None
    return psl.site(host)


def identity(value, host, parts):
    # Fold scheme/IDNA host and default ports only. Never decode path or query.
    default = 443 if parts.scheme == "https" else 80
    port = None if parts.port == default else parts.port
    user, sep, _ = parts.netloc.rpartition("@")
    tail = value[len(parts.scheme) + 3 + len(parts.netloc) :]
    return key(repr((parts.scheme, user if sep else None, host, port, tail)))


def lexical(value, psl):
    if not isinstance(value, str) or not value:
        raise ValueError("missing")
    if len(value) > MAX_URL:
        raise ValueError("oversize")
    if not value.lower().startswith(("http://", "https://")):
        raise ValueError("unsupported_or_relative")
    try:
        host, base = parse_url(value)
        parts = urlsplit(value)
        if (
            parts.netloc.endswith(":")
            or parts.port == 0
            or parts.netloc.count("@") > 1
            or parts.hostname.endswith("..")
            or any(c.isspace() or ord(c) == 127 for c in value)
            or (
                "[" in parts.netloc
                and not re.fullmatch(r"\[[^\]]+\](?::\d+)?", parts.netloc.rsplit("@", 1)[-1])
            )
        ):
            raise ValueError
        if base.ip_literal:
            if "%" in host:
                raise ValueError
            site = str(ip_address(host))
        else:
            if re.fullmatch(r"[0-9.]+", host) or ":" in host:
                raise ValueError
            host.encode("ascii").decode("idna")
            site = registered(host, psl)
    except (ValueError, UnicodeError):
        raise ValueError("invalid_url") from None
    if not site:
        raise ValueError("unregistrable")
    vector = astuple(base) + (
        len(parts.path),
        host.count(".") - site.count("."),
        sum(value.count(c) for c in "/?&=:#@-_."),
        parts.port is not None and parts.port not in (80, 443),
        not value.isascii(),
    )
    return vector, identity(value, host, parts), key(site)


def fingerprint(value):
    try:
        host, _ = parse_url(value)
        return identity(value, host, urlsplit(value))
    except (ValueError, UnicodeError):
        return key(value)
