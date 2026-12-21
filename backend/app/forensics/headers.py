"""Loss-aware extraction of exact acquired top-level header bytes."""

import hashlib
import re
from dataclasses import dataclass
from datetime import UTC
from email import policy
from email.headerregistry import AddressHeader
from email.utils import parsedate_to_datetime
from typing import cast

from app.connectors.contract import Secret

MAX_MIME = 1024 * 1024
MAX_HEADER = 64 * 1024
MAX_FIELDS = 160
MAX_LINE = 4096
MAX_VALUE = 8192
BOUNDARY = re.compile(rb"(?:\A|\n)\r?\n")
NAME = re.compile(rb"[!-9;-~]{1,64}")
FOLD = re.compile(rb"\r?\n[ \t]+")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


@dataclass(frozen=True)
class Field:
    index: int
    name: str
    raw: bytes

    @property
    def value(self) -> str:
        return FOLD.sub(b" ", self.raw.partition(b":")[2]).strip().decode("utf-8", "replace")


@dataclass(frozen=True)
class Header:
    raw: bytes | None
    fields: tuple[Field, ...]
    defects: tuple[str, ...]
    boundary: str | None

    @property
    def digest(self) -> str | None:
        return hashlib.sha256(self.raw).hexdigest() if self.raw is not None else None

    @property
    def complete(self) -> bool:
        return self.raw is not None and not {
            "header_limit",
            "line_limit",
            "field_value_limit",
            "message_limit",
        }.intersection(self.defects)


def extract(raw: bytes) -> Header:
    if not raw:
        return Header(None, (), ("empty_message",), None)
    if len(raw) > MAX_MIME:
        return Header(None, (), ("message_limit",), None)
    sample = raw[: MAX_HEADER + 4]
    boundary = BOUNDARY.search(sample)
    if boundary is None:
        status = "header_limit" if len(raw) > MAX_HEADER else "missing_header_body_boundary"
        return Header(None, (), (status,), None)
    delimiter = boundary.group()
    # Retain the last field's own line ending. Exclude the empty separator line.
    offset = boundary.end() - (2 if delimiter.endswith(b"\r\n") else 1)
    if offset > MAX_HEADER:
        return Header(None, (), ("header_limit",), None)
    exact = raw[:offset]
    mode = "crlf" if delimiter.endswith(b"\r\n") else "lf"
    defects: set[str] = set()
    fields: list[list[bytes]] = []
    lines = exact.split(b"\n")[:-1]
    if any(line.endswith(b"\r") != (mode == "crlf") for line in lines):
        defects.add("mixed_line_endings")
    for line in lines:
        clean = line.removesuffix(b"\r")
        if len(clean) > MAX_LINE:
            defects.add("line_limit")
            break
        if any(byte < 32 and byte != 9 or byte == 127 for byte in clean):
            defects.add("invalid_header_control")
        if fields and clean.startswith((b" ", b"\t")):
            fields[-1].append(line + b"\n")
        else:
            if len(fields) == MAX_FIELDS:
                defects.add("header_limit")
                break
            if clean.startswith((b" ", b"\t")):
                defects.add("orphan_fold")
            fields.append([line + b"\n"])
    indexed = []
    for index, lines in enumerate(fields, 1):
        name, sep, _ = lines[0].partition(b":")
        valid = bool(sep and NAME.fullmatch(name))
        if not valid:
            defects.add("malformed_field")
        original = b"".join(lines)
        if len(original) > MAX_VALUE:
            defects.add("field_value_limit")
            continue
        indexed.append(Field(index, name.decode("ascii").lower() if valid else "", original))
    if not indexed:
        defects.add("no_header_fields")
    return Header(exact, tuple(indexed), tuple(sorted(defects)), mode)


def domain(value: str | None) -> str | None:
    if not value or len(value) > 253:
        return None
    try:
        normalized = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(normalized) <= 253 and all(DNS_LABEL.fullmatch(x) for x in normalized.split(".")):
        return normalized
    return None


def date(value: str) -> dict[str, str] | None:
    try:
        stamp = parsedate_to_datetime(value)
        if stamp.utcoffset() is None:
            return None
        return {
            "utc": stamp.astimezone(UTC).isoformat(),
            "offset": stamp.strftime("%z"),
            "semantics": "header_claim",
        }
    except (ValueError, OverflowError, TypeError, IndexError):
        return None


def identity(fields: tuple[Field, ...], *, complete: bool) -> tuple[Secret, str | None]:
    indexed: dict[str, list[Secret]] = {
        name: []
        for name in (
            "from",
            "sender",
            "reply-to",
            "return-path",
            "date",
            "message-id",
            "in-reply-to",
            "references",
        )
    }
    for field in fields:
        entries = indexed.get(field.name)
        if entries is None:
            continue
        value = field.value
        entry: Secret = {"index": field.index, "source": "untrusted_claim"}
        if field.name == "date":
            when = date(value)
            entry.update(status="valid" if when else "malformed", time=when)
        elif field.name in {"message-id", "in-reply-to", "references"}:
            ids = re.findall(r"<[^<>\s]{1,250}>", value)
            entry.update(status="present" if ids else "malformed", count=len(ids))
        elif field.name == "return-path" and value == "<>":
            entry.update(status="null_reverse_path", domains=[], count=0)
        else:
            # Decode RFC 2047/address syntax via the standard library. Persist domains only.
            name = "To" if field.name == "return-path" else field.name
            try:
                parsed = cast(AddressHeader, policy.default.header_factory(name, value))
                addresses = parsed.addresses
                domains = [domain(item.domain) for item in addresses]
                bad = any(
                    type(err).__name__ != "NonASCIILocalPartDefect"
                    for err in getattr(parsed, "defects", ())
                )
                valid = (
                    bool(domains)
                    and all(domains)
                    and not bad
                    and all(item.username for item in addresses)
                )
                if field.name in {"sender", "return-path"}:
                    valid = valid and len(domains) == 1
                entry.update(
                    status="valid" if valid else "malformed",
                    domains=[item for item in domains if item][:16],
                    count=len(addresses),
                )
            except (ValueError, TypeError, IndexError, RecursionError):
                entry.update(status="malformed", domains=[], count=0)
        entries.append(entry)
    author = indexed["from"]
    state = (
        "incomplete"
        if not complete
        else (
            "missing"
            if not author
            else "ambiguous"
            if len(author) != 1 or author[0]["count"] > 1
            else author[0]["status"]
        )
    )
    author_domain = author[0]["domains"][0] if state == "valid" else None
    singleton = {
        "from",
        "sender",
        "reply-to",
        "return-path",
        "date",
        "message-id",
        "in-reply-to",
        "references",
    }
    return {
        "author_status": state,
        "author_domain": author_domain,
        "fields": indexed,
        "duplicate_singletons": sorted(k for k in singleton if len(indexed[k]) > 1),
    }, author_domain
