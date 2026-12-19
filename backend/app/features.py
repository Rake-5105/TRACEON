"""Versioned, deterministic primitives shared by offline and future inference callers."""

import math
import re
import unicodedata
from dataclasses import asdict, dataclass
from email import policy
from email.message import MIMEPart
from email.parser import BytesParser
from html.parser import HTMLParser
from ipaddress import ip_address
from urllib.parse import urlsplit

VERSION = "1.0.0"
MAX_TEXT = 128_000
MAX_URL = 8192
LINK = re.compile(r"https?://[^\s<>\"']+", re.I)
ADDRESS = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+")
SPACE = re.compile(r"\s+")
INVISIBLE = str.maketrans("", "", "\u200b\u200c\u200d\ufeff\u0000")
PLACEHOLDER = re.compile(
    r"\[(?:pgp|emoji|symbol|name|username|initials|email_address|"
    r"phone_number|address|organization|url|ip_address|file_path|file_name|"
    r"file|date|time|financial_info|product|reference_number)\]"
)


@dataclass(frozen=True, slots=True)
class Message:
    subject: str | None
    body: str
    links: tuple[str, ...] | None = None
    received_count: int | None = None
    has_reply_to: bool | None = None
    has_auth_results: bool | None = None


@dataclass(frozen=True, slots=True)
class Content:
    text: str
    words: int
    subject_length: int | None
    link_count: int | None
    received_count: int | None
    has_reply_to: bool | None
    has_auth_results: bool | None


@dataclass(frozen=True, slots=True)
class URLFeatures:
    length: int
    host_length: int
    dots: int
    digits: int
    escapes: int
    path_depth: int
    query_fields: int
    https: bool
    userinfo: bool
    ip_literal: bool
    punycode: bool


def standardize(
    features: Content | URLFeatures,
    moments: dict[str, dict[str, float]],
    version: str,
) -> dict[str, object]:
    """Use frozen training statistics without imputing unobserved fields."""
    if version != VERSION:
        raise ValueError("incompatible_schema")
    result = asdict(features)
    for name, moment in moments.items():
        value = result[name]
        mean, scale = moment["mean"], moment["scale"]
        if not math.isfinite(mean) or not math.isfinite(scale) or scale <= 0:
            raise ValueError("invalid_moments")
        if value is not None:
            if type(value) not in (int, float):
                raise ValueError("non_numeric_field")
            result[name] = (value - mean) / scale
    return result


def parse_url(value: str) -> tuple[str, URLFeatures]:
    """Return the canonical host for grouping separately from lexical inputs."""
    if not 1 <= len(value) <= MAX_URL or "\\" in value or any(ord(c) <= 32 for c in value):
        raise ValueError("invalid_url")
    try:
        u = urlsplit(value)
        if u.scheme not in {"http", "https"} or not u.hostname:
            raise ValueError
        _ = u.port
        host = u.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        try:
            host = ip_address(host).compressed
            literal = True
        except ValueError:
            literal = False
            if len(host) > 253 or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                for part in host.split(".")
            ):
                raise ValueError from None
    except (ValueError, UnicodeError):
        raise ValueError("invalid_url") from None
    return host, URLFeatures(
        len(value),
        len(host),
        host.count("."),
        sum(c.isdigit() for c in value),
        value.count("%"),
        sum(bool(s) for s in u.path.split("/")),
        len(u.query.split("&")) if u.query else 0,
        u.scheme == "https",
        u.username is not None,
        literal,
        any(s.startswith("xn--") for s in host.split(".")),
    )


def normalize(text: str) -> str:
    if len(text) > MAX_TEXT:
        raise ValueError("oversize")
    text = unicodedata.normalize("NFKC", text).translate(INVISIBLE).casefold()
    text = LINK.sub(" [url] ", text)
    if "@" in text:
        text = ADDRESS.sub(" [email_address] ", text)
    text = PLACEHOLDER.sub(" [redacted] ", text)
    return SPACE.sub(" ", text).strip()


def extract(message: Message) -> Content:
    """Never accept labels, source fields, upstream features or split membership."""
    subject = normalize(message.subject) if message.subject is not None else None
    body = normalize(message.body)
    text = f"{subject or ''} {body}".strip()
    if not any(c.isalnum() for c in text.replace("[redacted]", "")):
        raise ValueError("empty")
    return Content(
        text,
        len(text.split()),
        len(subject) if subject is not None else None,
        len(message.links) if message.links is not None else None,
        message.received_count,
        message.has_reply_to,
        message.has_auth_results,
    )


class _Visible(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hidden = 0
        self.text: list[str] = []
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style", "head"):
            self.hidden += 1
        if tag == "a" and not self.hidden:
            href = dict(attrs).get("href")
            if href and LINK.fullmatch(href):
                self.hrefs.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style", "head"):
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, data: str) -> None:
        if not self.hidden:
            self.text.append(data)


def parse_message(raw: bytes) -> Message:
    """Read a bounded RFC message. Ignore attachments, embedded mail and active HTML."""
    if len(raw) > 1_048_576 or raw.count(b"\n") > 20_000:
        raise ValueError("oversize")
    try:
        mail = BytesParser(policy=policy.default).parsebytes(raw)
        parts = 0
        stack: list[tuple[MIMEPart, int]] = [(mail, 0)]
        while stack:
            part, depth = stack.pop()
            parts += 1
            if parts > 100 or depth > 10:
                raise ValueError("mime_limit")
            if part.defects:
                raise ValueError("invalid_mime")
            if part.is_multipart():
                stack.extend((child, depth + 1) for child in part.iter_parts())
        chosen = mail.get_body(preferencelist=("plain", "html"))
        if chosen is None or chosen.get_filename() is not None:
            raise ValueError("missing_body")
        payload = chosen.get_content()
        if not isinstance(payload, str) or chosen.defects or len(payload) > MAX_TEXT:
            raise ValueError("invalid_body")
        links: list[str] = []
        if chosen.get_content_type() == "text/html":
            parser = _Visible()
            parser.feed(payload)
            parser.close()
            links.extend(parser.hrefs)
            payload = " ".join(parser.text)
        links.extend(LINK.findall(payload))
        if len(links) > 256 or any(len(link) > MAX_URL for link in links):
            raise ValueError("url_limit")
        return Message(
            str(mail["Subject"]) if "Subject" in mail else None,
            payload,
            tuple(links),
            len(mail.get_all("Received", [])),
            "Reply-To" in mail,
            "Authentication-Results" in mail,
        )
    except (LookupError, RecursionError, UnicodeError, AssertionError, ValueError):
        raise ValueError("invalid_message") from None
