import imaplib
import ipaddress
import re
import socket
import ssl
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Literal, cast

from .contract import Acquired, Identity, MessageRef, Secret, Unavailable

PORT = 993
META_LIMIT = 32768


@dataclass(frozen=True, slots=True)
class Profile:
    name: str
    host: str
    account: str
    mode: Literal["app_password", "oauth_access_token"]
    secret_file: Path


def verified_addresses(host: str) -> tuple[str, ...]:
    if not re.fullmatch(r"(?=.{3,253}$)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", host):
        raise Unavailable("imap_destination_denied", 403)
    addresses = tuple(
        dict.fromkeys(
            str(row[4][0])
            for row in socket.getaddrinfo(
                host,
                PORT,
                type=socket.SOCK_STREAM,
                proto=socket.IPPROTO_TCP,
            )
        )
    )
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_link_local
            or (isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None)
        ):
            raise Unavailable("imap_destination_denied", 403)
    if not addresses:
        raise Unavailable("imap_destination_denied", 403)
    return addresses


class ReadOnlyTLS(imaplib.IMAP4_SSL):
    def __init__(self, host: str, address: str, cap: int):
        self.address = address
        self.remaining = cap + META_LIMIT
        self.deadline = time.monotonic() + 25
        super().__init__(host, PORT, ssl_context=ssl.create_default_context(), timeout=6)

    def _create_socket(self, timeout: float | None) -> ssl.SSLSocket:
        sock = socket.create_connection((self.address, PORT), timeout=timeout)
        try:
            return cast(ssl.SSLContext, self.ssl_context).wrap_socket(
                sock, server_hostname=self.host
            )
        except BaseException:
            sock.close()
            raise

    def _check(self, size: int) -> None:
        if time.monotonic() > self.deadline:
            raise Unavailable("provider_unavailable", 503)
        if size > self.remaining:
            raise Unavailable("message_too_large", 413)

    def read(self, size: int) -> bytes:
        self._check(size)
        self.remaining -= size
        return super().read(size)

    def readline(self) -> bytes:
        self._check(1)
        line: bytes = self.file.readline(min(self.remaining, 16384) + 1)
        self._check(len(line))
        if len(line) > 16384:
            raise Unavailable("invalid_provider_response")
        self.remaining -= len(line)
        return line


def integer(value: bytes | None) -> int:
    if value is None or not re.fullmatch(rb"[0-9]{1,10}", value):
        raise Unavailable("invalid_provider_response")
    number = int(value)
    if not 1 <= number <= 4294967295:
        raise Unavailable("invalid_provider_response")
    return number


def received_at(meta: bytes) -> str | None:
    match = re.search(rb'INTERNALDATE "([^\"]{1,48})"', meta)
    if match:
        try:
            parsed = parsedate_to_datetime(match[1].decode("ascii"))
            return parsed.astimezone(UTC).isoformat() if parsed.tzinfo else None
        except (ValueError, UnicodeError, OverflowError):
            return None
    return None


def field(line: bytes, name: bytes) -> bytes | None:
    found = re.search(rb"\b" + name + rb" ([0-9]{1,10})(?=[ )]|$)", line)
    return found[1] if found else None


class Imap:
    provider: Literal["imap"] = "imap"
    auth_kind = "local_profile"

    def __init__(
        self,
        profiles: dict[str, Profile],
        factory: Callable[[str, str, int], imaplib.IMAP4_SSL] = ReadOnlyTLS,
        resolve: Callable[[str], tuple[str, ...]] = verified_addresses,
    ):
        self.profiles, self.factory, self.resolve = profiles, factory, resolve

    def begin(self, state: str) -> tuple[str, Secret]:
        raise Unavailable("oauth_not_supported", 400)

    def complete(self, flow: Secret, params: dict[str, str]) -> tuple[Identity, Secret]:
        raise Unavailable("oauth_not_supported", 400)

    def renew(self, secret: Secret) -> Secret:
        raise Unavailable("reauthorization_required", 409)

    def connect(self, name: str) -> tuple[Identity, Secret]:
        profile = self.profiles.get(name)
        if profile is None:
            raise Unavailable("imap_profile_unavailable", 404)
        with self.open(name, META_LIMIT):
            return Identity(profile.host.lower() + "|" + profile.account), {"profile": name}

    @contextmanager
    def open(self, name: str, cap: int) -> Iterator[tuple[imaplib.IMAP4_SSL, int, int]]:
        profile = self.profiles.get(name)
        if profile is None:
            raise Unavailable("imap_profile_unavailable", 404)
        client = None
        try:
            with profile.secret_file.open("rb") as file:
                secret = file.read(4097).rstrip(b"\r\n")
            if not re.fullmatch(rb"[\x20-\x7e]{1,4096}", secret):
                raise Unavailable("imap_profile_unavailable", 403)
            address = self.resolve(profile.host)[0]
            client = self.factory(profile.host, address, cap)
            try:
                if profile.mode == "oauth_access_token":
                    payload = b"user=" + profile.account.encode("ascii") + b"\x01auth=Bearer "
                    client.authenticate(
                        "XOAUTH2",
                        lambda challenge: payload + secret + b"\x01\x01" if not challenge else b"",
                    )
                else:
                    client.login(profile.account, secret.decode("ascii"))
            except imaplib.IMAP4.error:
                raise Unavailable("reauthorization_required", 409) from None
            status, _ = client.select("INBOX", readonly=True)
            if status != "OK":
                raise Unavailable("mailbox_unavailable", 403)
            _, validity = client.response("UIDVALIDITY")
            _, upcoming = client.response("UIDNEXT")
            yield client, integer(validity[0]), integer(upcoming[0])
        except (OSError, imaplib.IMAP4.error, UnicodeError, IndexError):
            raise Unavailable("provider_unavailable", 503) from None
        finally:
            if client is not None:
                try:
                    client.logout()
                except (OSError, imaplib.IMAP4.error, Unavailable):
                    with suppress(OSError):
                        client.shutdown()

    def inbox(self, secret: Secret, limit: int) -> list[MessageRef]:
        with self.open(secret["profile"], META_LIMIT) as (client, validity, uidnext):
            if uidnext == 1:
                return []
            status, rows = client.uid("SEARCH", "UID", f"{max(1, uidnext - 1000)}:{uidnext - 1}")
            if status != "OK" or not rows or not isinstance(rows[0], bytes):
                raise Unavailable("invalid_provider_response")
            parsed = sorted(
                {
                    integer(item)
                    for item in rows[0].split()
                    if max(1, uidnext - 1000) <= integer(item) < uidnext
                },
                reverse=True,
            )[:limit]
            results = []
            for uid in parsed:
                meta = self.metadata(client, uid)
                received = received_at(meta)
                flags = imaplib.ParseFlags(meta)
                key = f"{validity}:{uid}"
                results.append(MessageRef(key, received, b"\\Seen" not in flags))
            return results

    @staticmethod
    def metadata(client: imaplib.IMAP4_SSL, uid: int) -> bytes:
        status, values = client.uid("FETCH", str(uid), "(UID FLAGS INTERNALDATE RFC822.SIZE)")
        lines = [
            line
            for line in values
            if isinstance(line, bytes) and field(line, b"UID") == str(uid).encode()
        ]
        if status != "OK" or len(lines) != 1:
            raise Unavailable("message_unavailable", 404)
        return lines[0]

    def fetch(self, secret: Secret, reference: MessageRef, cap: int) -> Acquired:
        parts = reference.key.encode("ascii").split(b":")
        if len(parts) != 2:
            raise Unavailable("selection_expired", 409)
        validity, uid = (integer(piece) for piece in parts)
        with self.open(secret["profile"], cap) as (client, active, _):
            if validity != active:
                raise Unavailable("selection_expired", 409)
            meta = self.metadata(client, uid)
            size = integer(field(meta, b"RFC822.SIZE"))
            if size > cap:
                raise Unavailable("message_too_large", 413)
            status, values = client.uid("FETCH", str(uid), "(UID BODY.PEEK[])")
            chunks = [part for part in values if isinstance(part, tuple)]
            if status != "OK" or len(chunks) != 1:
                raise Unavailable("invalid_provider_response")
            header, message = chunks[0]
            combined = b" ".join([header, *(x for x in values if isinstance(x, bytes))])
            if (
                field(combined, b"UID") != str(uid).encode()
                or not re.search(rb"\bBODY\[\] \{[0-9]+\}$", header)
                or not isinstance(message, bytes)
                or len(message) != size
                or len(message) > cap
            ):
                raise Unavailable("invalid_provider_response")
            return Acquired(message, received_at(meta) or reference.received, "imap_body_peek")
