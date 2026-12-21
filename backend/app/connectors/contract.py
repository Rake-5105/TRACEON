import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

Provider = Literal["gmail", "graph", "imap"]
ConnectionStatus = Literal["connected", "disconnected", "reauthorization_required"]
Secret = dict[str, Any]


class Unavailable(Exception):
    def __init__(self, code: str, status: int = 502, retry: int | None = None):
        super().__init__(code)
        self.code = code
        self.status = status
        self.retry = retry


@dataclass(frozen=True, slots=True)
class Identity:
    account: str
    tenant: str = ""


@dataclass(frozen=True, slots=True)
class ConnectionState:
    id: str
    provider: Provider
    status: ConnectionStatus
    label: str | None = None
    consented_at: float | None = None


@dataclass(frozen=True, slots=True)
class MessageRef:
    key: str
    received: str | None = None
    unread: bool | None = None
    not_before: float | None = None
    inbox_only: bool = False


@dataclass(frozen=True, slots=True)
class Acquired:
    mime: bytes
    received: str | None
    representation: str


class Adapter(Protocol):
    @property
    def provider(self) -> Provider: ...

    auth_kind: str

    def begin(self, state: str) -> tuple[str, Secret]: ...
    def complete(self, flow: Secret, params: dict[str, str]) -> tuple[Identity, Secret]: ...
    def renew(self, secret: Secret) -> Secret: ...
    def inbox(self, secret: Secret, limit: int) -> list[MessageRef]: ...
    def fetch(self, secret: Secret, reference: MessageRef, cap: int) -> Acquired: ...


def iso(value: object) -> str | None:
    if not isinstance(value, str) or not 10 <= len(value) <= 40:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.astimezone(UTC).isoformat() if parsed.tzinfo else None
    except (ValueError, OverflowError):
        return None


def epoch_ms(value: object) -> str | None:
    try:
        if not isinstance(value, (str, int)):
            return None
        return datetime.fromtimestamp(int(value) / 1000, UTC).isoformat()
    except (ValueError, OverflowError, OSError):
        return None


def valid_token(token: object) -> str:
    if not isinstance(token, str) or not 1 <= len(token) <= 20000 or not token.isascii():
        raise Unavailable("reauthorization_required", 409)
    if any(ord(x) <= 32 or ord(x) == 127 for x in token):
        raise Unavailable("reauthorization_required", 409)
    return token


def expires(seconds: object) -> float:
    if not isinstance(seconds, (int, str)):
        raise Unavailable("invalid_provider_response")
    try:
        return time.time() + min(max(int(seconds), 1), 86400)
    except ValueError:
        raise Unavailable("invalid_provider_response") from None
