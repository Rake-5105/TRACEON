import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from .contract import Adapter, Secret, Unavailable
from .gmail import Gmail
from .graph import Graph
from .imap import Imap, Profile
from .permissions import Role

CALLBACK = "/api/v1/mailboxes/oauth"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OAuth(Strict):
    client_id: str = Field(min_length=8, max_length=256)
    client_secret: SecretStr


class Microsoft(OAuth):
    tenant: str

    @field_validator("tenant")
    @classmethod
    def known_tenant(cls, value: str) -> str:
        if value != "consumers" and not re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value
        ):
            raise ValueError("Use a single tenant UUID or consumers")
        return value


class ImapFile(Strict):
    hostname: str
    owner: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    account: str = Field(pattern=r"^[a-zA-Z0-9.!_+@%=-]{1,254}$")
    secret_file: str
    mode: Literal["oauth_access_token", "app_password"]


class GmailNotifications(Strict):
    topic: str = Field(
        pattern=r"^projects/[a-z][a-z0-9-]{4,29}/topics/[A-Za-z][A-Za-z0-9_.-]{2,127}$"
    )
    subscription: str = Field(
        pattern=r"^projects/[a-z][a-z0-9-]{4,29}/subscriptions/[A-Za-z][A-Za-z0-9_.-]{2,127}$"
    )
    service_account_file: str

    @model_validator(mode="after")
    def same_project(self) -> "GmailNotifications":
        if self.topic.split("/")[1] != self.subscription.split("/")[1]:
            raise ValueError("Use one approved Pub/Sub project")
        return self


class GraphNotifications(Strict):
    url: str = Field(max_length=512)

    @field_validator("url")
    @classmethod
    def trusted_https(cls, url: str) -> str:
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", parts.hostname)
            or parts.hostname.endswith(".localhost")
            or parts.netloc != parts.hostname
            or parts.path != "/api/v1/provider-notifications/graph"
            or parts.query
            or parts.fragment
        ):
            raise ValueError("Set the approved HTTPS Graph notification endpoint")
        return url


class PrivateSettings(Strict):
    origin: str = "http://localhost:5174"
    callback_origin: str = "http://localhost:8001"
    owners: dict[str, SecretStr]
    owner_roles: dict[str, Role] = Field(default_factory=dict)
    gmail: OAuth | None = None
    graph: Microsoft | None = None
    gmail_notifications: GmailNotifications | None = None
    graph_notifications: GraphNotifications | None = None
    imap: dict[str, ImapFile] = Field(default_factory=dict)
    max_mime: int = Field(default=1048576, ge=1024, le=1048576)
    research_enabled: bool = False
    max_active_monitors: int = Field(default=5, ge=2, le=5)
    owner_session_minutes: int = Field(default=120, ge=30, le=240)
    stream_limit: int = Field(default=16, ge=1, le=64)
    login_attempts_per_minute: int = Field(default=10, ge=1, le=60)
    graph_notification_requests_per_minute: int = Field(default=120, ge=10, le=600)

    @property
    def owner_session_seconds(self) -> int:
        return self.owner_session_minutes * 60

    @field_validator("origin", "callback_origin")
    @classmethod
    def local_origin(cls, value: str) -> str:
        u = urlsplit(value)
        if (
            u.scheme not in ("http", "https")
            or u.hostname not in ("localhost", "127.0.0.1")
            or not u.port
            or u.username
            or u.password
            or u.query
            or u.fragment
            or u.path
            or u.netloc != f"{u.hostname}:{u.port}"
        ):
            raise ValueError("Expected a trusted loopback origin")
        return value

    @field_validator("owners")
    @classmethod
    def local_owners(cls, owners: dict[str, SecretStr]) -> dict[str, SecretStr]:
        if not 1 <= len(owners) <= 8 or any(
            re.fullmatch(r"[a-z][a-z0-9_-]{2,63}", name) is None
            or not value.get_secret_value().startswith("$argon2id$")
            for name, value in owners.items()
        ):
            raise ValueError("Expected locally provisioned Argon2id identities")
        return owners

    @model_validator(mode="after")
    def same_browser_site(self) -> "PrivateSettings":
        if self.owner_roles.keys() - self.owners.keys():
            raise ValueError("Role entries must refer to locally provisioned owners")
        if (self.gmail_notifications and self.gmail is None) or (
            self.graph_notifications and self.graph is None
        ):
            raise ValueError("Configure the corresponding OAuth provider first")
        browser = urlsplit(self.origin)
        callback = urlsplit(self.callback_origin)
        if browser.hostname != callback.hostname or browser.scheme != callback.scheme:
            raise ValueError("Browser and callback must share the same loopback site")
        return self


def digest(value: str | bytes) -> str:
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


class Vault:
    def __init__(self, key: bytes):
        self.fernet = Fernet(key)
        self._index_key = hmac.digest(key, b"traceon-intelligence-index-v1", "sha256")

    def intelligence_key(self, kind: str, value: str) -> str:
        return hmac.digest(self._index_key, f"{kind}\0{value}".encode(), "sha256").hex()

    def seal(self, purpose: str, binding: str, data: Secret) -> bytes:
        return self.fernet.encrypt(
            json.dumps([purpose, binding, data], allow_nan=False, separators=(",", ":")).encode()
        )

    def open(self, purpose: str, binding: str, content: bytes) -> Secret:
        try:
            tag, scope, data = json.loads(self.fernet.decrypt(content))
            if tag != purpose or scope != binding or not isinstance(data, dict):
                raise ValueError
            return data
        except (InvalidToken, TypeError, ValueError):
            raise Unavailable("protected_state_unavailable", 503) from None


def plainfile(root: Path, filename: str) -> Path:
    require_name = re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,79}", filename)
    path = root / filename
    if (
        require_name is None
        or not path.is_file()
        or path.is_symlink()
        or path.resolve().parent != root
        or path.stat().st_size > 131072
    ):
        raise ValueError("Unusable local secret file")
    return path


def read_private(
    location: Path, project: Path
) -> tuple[PrivateSettings, Vault, dict[str, Adapter]]:
    if location.is_symlink() or location.is_junction():
        raise ValueError("Expected unlinked private directory")
    root = location.resolve(strict=True)
    if root == project or project in root.parents or project == root.parent:
        raise ValueError("Private configuration must be outside the repository")
    config = PrivateSettings.model_validate_json(plainfile(root, "connectors.json").read_bytes())
    vault = Vault(plainfile(root, "vault.key").read_bytes().strip())
    adapters: dict[str, Adapter] = {}
    if config.gmail:
        adapters["gmail"] = Gmail(
            config.gmail.client_id,
            config.gmail.client_secret.get_secret_value(),
            config.callback_origin + CALLBACK + "/gmail/callback",
        )
    if config.graph:
        adapters["graph"] = Graph(
            config.graph.client_id,
            config.graph.client_secret.get_secret_value(),
            config.callback_origin + CALLBACK + "/graph/callback",
            config.graph.tenant,
        )
    if config.imap:
        profiles = {
            name: Profile(
                name, p.hostname.lower(), p.account, p.mode, plainfile(root, p.secret_file)
            )
            for name, p in config.imap.items()
        }
        if any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name) for name in profiles) or any(
            p.owner not in config.owners for p in config.imap.values()
        ):
            raise ValueError("Invalid IMAP profile name")
        adapters["imap"] = Imap(profiles)
    return config, vault, adapters
