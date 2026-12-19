import base64
import binascii
import re
import secrets
from datetime import UTC, datetime
from typing import Any, Literal

import requests
from google.auth.exceptions import RefreshError, TransportError
from google.auth.transport.requests import Request
from google.oauth2 import id_token
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow  # type: ignore[import-untyped]
from oauthlib.oauth2 import OAuth2Error  # type: ignore[import-untyped]

from .contract import Acquired, Identity, MessageRef, Secret, Unavailable, epoch_ms, valid_token
from .http import Http, retry_after

GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
AUTH = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN = "https://oauth2.googleapis.com/token"
READ = "https://www.googleapis.com/auth/gmail.readonly"
SCOPES = ("openid", READ)


def gmail_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        raise Unavailable("invalid_provider_response")
    return value


def decode_raw(value: object, cap: int) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", value):
        raise Unavailable("invalid_provider_response")
    if len(value) > 4 * ((cap + 2) // 3):
        raise Unavailable("message_too_large", 413)
    try:
        result = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise Unavailable("invalid_provider_response") from None
    if len(result) > cap:
        raise Unavailable("message_too_large", 413)
    return result


class GoogleRequest(Request):
    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        kwargs["timeout"] = 8
        kwargs["allow_redirects"] = False
        response = super().__call__(*args, **kwargs)  # type: ignore[no-untyped-call]
        if response.status == 429 or (response.status == 503 and "Retry-After" in response.headers):
            raise Unavailable(
                "provider_throttled", 429, retry_after(response.headers.get("Retry-After", ""))
            )
        return response


def token_status(response: requests.Response, **_kwargs: Any) -> requests.Response:
    if response.status_code == 429 or (
        response.status_code == 503 and "Retry-After" in response.headers
    ):
        raise Unavailable(
            "provider_throttled", 429, retry_after(response.headers.get("Retry-After", ""))
        )
    return response


def scoped(scopes: object) -> None:
    if isinstance(scopes, str):
        scopes = scopes.split()
    if not isinstance(scopes, (tuple, list)) or set(scopes) != set(SCOPES):
        raise Unavailable("provider_permission_denied", 403)


class Gmail:
    provider: Literal["gmail"] = "gmail"
    auth_kind = "oauth"

    def __init__(self, client_id: str, secret: str, redirect: str, http: Http | None = None):
        self.client_id, self.client_secret, self.redirect = client_id, secret, redirect
        self.http = http or Http()

    def flow(self, verifier: str) -> Flow:
        obj = Flow.from_client_config(
            {
                "web": dict(
                    client_id=self.client_id,
                    client_secret=self.client_secret,
                    auth_uri=AUTH,
                    token_uri=TOKEN,
                )
            },
            scopes=SCOPES,
            code_verifier=verifier,
            autogenerate_code_verifier=False,
            redirect_uri=self.redirect,
        )
        obj.oauth2session.trust_env = False
        obj.oauth2session.hooks["response"].append(token_status)
        return obj

    def begin(self, state: str) -> tuple[str, Secret]:
        verifier, nonce = secrets.token_urlsafe(64), secrets.token_urlsafe(32)
        flow = self.flow(verifier)
        try:
            url, _ = flow.authorization_url(
                state=state,
                nonce=nonce,
                access_type="offline",
                prompt="consent select_account",
                include_granted_scopes="false",
            )
        finally:
            flow.oauth2session.close()
        return url, {"verifier": verifier, "nonce": nonce}

    def complete(self, flow: Secret, params: dict[str, str]) -> tuple[Identity, Secret]:
        oauth = self.flow(flow["verifier"])
        try:
            reply = oauth.fetch_token(code=params["code"], timeout=8, allow_redirects=False)
            scoped(reply.get("scope"))
            with requests.Session() as session:
                session.trust_env = False
                claims = id_token.verify_oauth2_token(  # type: ignore[no-untyped-call]
                    reply.get("id_token", ""),
                    GoogleRequest(session=session),
                    audience=self.client_id,
                )
            if claims.get("nonce") != flow["nonce"] or not claims.get("sub"):
                raise Unavailable("identity_validation_failed", 403)
            credential = oauth.credentials
            return Identity(gmail_id(claims["sub"]), str(claims.get("hd", ""))[:253]), {
                "access": valid_token(credential.token),
                "refresh": valid_token(credential.refresh_token),
                "expiry": self._expiry(credential.expiry),
            }
        except Warning:
            raise Unavailable("provider_permission_denied", 403) from None
        except (OAuth2Error, requests.RequestException, TransportError, ValueError, KeyError):
            raise Unavailable("authorization_failed", 403) from None
        finally:
            oauth.oauth2session.close()

    @staticmethod
    def _expiry(value: datetime | None) -> float:
        if value is None:
            raise Unavailable("invalid_provider_response")
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp()

    def renew(self, secret: Secret) -> Secret:
        credential = Credentials(  # type: ignore[no-untyped-call]
            secret["access"],
            refresh_token=secret["refresh"],
            token_uri=TOKEN,
            client_id=self.client_id,
            client_secret=self.client_secret,
            scopes=SCOPES,
        )
        try:
            with requests.Session() as session:
                session.trust_env = False
                credential.refresh(GoogleRequest(session=session))  # type: ignore[no-untyped-call]
            if credential.granted_scopes is not None:
                scoped(credential.granted_scopes)
        except RefreshError as exc:
            response = exc.args[1] if len(exc.args) > 1 else None
            if isinstance(response, dict) and response.get("error") in {
                "invalid_grant",
                "invalid_scope",
                "unauthorized_client",
            }:
                raise Unavailable("reauthorization_required", 409) from None
            raise Unavailable("provider_unavailable", 503) from None
        except (TransportError, requests.RequestException):
            raise Unavailable("provider_unavailable", 503) from None
        return {
            "access": valid_token(credential.token),
            "refresh": valid_token(credential.refresh_token or secret["refresh"]),
            "expiry": self._expiry(credential.expiry),
        }

    def inbox(self, secret: Secret, limit: int) -> list[MessageRef]:
        token = secret["access"]
        data = self.http.json(
            GMAIL,
            token,
            params={"labelIds": "INBOX", "maxResults": str(limit), "fields": "messages(id)"},
        )
        entries = data.get("messages", [])
        if not isinstance(entries, list) or len(entries) > limit:
            raise Unavailable("invalid_provider_response")
        results = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise Unavailable("invalid_provider_response")
            mid = gmail_id(entry.get("id"))
            msg = self.http.json(
                f"{GMAIL}/{mid}",
                token,
                params={"format": "metadata", "fields": "id,internalDate,labelIds"},
            )
            if msg.get("id") != mid or not isinstance(msg.get("labelIds", []), list):
                raise Unavailable("invalid_provider_response")
            labels = msg.get("labelIds", [])
            if "INBOX" in labels:
                results.append(
                    MessageRef(mid, epoch_ms(msg.get("internalDate")), "UNREAD" in labels)
                )
        return results

    def fetch(self, secret: Secret, reference: MessageRef, cap: int) -> Acquired:
        if reference.not_before is not None:
            metadata = self.http.json(
                f"{GMAIL}/{gmail_id(reference.key)}", secret["access"],
                params={"format": "metadata", "fields": "id,internalDate,labelIds"},
            )
            received = epoch_ms(metadata.get("internalDate"))
            if (
                received is None or datetime.fromisoformat(received).timestamp() <
                reference.not_before or metadata.get("id") != reference.key
                or not isinstance(metadata.get("labelIds"), list)
                or "INBOX" not in metadata["labelIds"]
            ):
                raise Unavailable("outside_recovery_boundary", 404)
        msg = self.http.json(
            f"{GMAIL}/{gmail_id(reference.key)}",
            secret["access"],
            cap=4 * ((cap + 2) // 3) + 8192,
            params={"format": "raw", "fields": "id,raw,internalDate,labelIds"},
        )
        labels = msg.get("labelIds", [])
        if msg.get("id") != reference.key or not isinstance(labels, list):
            raise Unavailable("invalid_provider_response")
        if "INBOX" not in labels:
            raise Unavailable("message_unavailable", 404)
        received = epoch_ms(msg.get("internalDate"))
        if reference.not_before is not None and (
            received is None or datetime.fromisoformat(received).timestamp() < reference.not_before
        ):
            raise Unavailable("outside_recovery_boundary", 404)
        return Acquired(decode_raw(msg.get("raw"), cap), received, "gmail_raw")
