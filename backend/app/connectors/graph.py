import re
from typing import Any, Literal
from urllib.parse import parse_qs, quote, urlsplit

import jwt
import msal  # type: ignore[import-untyped]
import requests

from .contract import Acquired, Identity, MessageRef, Secret, Unavailable, expires, iso, valid_token
from .http import Http, retry_after

LOGIN = "https://login.microsoftonline.com"
GRAPH = "https://graph.microsoft.com/v1.0/me"
CONSUMERS = "9188040d-6c67-4c5b-b112-36a304b66dad"
PREFER = 'IdType="ImmutableId"'
READ = ["Mail.Read"]


def graph_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_+/=-]{1,1024}", value):
        raise Unavailable("invalid_provider_response")
    return value


def scoped(value: object) -> None:
    if not isinstance(value, str):
        raise Unavailable("provider_permission_denied", 403)
    scope = {part.casefold().removeprefix("https://graph.microsoft.com/") for part in value.split()}
    if "mail.read" not in scope or scope - {"mail.read", "openid", "profile", "offline_access"}:
        raise Unavailable("provider_permission_denied", 403)


class MicrosoftHttp(requests.Session):
    def __init__(self) -> None:
        super().__init__()
        self.trust_env = False

    def request(
        self, method: str, url: str | bytes, *args: Any, **kwargs: Any
    ) -> requests.Response:
        if isinstance(url, bytes):
            url = url.decode("ascii")
        if urlsplit(url).scheme != "https" or urlsplit(url).netloc != "login.microsoftonline.com":
            raise Unavailable("provider_unavailable")
        kwargs.update(timeout=(4, 8), allow_redirects=False)
        response = super().request(method, url, *args, **kwargs)
        if response.status_code == 429 or (
            response.status_code == 503 and "Retry-After" in response.headers
        ):
            raise Unavailable(
                "provider_throttled", 429, retry_after(response.headers.get("Retry-After", ""))
            )
        return response


class Graph:
    provider: Literal["graph"] = "graph"
    auth_kind = "oauth"

    def __init__(
        self, client_id: str, secret: str, redirect: str, tenant: str, http: Http | None = None
    ):
        self.client_id, self.client_secret, self.redirect = client_id, secret, redirect
        self.tenant = CONSUMERS if tenant == "consumers" else tenant
        self.authority = f"{LOGIN}/{tenant}"
        self.http = http or Http()

    def client(self, cache: msal.SerializableTokenCache, network: MicrosoftHttp) -> Any:
        return msal.ConfidentialClientApplication(
            self.client_id,
            authority=self.authority,
            client_credential=self.client_secret,
            token_cache=cache,
            http_client=network,
            instance_discovery=False,
        )

    def begin(self, state: str) -> tuple[str, Secret]:
        try:
            with MicrosoftHttp() as network:
                app = self.client(msal.SerializableTokenCache(), network)
                flow = app.initiate_auth_code_flow(
                    READ, redirect_uri=self.redirect, state=state, prompt="select_account"
                )
            url = flow["auth_uri"]
            params = parse_qs(urlsplit(url).query)
            if params.get("code_challenge_method") != ["S256"] or params.get("state") != [state]:
                raise Unavailable("authorization_failed", 403)
            return url, {"msal": flow, "nonce": params["nonce"][0]}
        except (requests.RequestException, ValueError, KeyError, RuntimeError):
            raise Unavailable("provider_unavailable", 503) from None

    def identity(self, token: str, nonce: str) -> Identity:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256":
                raise ValueError
            keys = self.http.json(f"{LOGIN}/{self.tenant}/discovery/v2.0/keys")
            candidates = [k for k in keys["keys"] if k["kid"] == header["kid"]]
            if len(candidates) != 1:
                raise ValueError
            claims = jwt.decode(
                token,
                jwt.PyJWK.from_dict(candidates[0]).key,
                algorithms=["RS256"],
                audience=self.client_id,
                issuer=f"{LOGIN}/{self.tenant}/v2.0",
                options={"require": ["exp", "iat", "sub", "tid", "nonce"]},
            )
            if claims["nonce"] != nonce or claims["tid"] != self.tenant:
                raise ValueError
            return Identity(str(claims.get("oid") or claims["sub"]), self.tenant)
        except (jwt.PyJWTError, ValueError, KeyError, TypeError):
            raise Unavailable("identity_validation_failed", 403) from None

    def complete(self, flow: Secret, params: dict[str, str]) -> tuple[Identity, Secret]:
        cache = msal.SerializableTokenCache()
        try:
            with MicrosoftHttp() as network:
                app = self.client(cache, network)
                reply = app.acquire_token_by_auth_code_flow(flow["msal"], params)
                if "error" in reply:
                    raise Unavailable("authorization_failed", 403)
                scoped(reply.get("scope"))
                identity = self.identity(reply["id_token"], flow["nonce"])
                accounts = app.get_accounts()
                if len(accounts) != 1:
                    raise Unavailable("identity_validation_failed", 403)
                return identity, dict(
                    cache=cache.serialize(),
                    account=accounts[0]["home_account_id"],
                    access=valid_token(reply.get("access_token")),
                    expiry=expires(reply["expires_in"]),
                )
        except (ValueError, KeyError, RuntimeError, requests.RequestException):
            raise Unavailable("authorization_failed", 403) from None

    def renew(self, secret: Secret) -> Secret:
        cache = msal.SerializableTokenCache()
        try:
            cache.deserialize(secret["cache"])
            with MicrosoftHttp() as network:
                app = self.client(cache, network)
                accounts = [
                    a for a in app.get_accounts() if a["home_account_id"] == secret["account"]
                ]
                if len(accounts) != 1:
                    raise Unavailable("reauthorization_required", 409)
                reply = app.acquire_token_silent_with_error(
                    READ, account=accounts[0], force_refresh=True
                )
            if reply is None or reply.get("error") in {
                "invalid_grant",
                "interaction_required",
                "invalid_scope",
                "consent_required",
            }:
                raise Unavailable("reauthorization_required", 409)
            if "error" in reply:
                raise Unavailable("provider_unavailable", 503)
            scoped(reply.get("scope"))
            return dict(
                secret,
                cache=cache.serialize(),
                access=valid_token(reply["access_token"]),
                expiry=expires(reply["expires_in"]),
            )
        except (ValueError, KeyError, RuntimeError, requests.RequestException):
            raise Unavailable("provider_unavailable", 503) from None

    def inbox(self, secret: Secret, limit: int) -> list[MessageRef]:
        obj = self.http.json(
            f"{GRAPH}/mailFolders/inbox/messages",
            secret["access"],
            prefer=PREFER,
            params={
                "$top": str(limit),
                "$select": "id,receivedDateTime,isRead",
                "$orderby": "receivedDateTime desc",
            },
        )
        rows = obj.get("value")
        if not isinstance(rows, list) or len(rows) > limit:
            raise Unavailable("invalid_provider_response")
        results = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("isRead"), bool):
                raise Unavailable("invalid_provider_response")
            results.append(
                MessageRef(graph_id(row["id"]), iso(row.get("receivedDateTime")), not row["isRead"])
            )
        return results

    def fetch(self, secret: Secret, reference: MessageRef, cap: int) -> Acquired:
        mid = quote(graph_id(reference.key), safe="")
        messages = f"{GRAPH}/mailFolders/inbox/messages" if reference.inbox_only else (
            f"{GRAPH}/messages"
        )
        mime = self.http.get(
            f"{messages}/{mid}/$value", secret["access"], cap=cap, prefer=PREFER
        )
        return Acquired(mime, reference.received, "graph_mime")
