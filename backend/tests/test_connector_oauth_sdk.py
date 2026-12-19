import base64
import hashlib
import json
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.connectors import gmail as google_adapter
from app.connectors.contract import Unavailable
from app.connectors.gmail import AUTH, READ, Gmail
from app.connectors.graph import CONSUMERS, LOGIN, Graph
from app.connectors.http import Http


def test_google_exchange_uses_bound_verifier_and_nonce(monkeypatch):
    connector = Gmail(
        "fixture.apps.googleusercontent.com", "local-fixture", "http://localhost:8001"
    )
    _, flow = connector.begin("state-fixture")
    captured = {}

    class Credential:
        token = "access-fixture"
        refresh_token = "refresh-fixture"
        expiry = datetime.now(UTC) + timedelta(hours=1)

    class OAuth:
        class Session:
            close = lambda self: None  # noqa: E731

        oauth2session = Session()
        credentials = Credential()

        def fetch_token(self, **kwargs):
            captured.update(kwargs)
            return {"scope": f"openid {READ}", "id_token": "fixture-token"}

    def mocked_verify(token, request, audience):
        assert token == "fixture-token"
        assert audience == "fixture.apps.googleusercontent.com"
        return {"nonce": flow["nonce"], "sub": "fixture-account"}

    def bind(verifier):
        assert verifier == flow["verifier"]
        return OAuth()

    monkeypatch.setattr(connector, "flow", bind)
    monkeypatch.setattr(google_adapter.id_token, "verify_oauth2_token", mocked_verify)
    account, secret = connector.complete(flow, {"code": "fixture-code"})
    assert account.account == "fixture-account" and secret["access"] == "access-fixture"
    assert captured["code"] == "fixture-code" and not captured["allow_redirects"]
    monkeypatch.setattr(
        google_adapter.id_token,
        "verify_oauth2_token",
        lambda *_a, **_k: {"nonce": "different", "sub": "fixture-account"},
    )
    with pytest.raises(Unavailable, match="identity_validation_failed"):
        connector.complete(flow, {"code": "fixture-code"})


def test_google_refresh_omitted_and_rotated_token(monkeypatch):
    connector = Gmail(
        "fixture.apps.googleusercontent.com", "local-fixture", "http://localhost:8001"
    )
    old = dict(access="old-access", refresh="old-refresh")
    response = {"refresh_token": None}

    def renew(self, request):
        assert self.refresh_token == "old-refresh"
        self.token = "new-access"
        self.expiry = datetime.now(UTC) + timedelta(hours=1)
        self._refresh_token = response["refresh_token"]

    monkeypatch.setattr(google_adapter.Credentials, "refresh", renew)
    assert connector.renew(old)["refresh"] == "old-refresh"
    response["refresh_token"] = "new-refresh"
    assert connector.renew(old)["refresh"] == "new-refresh"


def test_google_pkce_matches_verifier():
    adapter = Gmail("fixture.apps.googleusercontent.com", "local-fixture", "http://localhost:8001")
    url, flow = adapter.begin("fixture-state")
    query = parse_qs(urlsplit(url).query)
    assert url.startswith(AUTH)
    expected = base64.urlsafe_b64encode(hashlib.sha256(flow["verifier"].encode()).digest())
    assert query["code_challenge"] == [expected.decode().rstrip("=")]


def test_graph_signed_claims_bound_issuer_audience_nonce_and_tenant():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    public["kid"] = "fixture"
    issuer = f"{LOGIN}/{CONSUMERS}/v2.0"
    claims = dict(
        aud="fixture-client",
        iss=issuer,
        tid=CONSUMERS,
        sub="fixture-sub",
        iat=int(time.time()),
        exp=int(time.time()) + 900,
        nonce="fixture-nonce",
    )

    def keys(request):
        assert request.url.host == "login.microsoftonline.com"
        return httpx.Response(200, json={"keys": [public]})

    with httpx.Client(transport=httpx.MockTransport(keys)) as transport:
        graph = Graph(
            "fixture-client",
            "fixture-secret",
            "http://localhost:8001",
            "consumers",
            Http(transport),
        )

        def signed(**change):
            return jwt.encode(claims | change, key, algorithm="RS256", headers={"kid": "fixture"})

        assert graph.identity(signed(), "fixture-nonce").tenant == CONSUMERS
        for wrong in (
            {"nonce": "other"},
            {"aud": "wrong"},
            {"iss": "https://example.org"},
            {"tid": "wrong"},
            {"exp": 1},
        ):
            with pytest.raises(Unavailable, match="identity_validation_failed"):
                graph.identity(signed(**wrong), "fixture-nonce")


def test_graph_flow_nonce_and_per_connection_cache(monkeypatch):
    connector = Graph("fixture-client", "fixture-key", "http://localhost:8001", "consumers")
    nonce = "fixture-nonce"

    class Client:
        def __init__(self, cache):
            self.cache = cache

        def initiate_auth_code_flow(self, scopes, redirect_uri, state, prompt):
            assert scopes == ["Mail.Read"] and redirect_uri == connector.redirect
            assert prompt == "select_account"
            return {
                "auth_uri": LOGIN
                + "/consumers/oauth2/v2.0/authorize?"
                + urlencode(
                    {
                        "nonce": nonce,
                        "state": state,
                        "code_challenge_method": "S256",
                    }
                ),
                "code_verifier": "fixture-verifier",
            }

        def acquire_token_by_auth_code_flow(self, flow, params):
            assert flow["code_verifier"] == "fixture-verifier" and params["code"] == "fixture"
            return dict(
                scope="Mail.Read",
                id_token="fixture-id",
                access_token="fixture-access",
                expires_in=3600,
            )

        def get_accounts(self):
            return [{"home_account_id": "fixture-home"}]

        def acquire_token_silent_with_error(self, scopes, account, force_refresh):
            assert scopes == ["Mail.Read"] and account["home_account_id"] == "fixture-home"
            assert force_refresh
            return dict(scope="Mail.Read", access_token="fixture-fresh", expires_in=3600)

    from app.connectors.contract import Identity

    monkeypatch.setattr(connector, "client", lambda cache, _: Client(cache))
    monkeypatch.setattr(connector, "identity", lambda token, n: Identity(token, n))
    _, flow = connector.begin("fixture-state")
    ident, secret = connector.complete(flow, {"code": "fixture"})
    assert ident.tenant == nonce and secret["account"] == "fixture-home"
    assert connector.renew(secret)["access"] == "fixture-fresh"
