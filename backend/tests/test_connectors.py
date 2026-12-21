import base64
import logging
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select

from app.connectors.analysis import local_analyser
from app.connectors.contract import Acquired, Identity, MessageRef, Unavailable
from app.connectors.gmail import READ, Gmail, decode_raw, scoped
from app.connectors.graph import PREFER, Graph
from app.connectors.graph import scoped as graph_scoped
from app.connectors.http import Http
from app.connectors.imap import Imap, Profile, verified_addresses
from app.connectors.private import PrivateSettings, Vault
from app.connectors.schema import acquisitions, connections, flows, selections
from app.connectors.store import COOKIE, Mailboxes
from app.features import parse_message
from app.main import create_app
from app.monitoring.schema import schema

HARMLESS = (
    b"From: Fixture <owner@example.org>\r\nSubject: Harmless rehearsal\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n\r\n"
    b'<p>Local fixture</p><img src="https://example.org/image">\r\n'
)
ORIGIN = "http://localhost:5173"
CALLBACK = "http://localhost:8000"
PASS = "fixture-local-password"


class Fake:
    provider = "gmail"
    auth_kind = "oauth"

    def __init__(self):
        self.starts = 0
        self.exchanges = 0
        self.last_inbox_limit = None
        self.refreshes = 0
        self.mime = HARMLESS
        self.access = "old"
        self.expiry = time.time() + 3600
        self.refreshing = Event()
        self.continue_refresh = Event()
        self.continue_refresh.set()
        self.empty = False

    def begin(self, state):
        self.starts += 1
        return "https://accounts.google.com/o/oauth2/v2/auth?state=" + state, {"value": "secret"}

    def complete(self, flow, params):
        assert flow == {"value": "secret"}
        self.exchanges += 1
        return Identity("fictional-account"), {
            "access": self.access,
            "refresh": "old-refresh",
            "expiry": self.expiry,
        }

    def renew(self, secret):
        assert secret["refresh"] == "old-refresh"
        self.refreshes += 1
        self.refreshing.set()
        assert self.continue_refresh.wait(timeout=5)
        return {"access": "new", "refresh": "new-refresh", "expiry": time.time() + 3600}

    def inbox(self, secret, limit):
        assert 1 <= limit <= 10
        self.last_inbox_limit = limit
        return [] if self.empty else [MessageRef("one", "2026-12-19T00:00:00+00:00", True)]

    def fetch(self, secret, ref, cap):
        assert ref.key == "one"
        return Acquired(self.mime, ref.received, "gmail_raw")


@pytest.fixture
def app_state(settings, tmp_path):
    db = create_engine(f"sqlite:///{tmp_path / 'mail.sqlite'}", hide_parameters=True)
    schema.create_all(db)
    pwd = PasswordHasher().hash(PASS)
    config = PrivateSettings(
        owners={"owner-a": pwd, "owner-b": pwd}, origin=ORIGIN, callback_origin=CALLBACK
    )
    adapter = Fake()
    svc = Mailboxes(db, config, Vault(Fernet.generate_key()), {"gmail": adapter})
    app = create_app(settings)
    with TestClient(
        app,
        base_url=CALLBACK,
        headers={
            "Authorization": "Bearer " + settings.dev_api_token.get_secret_value(),
            "Origin": ORIGIN,
        },
    ) as client:
        app.state.mailboxes = svc
        yield svc, adapter, client
    db.dispose()


def api(path):
    return "/api/v1/mailboxes/" + path


def signin(client, user="owner-a"):
    r = client.post(api("login"), json={"username": user, "password": PASS})
    assert r.status_code == 200
    assert "HttpOnly" in r.headers["set-cookie"] and "SameSite=lax" in r.headers["set-cookie"]
    return r.json()["csrf"]


def start(client, csrf):
    r = client.post(
        api("connect"),
        json={"provider": "gmail", "test_account": True},
        headers={"x-mailbox-csrf": csrf},
    )
    assert r.status_code == 200
    return parse_qs(urlsplit(r.json()["authorization_url"]).query)["state"][0]


def finish(client, state, **params):
    return client.get(
        api("oauth/gmail/callback"), params={"state": state, **params}, follow_redirects=False
    )


def get_id(client):
    return client.get(api("session")).json()["connections"][0]["id"]


def select_message(client, cid, csrf):
    result = client.post(api(f"{cid}/inbox"), json={}, headers={"x-mailbox-csrf": csrf})
    assert result.status_code == 200
    row = result.json()["messages"][0]
    assert row["unread"] is True and "one" not in row.values()
    return row["handle"]


def test_connected_oauth_rejects_repeat_consent_but_allows_reconnect(app_state):
    svc, adapter, client = app_state
    csrf = signin(client)
    _, parallel_owner_session = svc.login("owner-a", PASS, None)
    pending = svc.oauth_begin(parallel_owner_session, "gmail")
    old_state = parse_qs(urlsplit(pending).query)["state"][0]
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)

    rejected = client.post(
        api("connect"),
        json={"provider": "gmail", "test_account": True},
        headers={"x-mailbox-csrf": csrf},
    )
    assert rejected.status_code == 409
    assert rejected.json()["error"]["code"] == "mailbox_already_connected"
    with pytest.raises(Unavailable, match="mailbox_already_connected"):
        svc.oauth_finish(parallel_owner_session, "gmail", {"state": old_state, "code": "fixture"})
    assert adapter.starts == 2 and adapter.exchanges == 1

    other_csrf = signin(client, "owner-b")
    assert start(client, other_csrf)

    csrf = signin(client)
    assert (
        client.post(api(f"{cid}/disconnect"), json={}, headers={"x-mailbox-csrf": csrf}).status_code
        == 200
    )
    finish(client, start(client, csrf), code="fixture")
    assert get_id(client) == cid and adapter.exchanges == 2


def test_inbox_uses_default_and_bounded_requested_preview_size(app_state):
    _, adapter, client = app_state
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    url = api(f"{get_id(client)}/inbox")
    headers = {"x-mailbox-csrf": csrf}
    assert client.post(url, json={}, headers=headers).status_code == 200
    assert adapter.last_inbox_limit == 5
    assert client.post(url, json={"limit": 10}, headers=headers).status_code == 200
    assert adapter.last_inbox_limit == 10
    assert client.post(url, json={"limit": 11}, headers=headers).status_code == 422
    assert adapter.last_inbox_limit == 10


def test_oauth_gates_and_no_secrets(app_state, caplog):
    # TestClient acts as the external browser and logs its own synthetic URLs.
    caplog.set_level(logging.WARNING, logger="httpx")
    svc, adapter, client = app_state
    a = signin(client)
    state = start(client, a)
    assert finish(client, "x" * 43, code="private-code").headers["location"].endswith("expired")
    assert finish(client, state, error="access_denied").headers["location"].endswith("denied")
    assert finish(client, state, code="private-code").headers["location"].endswith("expired")
    assert adapter.exchanges == 0
    state = start(client, a)
    wrong = client.get(
        api("oauth/graph/callback"),
        params={"state": state, "code": "private-code"},
        follow_redirects=False,
    )
    assert wrong.headers["location"].endswith("expired")
    assert finish(client, state, code="private-code").headers["location"].endswith("connected")
    assert finish(client, state, code="private-code").headers["location"].endswith("expired")
    assert adapter.exchanges == 1
    assert state not in caplog.text and "private-code" not in caplog.text
    with svc.db.connect() as conn:
        row = conn.execute(select(connections)).mappings().one()
        assert b"old-refresh" not in row["secret"]
        assert conn.execute(select(func.count()).select_from(flows)).scalar_one() == 0


def test_owner_cookie_rotation_origin_csrf_and_cross_owner(app_state):
    svc, adapter, client = app_state
    assert (
        client.post(
            api("login"),
            headers={"Origin": "https://wrong.example"},
            json={"username": "owner-a", "password": PASS},
        ).status_code
        == 403
    )
    assert (
        client.post(api("login"), json={"username": "owner-a", "password": "bad"}).status_code
        == 401
    )
    a = signin(client)
    cookie = client.cookies.get(COOKIE)
    state = start(client, a)
    assert (
        client.post(api("connect"), json={"provider": "gmail", "test_account": True}).status_code
        == 403
    )
    b = signin(client, "owner-b")
    assert client.cookies.get(COOKIE) != cookie
    assert finish(client, state, code="fixture").headers["location"].endswith("expired")
    assert adapter.exchanges == 0
    assert client.post(api("logout"), json={}, headers={"x-mailbox-csrf": b}).status_code == 200
    a = signin(client)
    finish(client, start(client, a), code="fixture")
    cid = get_id(client)
    handle = select_message(client, cid, a)
    b = signin(client, "owner-b")
    for path, body in [("inbox", {}), ("acquire", {"handle": handle}), ("disconnect", {})]:
        r = client.post(api(f"{cid}/{path}"), json=body, headers={"x-mailbox-csrf": b})
        assert r.status_code == 404
    with svc.db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(acquisitions)).scalar_one() == 0


def test_local_session_expiry_preserves_gmail_connection(app_state, monkeypatch):
    _, adapter, client = app_state
    now = int(time.time())
    monkeypatch.setattr(
        "app.connectors.store.time",
        SimpleNamespace(time=lambda: now, monotonic=time.monotonic, perf_counter=time.perf_counter),
    )
    login = client.post(api("login"), json={"username": "owner-a", "password": PASS})
    assert login.status_code == 200
    assert "Max-Age=7200;" in login.headers["set-cookie"]
    deadline = login.json()["session_expires_at"]
    assert deadline == now + 7200
    finish(client, start(client, login.json()["csrf"]), code="fixture")
    cid = get_id(client)

    now += 3600
    session = client.get(api("session")).json()
    assert session["authenticated"] and session["session_expires_at"] == deadline

    now = deadline
    assert client.get(api("session")).json()["authenticated"] is False
    signin(client)
    assert get_id(client) == cid
    assert adapter.exchanges == 1


def test_fetch_duplicate_changed_content_and_unavailable_analysis(app_state, monkeypatch, tmp_path):
    svc, adapter, client = app_state
    svc.analyse = local_analyser(tmp_path)
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    handle = select_message(client, cid, csrf)

    def network(*args, **kwargs):
        pytest.fail("Remote resources must not be requested")

    monkeypatch.setattr(socket, "getaddrinfo", network)

    def fetch():
        return client.post(
            api(f"{cid}/acquire"),
            headers={"x-mailbox-csrf": csrf},
            json={"handle": handle, "experimental": True},
        )

    first = fetch()
    assert first.status_code == 200
    parsed = parse_message(HARMLESS)
    assert first.json()["parsing"] == {
        "has_subject": bool(parsed.subject),
        "has_text": bool(parsed.body),
        "link_count": len(parsed.links or ()),
    }
    assert not first.json()["duplicate"] and first.json()["analysis"]["status"] == "unavailable"
    assert "Harmless rehearsal" not in first.text and "example.org" not in first.text
    assert fetch().json()["duplicate"]
    adapter.mime += b"\r\nA harmless revised representation."
    assert not fetch().json()["duplicate"]
    disconnected = client.post(api(f"{cid}/disconnect"), json={}, headers={"x-mailbox-csrf": csrf})
    assert disconnected.json()["revocation"] == "local_only"
    assert fetch().status_code == 409
    with svc.db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(acquisitions)).scalar_one() == 2
        assert conn.execute(select(connections.c.secret)).scalar_one() is None
        assert conn.execute(select(func.count()).select_from(selections)).scalar_one() == 0


def test_empty_expired_malformed_oversize(app_state):
    svc, adapter, client = app_state
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    hdr = {"x-mailbox-csrf": csrf}
    adapter.empty = True
    assert client.post(api(f"{cid}/inbox"), json={}, headers=hdr).json() == {"messages": []}
    assert client.post(api(f"{cid}/inbox"), json={"limit": 11}, headers=hdr).status_code == 422
    adapter.empty = False
    stale = select_message(client, cid, csrf)
    handle = select_message(client, cid, csrf)
    assert (
        client.post(api(f"{cid}/acquire"), json={"handle": stale}, headers=hdr).status_code == 409
    )
    adapter.mime = b"\x00" * (svc.config.max_mime + 1)
    assert (
        client.post(api(f"{cid}/acquire"), json={"handle": handle}, headers=hdr).status_code == 413
    )
    adapter.mime = b"bad header\r\nContent-Type: text/plain\r\n\r\n"
    # The existing parser's defect policy is exercised with malformed multipart boundaries.
    adapter.mime = b"Content-Type: multipart/mixed\r\n\r\nContent without a MIME boundary."
    assert (
        client.post(api(f"{cid}/acquire"), json={"handle": handle}, headers=hdr).status_code == 422
    )


def test_refresh_serializes_and_disconnect_cannot_restore(app_state):
    svc, adapter, _ = app_state
    token, owner = svc.login("owner-a", PASS, None)
    identity = Identity("fictional-account")
    old = {"access": "old", "refresh": "old-refresh", "expiry": 1}
    cid = svc.connected(owner, "gmail", identity, old)
    with ThreadPoolExecutor(max_workers=2) as pool:
        one = pool.submit(svc.credentials, owner, cid)
        two = pool.submit(svc.credentials, owner, cid)
        assert one.result()[1]["refresh"] == two.result()[1]["refresh"] == "new-refresh"
    assert adapter.refreshes == 1
    assert svc.owner(token).name == owner.name
    svc.connected(owner, "gmail", identity, old)
    adapter.refreshing.clear()
    adapter.continue_refresh.clear()
    with ThreadPoolExecutor(max_workers=1) as pool:
        wait = pool.submit(svc.credentials, owner, cid)
        try:
            assert adapter.refreshing.wait(4)
            svc.disconnect(owner, cid)
        finally:
            adapter.continue_refresh.set()
        with pytest.raises(Unavailable, match="mailbox_disconnected"):
            wait.result(timeout=5)
    with pytest.raises(Unavailable, match="mailbox_disconnected"):
        svc.credentials(owner, cid)


def test_gmail_metadata_then_raw_and_pkce():
    requests = []
    encoded = base64.urlsafe_b64encode(HARMLESS).decode().rstrip("=")

    def reply(req):
        requests.append(req)
        if req.url.path.endswith("messages"):
            return httpx.Response(200, json={"messages": [{"id": "mid1"}]})
        if req.url.params.get("format") == "metadata":
            return httpx.Response(
                200,
                json={
                    "id": "mid1",
                    "labelIds": ["INBOX", "UNREAD"],
                    "internalDate": "1797638400000",
                },
            )
        assert req.url.params.get("format") == "raw"
        return httpx.Response(
            200,
            json={
                "id": "mid1",
                "labelIds": ["INBOX", "UNREAD"],
                "raw": encoded,
                "internalDate": "1797638400000",
            },
        )

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        adapter = Gmail("test.apps.googleusercontent.com", "fake", CALLBACK, Http(client))
        items = adapter.inbox({"access": "test"}, 5)
        fetched = adapter.fetch({"access": "test"}, items[0], len(HARMLESS))
        assert fetched.mime == HARMLESS
        assert adapter.inbox({"access": "test"}, 5)[0].unread is True
        url, flow = adapter.begin("state-demo")
    query = parse_qs(urlsplit(url).query)
    assert query["code_challenge_method"] == ["S256"] and flow["verifier"]
    assert query["access_type"] == ["offline"] and query["nonce"] == [flow["nonce"]]
    assert all(req.method == "GET" for req in requests)
    assert "raw" not in requests[1].url.params["fields"]


def test_decoding_and_scope_policy():
    assert decode_raw("dGVzdA", 4) == b"test"
    with pytest.raises(Unavailable, match="message_too_large"):
        decode_raw("dGVzdA", 3)
    with pytest.raises(Unavailable, match="invalid_provider_response"):
        decode_raw("@invalid", 16)
    scoped("openid " + READ)
    graph_scoped("Mail.Read openid profile")
    with pytest.raises(Unavailable, match="provider_permission_denied"):
        scoped("openid " + READ + " https://mail.google.com/")
    with pytest.raises(Unavailable, match="provider_permission_denied"):
        graph_scoped("Mail.Read Mail.ReadWrite")


def test_graph_mime_immutable_and_no_nextlink():
    requested = []

    def reply(req):
        requested.append(req)
        assert req.headers["Prefer"] == PREFER
        assert req.method == "GET" and req.url.host == "graph.microsoft.com"
        if "mailFolders" in req.url.path:
            return httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "opaque+id=",
                            "isRead": False,
                            "receivedDateTime": "2026-12-19T00:00:00Z",
                        }
                    ],
                    "@odata.nextLink": "https://example.org/do-not-follow",
                },
            )
        assert "%2B" in str(req.url) and req.url.path.endswith("/$value")
        return httpx.Response(200, content=HARMLESS)

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        adapter = Graph("fixture-id", "fake", CALLBACK, "consumers", Http(client))
        item = adapter.inbox({"access": "mock"}, 5)[0]
        assert item.unread is True
        assert adapter.fetch({"access": "mock"}, item, len(HARMLESS)).mime == HARMLESS
    assert (
        len(requested) == 2 and requested[0].url.params["$select"] == "id,receivedDateTime,isRead"
    )


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(429, headers={"Retry-After": "47"}), "provider_throttled"),
        (httpx.Response(403), "provider_permission_denied"),
        (httpx.Response(401), "reauthorization_required"),
        (
            httpx.Response(302, headers={"Location": "http://localhost:1234/"}),
            "provider_unavailable",
        ),
        (httpx.Response(200, content=b"x" * 12), "message_too_large"),
    ],
)
def test_bounded_http_errors(response, code):
    with (
        httpx.Client(transport=httpx.MockTransport(lambda _: response)) as client,
        pytest.raises(Unavailable, match=code) as failure,
    ):
        Http(client).get("https://graph.microsoft.com/test", "fixture", cap=8)
    if code == "provider_throttled":
        assert failure.value.retry == 47


def test_imap_uid_peek_and_validity(tmp_path):
    path = tmp_path / "mock-secret.txt"
    path.write_text("fixture-app-password", encoding="ascii")
    log = []
    current = b"7"

    class Client:
        def login(self, account, password):
            assert account == "fixture" and password == "fixture-app-password"

        def select(self, folder, readonly=False):
            assert folder == "INBOX" and readonly
            log.append("EXAMINE")
            return "OK", [b"1"]

        def response(self, field):
            return field, [current if field == "UIDVALIDITY" else b"88"]

        def uid(self, cmd, *args):
            log.append((cmd, *args))
            if cmd == "SEARCH":
                return "OK", [b"87"]
            if args[1] == "(UID FLAGS INTERNALDATE RFC822.SIZE)":
                return "OK", [
                    (
                        '1 (UID 87 FLAGS () INTERNALDATE "19-Dec-2026 00:00:00 +0000" '
                        f"RFC822.SIZE {len(HARMLESS)})"
                    ).encode()
                ]
            assert args[1] == "(UID BODY.PEEK[])"
            return "OK", [(f"1 (UID 87 BODY[] {{{len(HARMLESS)}}}".encode(), HARMLESS), b")"]

        def logout(self):
            log.append("LOGOUT")

    p = Profile("fixture", "imap.example.org", "fixture", "app_password", path)
    connector = Imap({"fixture": p}, factory=lambda *_: Client(), resolve=lambda _: ("1.1.1.1",))
    _, credential = connector.connect("fixture")
    row = connector.inbox(credential, 5)[0]
    assert row.key == "7:87" and row.unread
    assert connector.fetch(credential, row, len(HARMLESS)).mime == HARMLESS
    assert connector.inbox(credential, 5)[0].unread
    current = b"8"
    with pytest.raises(Unavailable, match="selection_expired"):
        connector.fetch(credential, row, len(HARMLESS))
    assert log.count("EXAMINE") == log.count("LOGOUT")
    assert "EXPUNGE" not in str(log) and "STORE" not in str(log)


@pytest.mark.parametrize(
    "addr", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:192.168.1.2", "224.1.2.3"]
)
def test_imap_destination_rejected(monkeypatch, addr):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (addr, 993))])
    with pytest.raises(Unavailable, match="imap_destination_denied"):
        verified_addresses("imap.example.org")
