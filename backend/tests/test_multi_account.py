"""Harmless account authorization and isolation regressions."""

import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select, update
from starlette.websockets import WebSocketDisconnect
from test_connectors import api, app_state, signin

from app.connectors.contract import Identity, MessageRef, Unavailable
from app.connectors.schema import acquisitions, connections
from app.monitoring.discovery import Page
from app.monitoring.processing import Processor
from app.monitoring.schema import jobs, monitors
from app.monitoring.service import Monitoring

FIXTURES = (app_state,)


def connect(svc, owner, account, provider="gmail"):
    return svc.connected(
        owner,
        provider,
        Identity(account),
        {
            "access": "fixture-" + account,
            "expiry": time.time() + 3600,
        },
    )


def commit(monitor, cid, cursor, refs=()):
    with monitor.db.begin() as conn:
        conn.execute(update(monitors).values(next_sync=time.time() + 120))
        conn.execute(update(monitors).where(monitors.c.connection == cid).values(next_sync=0))
    claim = monitor.claim_sync()
    assert claim is not None and claim["connection"] == cid
    monitor.commit_page(
        claim,
        Page(tuple(MessageRef(key) for key in refs), cursor),
        monitor.svc.binding(claim["owner"], cid, claim["generation"]),
    )


def owner_for(svc, client):
    return svc.owner(client.cookies.get("email_owner_session"))


def test_oauth_second_account_duplicate_and_target_swap(app_state, monkeypatch):
    svc, adapter, client = app_state
    csrf = signin(client)
    headers = {"X-Mailbox-CSRF": csrf}
    monkeypatch.setattr(
        adapter,
        "complete",
        lambda _flow, params: (
            Identity(params["code"]),
            {"access": "fixture", "expiry": time.time() + 3600},
        ),
    )

    def consent(path, code, body):
        flow = client.post(api(path), json=body, headers=headers)
        assert flow.status_code == 200
        query = parse_qs(urlsplit(flow.json()["authorization_url"]).query)
        return client.get(
            api("oauth/gmail/callback"),
            params={"state": query["state"][0], "code": code},
            follow_redirects=False,
        ).headers["location"]

    body = {"provider": "gmail", "test_account": True, "another": True}
    assert consent("connect", "account-a", body).endswith("#mailbox-connected")
    cid = client.get(api("session")).json()["connections"][0]["id"]
    assert consent("connect", "account-b", body).endswith("#mailbox-connected")
    assert consent("connect", "account-a", body).endswith("#mailbox-already-connected")
    assert consent(f"{cid}/reauthorize", "account-b", {"test_account": True}).endswith(
        "#mailbox-identity-mismatch"
    )
    connected = client.get(api("session")).json()["connections"]
    assert len({row["id"] for row in connected}) == 2
    with svc.db.connect() as conn:
        assert set(conn.execute(select(connections.c.generation)).scalars()) == {1}


def test_pause_reauth_cursor_lease_and_fair_dispatch(app_state, monkeypatch):
    svc, adapter, client = app_state
    signin(client)
    owner = owner_for(svc, client)
    a, b, c = (connect(svc, owner, x) for x in ("a", "b", "c"))
    svc.config.max_active_monitors = 2
    monitor = Monitoring(svc)
    monitor.control(owner, a, "start")
    monitor.control(owner, b, "start")
    with pytest.raises(Unavailable, match="monitor_limit_reached"):
        monitor.control(owner, c, "start")
    commit(monitor, a, {"history": "100"}, ("one", "older"))
    commit(monitor, b, {"history": "200"}, ("one",))
    reads = []
    fetch = adapter.fetch

    def capture(secret, ref, cap):
        reads.append(secret["access"])
        return fetch(secret, ref, cap)

    monkeypatch.setattr(adapter, "fetch", capture)
    deliveries = []
    assert monitor.dispatch(lambda *args: deliveries.append(args))
    assert monitor.dispatch(lambda *args: deliveries.append(args))
    with svc.db.connect() as conn:
        scoped = {j["id"]: j["connection"] for j in conn.execute(select(jobs)).mappings()}
    assert {scoped[jid] for jid, _ in deliveries} == {a, b}
    map_deliveries = {scoped[jid]: (jid, lease) for jid, lease in deliveries}
    monitor.control(owner, a, "pause")
    proc = Processor(svc)
    assert proc.process(*map_deliveries[b]) == "acquired"
    assert reads == ["fixture-b"]
    with pytest.raises(Unavailable, match="monitor_inactive"):
        proc.process(*map_deliveries[a])
    monitor.control(owner, a, "resume")
    with svc.db.connect() as conn:
        assert svc.vault.open(
            "cursor",
            svc.binding(owner.name, a, 1),
            conn.execute(select(monitors.c.cursor).where(monitors.c.connection == a)).scalar_one(),
        ) == {"history": "100"}
    svc.disconnect(owner, a)
    assert monitor.view(owner, b)["enabled"]
    assert connect(svc, owner, "a") == a
    assert monitor.view(owner, a)["state"] == "paused"
    with svc.db.connect() as conn:
        sealed = conn.execute(
            select(monitors.c.cursor).where(monitors.c.connection == a)
        ).scalar_one()
        assert svc.vault.open("cursor", svc.binding(owner.name, a, 3), sealed) == {"history": "100"}
    svc.disconnect(owner, a)
    with svc.db.begin() as conn:
        conn.execute(update(monitors).where(monitors.c.connection == a).values(cursor=None))
    assert connect(svc, owner, "a") == a
    snapshot = monitor.view(owner, a)
    assert snapshot["baseline"] is None and snapshot["last_sync"] is None
    assert snapshot["coverage_gap"] == "previous_checkpoint_unavailable"


def test_owner_aggregate_filter_and_live_replay_isolation(app_state):
    svc, _, client = app_state
    csrf = signin(client)
    owner = owner_for(svc, client)
    a = connect(svc, owner, "shared-a")
    b = connect(svc, owner, "shared-b", "graph")
    for cid in (a, b):
        assert (
            client.post(
                api(f"{cid}/label"), headers={"X-Mailbox-CSRF": csrf}, json={"label": "Shared"}
            ).status_code
            == 200
        )
    monitor = Monitoring(svc)
    for cid in (a, b):
        monitor.control(owner, cid, "start")
    commit(monitor, a, {"history": "10"}, ("one",))
    commit(monitor, b, {"delta": "20"}, ("one",))
    filtered = client.get(api("overview"), params={"mailbox": b}).json()
    assert filtered["counts"]["active"] == 1 and filtered["counts"]["pending"] == 1
    assert {event["mailbox"] for event in filtered["events"]} == {b}
    assert client.get(api("overview")).json()["counts"]["active"] == 2
    assert client.get(api("overview"), params={"after": 1, "before": 2}).status_code == 422
    stream = "ws://localhost:8000" + api("overview/stream")
    with client.websocket_connect(stream + "?mailbox=" + b) as socket:
        assert {event["mailbox"] for event in socket.receive_json()["events"]} == {b}
    signin(client, "owner-b")
    outsider = owner_for(svc, client)
    other = connect(svc, outsider, "shared-a")
    svc.rename(outsider, other, "Shared")
    assert client.get(api("overview")).json()["counts"]["connected"] == 1
    assert client.get(api("overview"), params={"mailbox": a}).status_code == 404
    with pytest.raises(WebSocketDisconnect), client.websocket_connect(stream + "?mailbox=" + a):
        pytest.fail("Another owner's replay was exposed")


def test_disconnect_during_one_fetch_preserves_other_account(app_state, monkeypatch):
    from threading import Event

    svc, adapter, client = app_state
    signin(client)
    owner = owner_for(svc, client)
    a, b = [connect(svc, owner, name) for name in ("a", "b")]
    monitor = Monitoring(svc)
    for cid in (a, b):
        monitor.control(owner, cid, "start")
        commit(monitor, cid, {"history": cid[-5:]}, ("one",))
    waiting, release = Event(), Event()
    fetch = adapter.fetch

    def capture(secret, ref, cap):
        if secret["access"] == "fixture-a":
            waiting.set()
            assert release.wait(timeout=5)
        return fetch(secret, ref, cap)

    monkeypatch.setattr(adapter, "fetch", capture)
    work = []
    for _ in range(2):
        assert monitor.dispatch(lambda *args: work.append(args))
    with svc.db.connect() as conn:
        mapped = dict(conn.execute(select(jobs.c.connection, jobs.c.id)).all())
    leases = dict(work)
    processor = Processor(svc)
    with ThreadPoolExecutor(max_workers=1) as pool:
        late = pool.submit(processor.process, mapped[a], leases[mapped[a]])
        try:
            assert waiting.wait(timeout=3)
            svc.disconnect(owner, a)
            assert processor.process(mapped[b], leases[mapped[b]]) == "acquired"
        finally:
            release.set()
        assert late.result(timeout=5) == "stale"
    with svc.db.connect() as conn:
        assert conn.execute(select(acquisitions.c.connection)).scalars().all() == [b]
