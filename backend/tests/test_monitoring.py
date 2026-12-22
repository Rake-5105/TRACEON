"""Provider-shaped and API fixtures. No connection uses a real mailbox."""

import statistics
import time
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
from sqlalchemy import select, update
from test_connectors import HARMLESS, api, app_state, finish, get_id, select_message, signin, start

from app.connectors.contract import MessageRef, Unavailable
from app.connectors.gmail import Gmail
from app.connectors.graph import PREFER, Graph
from app.connectors.http import Http
from app.connectors.imap import Imap
from app.connectors.schema import acquisitions
from app.monitoring.discovery import delta_link, gmail_page, graph_page, imap_page
from app.monitoring.idle import idle_wait
from app.monitoring.notifications import graph_deliver, record_hint, save_subscription
from app.monitoring.processing import Processor
from app.monitoring.schema import events, hints, jobs, monitors, results
from app.monitoring.service import Monitoring, Page

FIXTURES = (app_state,)
ACTION = {"test_account": True}


@pytest.fixture
def setup(app_state):
    svc, adapter, client = app_state
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    owner = svc.owner(client.cookies.get("email_owner_session"))
    return Monitoring(svc, 5), adapter, client, csrf, cid, owner


def enqueue(monitor, cid, *keys):
    with monitor.db.begin() as conn:
        conn.execute(update(monitors).where(monitors.c.connection == cid).values(next_sync=0))
    claim = monitor.claim_sync()
    assert claim is not None
    monitor.commit_page(
        claim,
        Page(tuple(MessageRef(key) for key in keys), {"history": "100"}),
        monitor.svc.binding(claim["owner"], cid, claim["generation"]),
    )


def deliver(monitor):
    deliveries = []
    assert monitor.dispatch(lambda *delivery: deliveries.append(delivery))
    return deliveries[0]


def gmail_api(handler):
    return Gmail(
        "fixture-client",
        "fixture-secret",
        "http://localhost:8001",
        Http(httpx.Client(transport=httpx.MockTransport(handler))),
    )


def test_gmail_anchor_and_all_history_pages():
    paths = []

    def fixture(request):
        paths.append(request.url.path)
        assert request.method == "GET"
        if request.url.path.endswith("/profile"):
            return httpx.Response(200, json={"historyId": "123"})
        params = parse_qs(request.url.query.decode())
        assert params["startHistoryId"] == ["123"]
        if "pageToken" not in params:
            return httpx.Response(
                200,
                json={
                    "nextPageToken": "page2",
                    "historyId": "999",
                    "history": [
                        {"messagesAdded": [{"message": {"id": "one"}}, {"message": {"id": "one"}}]}
                    ],
                },
            )
        assert params["pageToken"] == ["page2"]
        return httpx.Response(
            200,
            json={
                "historyId": "124",
                "history": [
                    {
                        "labelsAdded": [
                            {"labelIds": ["INBOX"], "message": {"id": "two"}},
                            {"labelIds": ["TRASH"], "message": {"id": "exclude"}},
                        ],
                    }
                ],
            },
        )

    adapter = gmail_api(fixture)
    base = gmail_page(adapter, {"access": "fixture"}, None, {}, 0)
    assert base.cursor == {"history": "123"}
    first = gmail_page(adapter, {"access": "fixture"}, base.cursor, {}, 0)
    assert first.cursor is None and [r.key for r in first.messages] == ["one"]
    last = gmail_page(adapter, {"access": "fixture"}, base.cursor, first.more, 0)
    assert last.cursor == {"history": "124"} and [r.key for r in last.messages] == ["two"]
    assert len(paths) == 3


def test_gmail_expired_history_and_throttle():
    def fixture(request):
        if request.url.path.endswith("/history"):
            return httpx.Response(404)
        if request.url.path.endswith("/profile"):
            return httpx.Response(200, json={"historyId": "200"})
        assert request.url.params["q"] == "after:49"
        return httpx.Response(200, json={"messages": [{"id": "one"}], "nextPageToken": "more"})

    adapter = gmail_api(fixture)
    page = gmail_page(adapter, {"access": "fixture"}, {"history": "20"}, {}, 50)
    assert page.gap == "gmail_history_expired" and page.cursor is None
    assert page.messages[0].not_before == 50 and page.more["anchor"] == "200"
    throttle = gmail_api(lambda _: httpx.Response(429, headers={"Retry-After": "24"}))
    with pytest.raises(Unavailable) as exc:
        gmail_page(throttle, {"access": "fixture"}, {"history": "20"}, {}, 50)
    assert exc.value.retry == 24


def test_graph_delta_ignores_baseline_and_deleted_messages():
    root = "https://graph.microsoft.com/v1.0/me/mailFolders('fixture-folder')/messages/delta"
    next_url, delta = root + "?$skiptoken=opaque", root + "?$deltatoken=opaque"
    phases = iter(
        [
            {"value": [{"id": "old"}], "@odata.nextLink": next_url},
            {"value": [{"id": "during-baseline"}], "@odata.deltaLink": delta},
            {
                "value": [{"id": "deleted", "@removed": {"reason": "deleted"}}, {"id": "new"}],
                "@odata.deltaLink": delta,
            },
        ]
    )

    def fixture(request):
        assert request.method == "GET" and PREFER in request.headers["Prefer"]
        if request.url.path.endswith("/mailFolders/inbox"):
            return httpx.Response(200, json={"id": "fixture-folder"})
        return httpx.Response(200, json=next(phases))

    adapter = Graph(
        "fixture-client",
        "fixture-secret",
        "http://localhost",
        "consumers",
        Http(httpx.Client(transport=httpx.MockTransport(fixture))),
    )
    first = graph_page(adapter, {"access": "fixture"}, None, {}, 0)
    assert first.messages == () and first.more["url"] == next_url
    second = graph_page(adapter, {"access": "fixture"}, None, first.more, 0)
    assert second.messages == () and second.cursor == {"delta": delta, "inbox": "fixture-folder"}
    third = graph_page(adapter, {"access": "fixture"}, second.cursor, {}, 0)
    assert [r.key for r in third.messages] == ["new"] and third.messages[0].inbox_only


@pytest.mark.parametrize(
    "url",
    [
        "https://graph.microsoft.com.example.org/v1.0/me/mailFolders/inbox/messages/delta?a=b",
        "https://graph.microsoft.com/v1.0/me/messages?a=b",
        "https://graph.microsoft.com:443/v1.0/me/mailFolders/inbox/messages/delta?a=b",
    ],
)
def test_graph_rejects_untrusted_continuation(url):
    with pytest.raises(Unavailable, match="invalid_provider_response"):
        delta_link(url)


def test_graph_expired_delta_recovers_recent_rows_and_preserves_gap():
    root = "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages/delta"
    delta = root + "?$deltatoken=busy"
    replies = iter(
        [
            httpx.Response(410),
            httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "old", "receivedDateTime": "1970-01-01T00:00:05Z"},
                        {"id": "new", "receivedDateTime": "1970-01-01T00:00:55Z"},
                    ],
                    "@odata.deltaLink": delta,
                },
            ),
        ]
    )
    adapter = Graph(
        "fixture-client",
        "fixture-secret",
        "http://localhost",
        "consumers",
        Http(
            httpx.Client(
                transport=httpx.MockTransport(
                    lambda request: (
                        httpx.Response(200, json={"id": "fixture-folder"})
                        if request.url.path.endswith("/mailFolders/inbox")
                        else next(replies)
                    )
                )
            )
        ),
    )
    page = graph_page(adapter, {"access": "fixture"}, {"delta": delta}, {}, 50)
    assert page.gap == "graph_delta_expired"
    assert [r.key for r in page.messages] == ["new"]


def test_imap_uidnext_sparse_empty_and_validity(monkeypatch):
    from contextlib import nullcontext

    calls = []

    def uid(*args):
        calls.append(args)
        return "OK", [b"5 9 14"]

    client = SimpleNamespace(uid=uid)
    adapter = Imap({})
    monkeypatch.setattr(adapter, "open", lambda *_: nullcontext((client, 7, 10)))
    assert imap_page(adapter, {"profile": "fixture"}, None).cursor == {"validity": 7, "next": 10}
    assert not imap_page(adapter, {"profile": "fixture"}, {"validity": 7, "next": 10}).messages
    assert calls == []
    page = imap_page(adapter, {"profile": "fixture"}, {"validity": 7, "next": 7})
    assert calls == [("SEARCH", "UID", "7:9")]
    assert [ref.key for ref in page.messages] == ["7:9"]
    reset = imap_page(adapter, {"profile": "fixture"}, {"validity": 6, "next": 1})
    assert reset.gap == "imap_uidvalidity_reset" and reset.messages == ()


def test_idle_cancel_sends_done_and_only_exists_is_a_hint():
    writes, hints = [], []
    responses = iter((None, b"* 20 EXISTS"))
    client = SimpleNamespace(
        capabilities=("IDLE",),
        _new_tag=lambda: b"A1",
        send=writes.append,
        _get_response=lambda: next(responses),
        tagged_commands={b"A1": None},
        sock=SimpleNamespace(pending=lambda: 1),
        _command_complete=lambda *args: ("OK", []),
    )
    assert idle_wait(client, lambda: bool(hints), lambda: hints.append(True))
    assert writes == [b"A1 IDLE\r\n", b"DONE\r\n"] and hints == [True]
    client.capabilities = ()
    assert not idle_wait(client, lambda: True, lambda: pytest.fail("Unexpected hint"))


def test_page_rollback_keeps_cursor_and_refs_atomic(setup):
    monitor, _, _, _, cid, owner = setup
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid, "one")
    with monitor.db.begin() as conn:
        before = conn.execute(select(monitors.c.cursor)).scalar_one()
        conn.execute(update(monitors).values(next_sync=0))
    claim = monitor.claim_sync()
    assert claim is not None
    with pytest.raises(ValueError):
        monitor.commit_page(
            claim, Page((MessageRef("never-committed"),), {"history": float("nan")}), "fixture"
        )
    with monitor.db.connect() as conn:
        assert conn.execute(select(monitors.c.cursor)).scalar_one() == before
        assert len(conn.execute(select(jobs)).all()) == 1


def test_broker_retry_manual_duplicate_and_changed_content(setup):
    monitor, adapter, client, csrf, cid, owner = setup
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid, "one")

    def unavailable(*_):
        raise ConnectionError("fixture Redis failure")

    assert not monitor.dispatch(unavailable)
    with monitor.db.begin() as conn:
        assert conn.execute(select(jobs.c.state, jobs.c.error)).one() == (
            "pending",
            "broker_unavailable",
        )
        conn.execute(update(jobs).values(available_at=0))
    proc = Processor(monitor.svc)
    job = deliver(monitor)
    assert proc.process(*job) == "acquired"
    assert proc.process(*job) == "stale"
    handle = select_message(client, cid, csrf)
    assert monitor.svc.acquire(owner, cid, handle, False)["duplicate"]
    adapter.mime = HARMLESS + b"\r\nChanged test content."
    enqueue(monitor, cid, "one")
    assert proc.process(*deliver(monitor)) == "acquired"
    with monitor.db.connect() as conn:
        assert len(conn.execute(select(acquisitions)).all()) == 2
        assert conn.execute(select(results)).all() == []


def test_owner_stream_catchup_csrf_and_expiry(setup):
    monitor, _, client, csrf, cid, owner = setup
    assert client.post(api(f"{cid}/monitor/start"), json=ACTION).status_code == 403
    response = client.post(
        api(f"{cid}/monitor/start"), json=ACTION, headers={"X-Mailbox-CSRF": csrf}
    )
    assert response.status_code == 200 and response.json()["state"] == "initialising"
    path = "ws://localhost:8000" + api(f"{cid}/monitor/stream?after=0")
    with client.websocket_connect(path) as stream:
        assert stream.receive_json()["events"][0]["state"] == "initialising"
        durations = []
        for total in range(1, 6):
            enqueue(monitor, cid, "one")
            commit = time.perf_counter()
            assert stream.receive_json()["counts"]["pending"] == total
            durations.append(round((time.perf_counter() - commit) * 1000, 2))
        print(
            f"PHASE07_ASGI_REPLAY n=5 p50_ms={statistics.median(durations)} "
            f"p95_nearest_rank_ms={max(durations)}"
        )
    assert client.get(api(f"{cid}/monitor?after=1")).json()["events"]
    signin(client, "owner-b")
    assert client.get(api(f"{cid}/monitor")).status_code == 404
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect), client.websocket_connect(path):
        pytest.fail("Cross-owner WebSocket accepted")
    signin(client)
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect(path, headers={"Origin": "https://other.example.org"}),
    ):
        pytest.fail("Wrong-origin WebSocket accepted")
    with client.websocket_connect(path) as stream:
        stream.receive_json()
        monitor.svc.logout(client.cookies.get("email_owner_session"))
        with pytest.raises(WebSocketDisconnect):
            stream.receive_json()


def test_phase15_stream_capacity_recovers_after_disconnect(setup):
    from starlette.websockets import WebSocketDisconnect

    monitor, _, client, _, cid, _ = setup
    monitor.svc.config.stream_limit = 1
    path = "ws://localhost:8000" + api(f"{cid}/monitor/stream?after=0")
    with client.websocket_connect(path) as stream:
        assert stream.receive_json()["cursor"] == "0"
        with pytest.raises(WebSocketDisconnect) as blocked, client.websocket_connect(path):
            pytest.fail("The connection limit was not enforced")
        assert blocked.value.code == 1013
    with client.websocket_connect(path) as stream:
        assert stream.receive_json()["cursor"] == "0"


def test_pause_resume_disconnect_cancel_old_leases(setup):
    monitor, _, _, _, cid, owner = setup
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid, "one")
    delivery = deliver(monitor)
    monitor.control(owner, cid, "pause")
    assert monitor.claim_sync() is None
    with pytest.raises(Unavailable, match="monitor_inactive"):
        Processor(monitor.svc).process(*delivery)
    monitor.control(owner, cid, "resume")
    assert Processor(monitor.svc).process(*deliver(monitor)) == "acquired"
    enqueue(monitor, cid, "one")
    delivery = deliver(monitor)
    monitor.svc.disconnect(owner, cid)
    with pytest.raises(Unavailable, match="mailbox_disconnected"):
        Processor(monitor.svc).process(*delivery)
    assert monitor.view(owner, cid)["state"] == "disconnected"


def test_hint_replay_does_not_change_checkpoint_and_graph_requires_mapping(setup):
    monitor, _, _, _, cid, owner = setup
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid)
    with monitor.db.begin() as conn:
        row = conn.execute(select(monitors)).mappings().one()
        generation = row["generation"]
        before = row["cursor"]
        record_hint(monitor.svc, conn, cid, generation, "delivery-a", {"history": "999"})
        record_hint(monitor.svc, conn, cid, generation, "delivery-a", {"history": "998"})
        record_hint(monitor.svc, conn, cid, generation, "delivery-b", {"history": "1"})
        save_subscription(
            monitor.svc,
            conn,
            cid,
            generation,
            "graph",
            time.time() + 60,
            time.time() + 60,
            {"id": "graph-sub", "client_state": "known"},
        )
    with monitor.db.connect() as conn:
        assert len(conn.execute(select(hints)).all()) == 2
        assert conn.execute(select(monitors.c.cursor)).scalar_one() == before
        assert len(conn.execute(select(events)).all()) >= 1
    with pytest.raises(Unavailable, match="notification_denied"):
        graph_deliver(
            monitor.svc,
            {
                "value": [
                    {"subscriptionId": "graph-sub", "clientState": "wrong", "tenantId": "wrong"}
                ]
            },
        )


def test_gmail_ack_only_after_durable_hint_and_watch_does_not_advance(setup, monkeypatch):
    import base64
    import json

    from app.connectors.private import GmailNotifications
    from app.monitoring import notifications

    monitor, _, _, _, cid, owner = setup
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid)
    monitor.svc.config.gmail_notifications = GmailNotifications(
        topic="projects/fixture-project/topics/fixture-inbox",
        subscription="projects/fixture-project/subscriptions/fixture-sub",
        service_account_file="fixture.secret",
    )
    adapter = gmail_api(lambda _: httpx.Response(200, json={"emailAddress": "test@example.org"}))
    calls = []
    with monitor.db.connect() as conn:
        before = conn.execute(select(monitors.c.cursor)).scalar_one()

    def send(method, url, token, fields=None):
        assert method == "POST" and token == "fixture"
        calls.append(url)
        if url.endswith("/watch"):
            return {"historyId": "999", "expiration": str(int((time.time() + 86400) * 1000))}
        if url.endswith(":pull"):
            raw = json.dumps({"emailAddress": "test@example.org", "historyId": "777"}).encode()
            return {
                "receivedMessages": [
                    {
                        "ackId": "sample",
                        "message": {
                            "messageId": "sample",
                            "data": base64.b64encode(raw).decode(),
                        },
                    }
                ]
            }
        assert url.endswith(":acknowledge") and fields == {"ackIds": ["sample"]}
        with monitor.db.connect() as conn:
            assert len(conn.execute(select(hints)).all()) == 2
            assert conn.execute(select(monitors.c.cursor)).scalar_one() == before
        return {}

    monkeypatch.setattr(notifications, "request_json", send)
    for _ in range(2):
        notifications.gmail_notifications(
            monitor.svc,
            cid,
            1,
            adapter,
            "fixture",
            SimpleNamespace(token=lambda: "fixture"),
        )
    assert sum(x.endswith("/watch") for x in calls) == 1
    assert sum(x.endswith(":acknowledge") for x in calls) == 2


def test_graph_basic_delivery_binds_client_state_tenant_and_mailbox(setup):
    from app.connectors.contract import Identity
    from app.connectors.private import GraphNotifications

    monitor, _, client, _, _, owner = setup
    account = "dffeae21-e71b-4006-95a2-f66e930330f5"
    tenant = "408a8dcc-e71d-4ad1-86a9-d5454da6ef37"
    cid = monitor.svc.connected(owner, "graph", Identity(account, tenant), {"access": "fixture"})
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid)
    monitor.svc.config.graph_notifications = GraphNotifications(
        url="https://hooks.example.org/api/v1/provider-notifications/graph"
    )
    monitor.svc.config.graph_notification_requests_per_minute = 10
    with monitor.db.begin() as conn:
        save_subscription(
            monitor.svc,
            conn,
            cid,
            1,
            "graph",
            time.time() + 60,
            time.time() + 60,
            {"id": "graph-sub", "client_state": "graph-fixture-state"},
        )
    path = "/api/v1/provider-notifications/graph"
    challenge = client.post(path + "?validationToken=fixture%20token")
    assert challenge.status_code == 200 and challenge.text == "fixture token"
    notice = {
        "subscriptionId": "graph-sub",
        "tenantId": tenant,
        "clientState": "graph-fixture-state",
        "resource": f"Users/{account}/Messages/fictional-item",
        "changeType": "created",
    }
    assert client.post(path, json={"value": [notice]}).status_code == 202
    assert client.post(path, json={"value": [notice]}).status_code == 202
    assert client.post(path, json={"value": [dict(notice, clientState="wrong")]}).status_code == 403
    for _ in range(6):
        assert client.post(path, json={"value": [notice]}).status_code == 202
    throttled = client.post(path, json={"value": [notice]})
    assert throttled.status_code == 429 and int(throttled.headers["Retry-After"]) >= 1
    with monitor.db.connect() as conn:
        assert len(conn.execute(select(hints)).all()) == 1


def test_manual_and_automatic_share_versioned_advisory_without_private_content(setup):
    monitor, _, client, csrf, cid, owner = setup
    seen = []
    monitor.svc.config.research_enabled = True

    def analyse(raw):
        seen.append(raw == HARMLESS)
        return {
            "prediction": {
                "state": "RESEARCH_FLAG",
                "content": {"score": 0.8},
                "subject": "keep-secret-subject",
            }
        }

    monitor.svc.analyse = analyse
    handle = select_message(client, cid, csrf)
    manual = monitor.svc.acquire(owner, cid, handle, True)
    assert manual["analysis"]["prediction"]["state"] == "RESEARCH_FLAG"
    assert "keep-secret-subject" not in str(manual)
    monitor.control(owner, cid, "start", True)
    proc = Processor(monitor.svc)
    for _ in range(2):
        enqueue(monitor, cid, "one")
        assert proc.process(*deliver(monitor)) == "acquired"
    assert seen == [True]
    with monitor.db.connect() as conn:
        assert len(conn.execute(select(acquisitions)).all()) == 1
        assert len(conn.execute(select(results)).all()) == 1
        alert = conn.execute(select(events).where(events.c.kind == "alert")).mappings().one()
        assert alert["state"] == "RESEARCH_FLAG"
        assert "keep-secret-subject" not in str(alert)


def test_reauthorization_cancels_queued_work_and_clears_active_monitor(setup):
    monitor, _, _, _, cid, owner = setup
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid, "one")
    monitor.svc.invalidate(owner, cid, 1, Unavailable("reauthorization_required", 409))
    with monitor.db.connect() as conn:
        assert conn.execute(select(jobs.c.state)).scalar_one() == "cancelled"
    assert monitor.claim_sync() is None
    assert monitor.view(owner, cid)["state"] == "reauthorization_required"


def test_capped_recovery_preserves_previously_discovered_work(setup):
    monitor, _, _, _, cid, owner = setup
    monitor.control(owner, cid, "start")
    enqueue(monitor, cid, "one")
    with monitor.db.begin() as conn:
        conn.execute(update(monitors).values(next_sync=0))
    claim = monitor.claim_sync()
    assert claim is not None
    monitor.sync_error(claim, Unavailable("recovery_limit_reached", 409))
    assert monitor.view(owner, cid)["coverage_gap"] == "recovery_limit_reached"
    assert monitor.view(owner, cid)["next_sync"] is None
    with monitor.db.begin() as conn:
        conn.execute(update(monitors).values(next_sync=0))
    assert monitor.claim_sync() is None
    assert Processor(monitor.svc).process(*deliver(monitor)) == "acquired"
