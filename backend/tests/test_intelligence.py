"""Deterministic offline tests for Phase 12 indicators, feeds and reassessment."""

import json
import time
import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select, update
from test_connectors import api, app_state, finish, get_id, select_message, signin, start
from test_multi_account import connect, owner_for

from app import attachments
from app.connectors.schema import acquisitions, connections
from app.intelligence import providers, refresh, store
from app.intelligence.indicators import normalize, observed
from app.intelligence.providers import AbuseIPDB, FeedError, Finding, URLhaus
from app.intelligence.schema import findings, revisions, schedule, sightings
from app.monitoring.schema import results

FIXTURES = (app_state,)


@pytest.mark.parametrize(
    ("kind", "literal", "expected"),
    [
        ("url", "HTTPS://Example.Org.:443/A?x=1#fragment", "https://example.org/A?x=1"),
        ("url", "http://[::ffff:8.8.8.8]:80", "http://8.8.8.8/"),
        ("domain", "Bücher.Example.", "xn--bcher-kva.example"),
        ("ip", "2001:4860:0000::8888", "2001:4860::8888"),
        ("ip", "8.8.4.4", "8.8.4.4"),
        ("sha256", "A" * 64, "a" * 64),
    ],
)
def test_normalization(kind, literal, expected):
    indicator = normalize(kind, literal)
    assert (indicator.original, indicator.value) == (literal, expected)


@pytest.mark.parametrize(
    ("kind", "literal"),
    [
        ("domain", "example.org:443"),
        ("domain", "999.123"),
        ("ip", "127.0.0.1"),
        ("ip", "192.0.2.1"),
        ("ip", "fc00::1"),
        ("ip", "fe80::1%eth0"),
        ("sha256", "g" * 64),
        ("url", "https://u:p@example.org/"),
        ("url", "http://127.0.0.1"),
        ("url", "https://example.org/\\x"),
        ("url", "file:///example"),
        ("url", "https://example.org/\n"),
    ],
)
def test_invalid_indicator(kind, literal):
    with pytest.raises(ValueError):
        normalize(kind, literal)


def test_attachment_and_message_deduplication():
    scan = {
        "status": "observed",
        "parts": [{"part": "1", "sha256": "a" * 64}],
        "urls": [{"part": "1", "method": "ocr", "status": "normalized", "host": "8.8.8.8"}],
    }
    occurrences = observed(("https://example.org", "https://example.org/#fragment"), scan)
    assert [(item.kind, item.value) for item, _ in occurrences] == [
        ("url", "https://example.org/"),
        ("domain", "example.org"),
        ("sha256", "a" * 64),
        ("ip", "8.8.8.8"),
    ]


def test_feeds_validate_and_bound_data(monkeypatch):
    def fixture(host, path, headers):
        if host == "urlhaus-api.abuse.ch":
            assert path == "/v2/files/exports/fixture-key/recent.csv"
            return (
                '# fixture\n"41","2026-12-20 00:00:00","https://example.org/a","online",'
                '"","malware_download","","https://ignored.example/id","reporter"\n'
            )
        assert host == "api.abuseipdb.com" and path == "/api/v2/blacklist?limit=1000"
        assert headers["Key"] == "fixture-key"
        return json.dumps(
            {
                "meta": {"generatedAt": "2026-12-20T00:00:00Z"},
                "data": [
                    {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 100},
                    {"ipAddress": "127.0.0.1", "abuseConfidenceScore": 100},
                ],
            }
        )

    monkeypatch.setattr(providers, "download", fixture)
    now = datetime(2026, 12, 20, 0, 10, tzinfo=UTC).timestamp()
    [url] = URLhaus().fetch("fixture-key", now)
    [ip] = AbuseIPDB().fetch("fixture-key", now)
    assert (url.classification, url.score, url.reference) == ("malicious", None, "41")
    assert (ip.indicator.value, ip.score, ip.observed) == ("8.8.8.8", 100, None)
    monkeypatch.setattr(providers, "download", lambda *args: '{"data":[]}')
    for adapter in (URLhaus(), AbuseIPDB()):
        with pytest.raises(FeedError, match="invalid_response"):
            adapter.fetch("fixture-key", now)
        with pytest.raises(FeedError, match="credential_unavailable"):
            adapter.fetch("secret/redirect", now)


@pytest.mark.parametrize(
    ("status", "exception", "expected"),
    [
        (401, None, "authentication_failed"),
        (403, None, "authentication_failed"),
        (429, None, "rate_limited"),
        (302, None, "provider_unavailable"),
        (502, None, "provider_unavailable"),
        (200, TimeoutError(), "timeout"),
        (200, OSError(), "provider_unavailable"),
        (200, None, "response_limit"),
    ],
)
def test_transport_fail_closed(monkeypatch, status, exception, expected):
    class HTTPS:
        def __init__(self, host, **kwargs):
            assert host == "api.abuseipdb.com" and kwargs["timeout"] == 5
            self.status = status

        def request(self, method, path, headers):
            assert method == "GET"
            if exception:
                raise exception

        def getresponse(self):
            return self

        def getheader(self, name, default):
            return "800" if name == "Retry-After" else default

        def close(self):
            pass

        def read1(self, size):
            return b"excess"

    monkeypatch.setattr(providers.http.client, "HTTPSConnection", HTTPS)
    monkeypatch.setattr(providers, "BODY_LIMIT", 2)
    with pytest.raises(FeedError, match=expected) as caught:
        AbuseIPDB().fetch("fixture-key", time.time())
    assert caught.value.retry == (800 if status == 429 else 0)


def seed(conn, cid, owner="owner-a"):
    aid = uuid.uuid4().hex
    conn.execute(
        connections.insert().values(
            id=cid,
            owner=owner,
            provider="gmail",
            account=cid,
            tenant="same",
            status="connected",
            generation=1,
            cooldown=0,
        )
    )
    conn.execute(
        acquisitions.insert().values(
            id=aid,
            connection=cid,
            message_key=cid,
            digest=cid,
            acquired_at="2026-12-20T00:00:00+00:00",
            byte_count=100,
            parser_version="1",
            representation="fixture",
        )
    )
    return aid


def test_retro_history_scope_and_retry(app_state, monkeypatch):
    svc, _, _ = app_state
    one, two, other = ("a" * 32, "b" * 32, "c" * 32)
    now = time.time()
    link = "https://example.net/fixture?private=secret"
    indicator = normalize("url", link)
    key = svc.vault.intelligence_key(indicator.kind, indicator.value)
    with svc.db.begin() as conn:
        aid = seed(conn, one)
        second = seed(conn, two)
        outsider = seed(conn, other, "owner-b")
        assert store.capture(conn, svc, one, 1, aid, (link,), None) is None
        for cid, acquisition in ((one, aid), (two, second), (other, outsider)):
            store.capture(conn, svc, cid, 1, acquisition, (link, link), None, manual=True)
        conn.execute(
            results.insert().values(
                acquisition=aid,
                version="frozen",
                state="BELOW_RESEARCH_THRESHOLD",
                observations={},
                recorded_at=now,
            )
        )
        local = Finding(indicator, "benign", reference="case")
        assert store.ingest(conn, svc, "owner-a", "local", [local, local], now, 500) == 1
        assert store.ingest(conn, svc, "owner-a", "local", [local], now + 1, 500) == 0
        assert conn.execute(select(func.count()).select_from(sightings)).scalar_one() == 6
    with monkeypatch.context() as temp:

        def fail(*args):
            raise RuntimeError("fixture rollback")

        temp.setattr(store, "assess_sighting", fail)
        with pytest.raises(RuntimeError, match="fixture rollback"):
            store.reconcile(svc, now)
    with svc.db.connect() as conn:
        assert conn.execute(select(findings.c.cursor)).scalar_one() == 0
    assert store.reconcile(svc, now)
    assert not store.reconcile(svc, now)
    with svc.db.begin() as conn:
        assert conn.execute(select(func.count()).select_from(revisions)).scalar_one() == 2
        shared = Finding(indicator, "malicious", reference="111")
        store.ingest(conn, svc, store.SHARED, "urlhaus", [shared], now + 2, 300)
        assert (
            store.assessment(store.current(conn, "owner-a", "url", key), now + 3)["state"]
            == "conflicting"
        )
        assert (
            store.assessment(store.current(conn, "owner-b", "url", key), now + 3)["state"]
            == "malicious"
        )
        assert (
            store.assessment(store.current(conn, "owner-b", "url", key), now + 303)["state"]
            == "stale"
        )
        assert store.assessment([], now, unavailable=True)["state"] == "unavailable"
        assert store.assessment([], now)["state"] == "unknown"
    assert store.reconcile(svc, now + 3)
    assert not store.reconcile(svc, now + 3)
    with svc.db.connect() as conn:
        history = list(conn.execute(select(revisions).order_by(revisions.c.id)).mappings())
        assert len(history) == 5
        assert [row["state"] for row in history[:2]] == ["benign", "benign"]
        assert [row["state"] for row in history[2:]] == [
            "conflicting",
            "conflicting",
            "malicious",
        ]
        assert history[2]["prior_state"] == "benign"
        assert history[2]["ml_state"] == "BELOW_RESEARCH_THRESHOLD"
        assert conn.execute(select(results.c.version)).scalar_one() == "frozen"


def test_scheduler_cache_failure_and_recovery(app_state, monkeypatch):
    svc, _, _ = app_state
    config = refresh.Source("fixture-secret", 300, 1200)
    calls = []

    def fetch(self, key, now):
        calls.append(1)
        if len(calls) > 1:
            raise FeedError("rate_limited", 900)
        return [Finding(normalize("url", "https://example.org"), "malicious")]

    monkeypatch.setattr(URLhaus, "fetch", fetch)
    refresh.refresh(svc, "urlhaus", config)
    refresh.refresh(svc, "urlhaus", config)
    assert calls == [1]
    with svc.db.begin() as conn:
        conn.execute(update(schedule).where(schedule.c.source == "urlhaus").values(due=0))
        token = refresh.claim(conn, refresh.MAINTENANCE, 100)
        assert refresh.claim(conn, refresh.MAINTENANCE, 101) is None
    assert token and refresh.begin(svc, refresh.MAINTENANCE, token, 102)
    assert not refresh.begin(svc, refresh.MAINTENANCE, token, 103)
    with svc.db.begin() as conn:
        assert refresh.claim(conn, refresh.MAINTENANCE, 253) not in (None, token)
    refresh.refresh(svc, "urlhaus", config)
    with svc.db.connect() as conn:
        row = conn.execute(select(schedule).where(schedule.c.source == "urlhaus")).mappings().one()
        assert row["status"] == "rate_limited" and row["due"] >= row["last_success"] + 900
        assert conn.execute(select(findings.c.classification)).scalar_one() == "malicious"


def test_api_sighting_hunt_export_and_owner_isolation(app_state):
    svc, adapter, client = app_state
    endpoint = api("intelligence/")
    assert client.get(endpoint + "status").status_code == 401
    headers = {"X-Mailbox-CSRF": signin(client)}
    assert client.get(endpoint + "status").json()["providers"]["urlhaus"]["status"] == "disabled"
    finish(client, start(client, headers["X-Mailbox-CSRF"]), code="fixture")
    cid = get_id(client)
    cname = connect(svc, owner_for(svc, client), "second")
    assert client.get(endpoint + "consent/" + cid).json() == {"enabled": False}
    assert (
        client.post(
            endpoint + "consent/" + cid,
            headers=headers,
            json={"enabled": True, "test_account": True},
        ).status_code
        == 200
    )
    link = "https://example.org/a?private=fixture-secret"
    adapter.mime = b"Subject: Fixture\r\nContent-Type: text/plain\r\n\r\n" + link.encode()
    handle = select_message(client, cid, headers["X-Mailbox-CSRF"])
    acquired = client.post(
        api(f"{cid}/acquire"), headers=headers, json={"handle": handle, "intelligence": True}
    ).json()
    aid = acquired["intelligence"]["acquisition"]
    with svc.db.begin() as conn:
        other_aid = uuid.uuid4().hex
        conn.execute(
            acquisitions.insert().values(
                id=other_aid,
                connection=cname,
                message_key="test",
                digest="test",
                acquired_at="2026-12-20T00:00:00+00:00",
                byte_count=10,
                parser_version="1",
                representation="fixture",
            )
        )
        store.capture(conn, svc, cname, 1, other_aid, (link,), None, manual=True)
    indicator = {"kind": "url", "value": link}
    invalid = client.post(endpoint + "hunt", headers=headers, json={**indicator, "limit": 101})
    assert invalid.status_code == 422 and "fixture-secret" not in invalid.text
    assert client.post(endpoint + "export", json={}).status_code == 403
    response = client.post(
        endpoint + "findings",
        headers=headers,
        json={**indicator, "classification": "malicious", "reference": "case-1"},
    )
    assert response.json() == {"changed": 1}
    assert store.reconcile(svc, time.time())
    page = client.post(endpoint + "hunt", headers=headers, json={**indicator, "limit": 1}).json()
    assert page["next_after"] == page["matches"][0]["id"]
    rest = client.post(
        endpoint + "hunt", headers=headers, json={**indicator, "after": page["next_after"]}
    ).json()
    assert rest["matches"][0]["mailbox"] != page["matches"][0]["mailbox"]
    assert client.get(endpoint + "history/" + aid).json()["revisions"][0]["state"] == "malicious"
    for format in ("json", "csv"):
        output = client.post(endpoint + "export", headers=headers, json={"format": format})
        assert output.status_code == 200 and "example[.]org" in output.text
        assert "fixture-secret" not in output.text and cid not in output.text
    client.cookies.clear()
    other = {"X-Mailbox-CSRF": signin(client, "owner-b")}
    assert client.get(endpoint + "history/" + aid).status_code == 404
    assert (
        client.post(
            endpoint + "hunt", headers=other, json={**indicator, "mailbox": cid}
        ).status_code
        == 404
    )
    assert client.post(endpoint + "hunt", headers=other, json=indicator).json()["matches"] == []
    assert client.post(endpoint + "export", headers=other, json={}).json()["findings"] == []


def test_historical_index_uses_only_selected_structured_sources(app_state):
    svc, _, client = app_state
    cid = "b" * 32
    rid = "c" * 32
    file_hash = "d" * 64
    with svc.db.begin() as conn:
        aid = seed(conn, cid)
        attachments.save(
            conn,
            svc,
            cid,
            aid,
            1,
            {
                "status": "observed",
                "parts": [{"part": "1", "sha256": file_hash}],
                "urls": [],
            },
            False,
        )
        rid = conn.execute(select(attachments.results.c.id)).scalar_one()
    headers = {"X-Mailbox-CSRF": signin(client)}
    endpoint = api("intelligence/")
    query = {"kind": "sha256", "value": file_hash}
    assert client.post(endpoint + "hunt", headers=headers, json=query).json()["matches"] == []
    body = {"attachment_result": rid, "test_account": True}
    path = endpoint + f"history/{aid}/index"
    assert client.post(path, headers=headers, json=body).json()["count"] == 1
    assert client.post(path, headers=headers, json=body).json()["count"] == 1
    data = client.post(endpoint + "hunt", headers=headers, json=query).json()
    assert len(data["matches"]) == 1 and data["matches"][0]["acquisition"] == aid
    client.cookies.clear()
    unrelated = {"X-Mailbox-CSRF": signin(client, "owner-b")}
    assert client.post(path, headers=unrelated, json=body).status_code == 404
