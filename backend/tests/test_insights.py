"""Deterministic graph, mailbox, privacy and model contract tests."""

import time
from datetime import UTC, datetime

import pytest
from sqlalchemy import func, select, update
from test_connectors import api, app_state, finish, get_id, select_message, signin, start
from test_intelligence import seed
from test_multi_account import owner_for

from app.connectors.contract import Acquired
from app.connectors.schema import acquisitions
from app.features import parse_message
from app.insights import analysis, store
from app.insights.analysis import DAY, Email, behavior, campaigns
from app.insights.features import snapshot
from app.insights.schema import anomalies, leads, preferences, samples
from app.intelligence.indicators import normalize
from app.intelligence.providers import Finding
from app.intelligence.store import ingest
from app.monitoring.schema import results

FIXTURES = (app_state,)
URL = "https://example.org/harmless?fixture=private-marker"
BODY = b"Quarterly finance verification needs approval before releasing the signed payment records."


def message(sender="sample@example.net", url=URL):
    return (
        (
            f"From: {sender}\r\nTo: recipient@example.net\r\nSubject: Asset Review\r\n"
            "Message-ID: <sample@example.net>\r\nContent-Type: text/plain\r\n\r\n"
        ).encode()
        + BODY
        + b"\r\n"
        + url.encode()
    )


def sample(number, *, day=0, intel=None, iocs=(), sender="sender", **fields):
    defaults = dict(
        sender=sender,
        domain="example.org",
        reply=None,
        recipients=["recipient"],
        thread=[],
        subject=["s1", "s2"],
        body=["a", "b", "c", "d", "e"],
        url_count=0,
        attachment_count=0,
        attachment_types=[],
        attachment_bytes=0,
        indicators=list(iocs),
    )
    return Email(str(number), 1700000000 + day * DAY, defaults | fields, intel or {}, {})


@pytest.mark.parametrize("kind", ["url", "sha256"])
def test_exact_malicious_match_has_traceable_strong_edge(kind):
    key = (kind, "same")
    ioc = (*key, "fixture")
    rows = [sample(1, iocs=[ioc], intel={key: [4]}), sample(2, iocs=[ioc], intel={key: [4]})]
    [lead] = campaigns(rows, 0.65)
    assert lead["members"] == ["1", "2"]
    assert lead["severity"] == "medium"
    [edge] = lead["links"]
    assert edge[2]["matches"] == [{"kind": kind, "key": "same", "findings": [4]}]
    assert campaigns([rows[0], sample(3, day=8, iocs=[ioc], intel={key: [4]})], 0.65) == []


def test_template_needs_context_and_shared_infrastructure_is_insufficient():
    ip = ("ip", "cloud")
    field = (*ip, "link")
    assert campaigns([sample(1, iocs=[field]), sample(2, iocs=[field])], 0.65) == []

    def row(number, sender, intel):
        return sample(number, iocs=[field], intel=intel, sender=sender)

    assert campaigns([row(1, "a", {ip: [1]}), row(2, "b", {ip: [1]})], 0.65) == []
    assert campaigns([row(1, None, {ip: [1]}), row(2, None, {ip: [1]})], 0.65) == []
    [lead] = campaigns([row(1, "a", {ip: [1]}), row(2, "a", {})], 0.65)
    assert lead["links"][0][2]["strength"] == "corroborated"
    assert lead["severity"] == "low"


def test_snapshot_separates_values_and_filters_invalid_ip():
    raw = message(url="https://127.0.0.1/a")
    parsed = parse_message(raw)

    def digest(purpose, value):
        return store.identity(purpose, value)

    data = snapshot(
        raw, parsed, None, digest, digest, campaigns=True, behavior=False, links=parsed.links
    )
    assert data["sender"] and data["domain"] == "example.net" and data["thread"]
    assert not data["indicators"] and data["attachment_count"] is None
    assert not data["recipients"] and "recipient@example.net" not in repr(data)
    assert "Quarterly finance" not in repr(data)


def test_behavior_cold_start_prior_only_rules_and_model():
    cold, alerts = behavior([sample(1, sender=None, url_count=None)], True)
    assert cold["observation_state"] == cold["model"] == "insufficient_history"
    assert not alerts and cold["attachment_samples"] == 1
    normal = [sample(i, day=i // 4, sender=f"sender-{i % 4}", url_count=i % 3) for i in range(40)]
    tail = [
        sample(
            90 + i,
            day=10,
            sender="new" if i == 0 else "sender-1",
            attachment_count=1,
            attachment_types=["binary"],
            attachment_bytes=500000,
            url_count=55,
        )
        for i in range(11)
    ]
    profile, findings = behavior(normal + tail, True)
    assert profile["model"] == "ready" and profile["model_samples"] >= 32
    assert profile["samples"] == 51
    names = {finding["category"] for finding in findings}
    assert {"new_sender_attachment", "volume_burst", "model_outlier"} <= names
    assert behavior(normal + tail, True) == (profile, findings)


def test_acquisition_projection_review_and_isolation(app_state):
    svc, adapter, client = app_state
    root = api("insights/")
    assert client.get(root + "a" * 32 + "/profile").status_code == 401
    csrf = signin(client)
    headers = {"X-Mailbox-CSRF": csrf}
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    route = root + cid
    assert client.get(route + "/profile").json()["campaigns"] is False
    config = {"campaigns": True, "behavior": True, "test_account": True}
    assert client.post(route + "/consent", json=config).status_code == 403
    assert client.post(route + "/consent", headers=headers, json=config).status_code == 200
    owner = owner_for(svc, client)
    now = time.time()
    adapter.mime = message()
    handle = select_message(client, cid, csrf)
    assert client.post(api(cid + "/acquire"), headers=headers, json={"handle": handle}).is_success
    with svc.db.begin() as conn:
        [first] = conn.execute(select(acquisitions.c.id)).scalars()
        # Another genuinely parsed fixture acquisition with a different provider message key.
        parsed = parse_message(adapter.mime)
        second = "d" * 32
        conn.execute(
            acquisitions.insert().values(
                id=second,
                connection=cid,
                message_key="second",
                digest="fixture",
                acquired_at=datetime.fromtimestamp(now, UTC).isoformat(),
                parser_version="1",
                representation="fixture",
                byte_count=len(adapter.mime),
            )
        )
        store.capture(
            conn,
            svc,
            cid,
            1,
            second,
            Acquired(adapter.mime, None, "fixture"),
            parsed,
            parsed.links or (),
            None,
            context={},
        )
        ingest(
            conn, svc, owner.name, "local", [Finding(normalize("url", URL), "malicious")], now, 300
        )
        conn.execute(
            results.insert().values(
                acquisition=first,
                version="locked",
                state="BELOW_RESEARCH_THRESHOLD",
                observations={},
                recorded_at=now,
            )
        )
    assert store.refresh(svc, now + 1)
    [lead] = client.get(route + "/campaigns").json()["items"]
    campaign = route + "/campaigns/" + lead["id"]
    detail = client.get(campaign).json()
    assert len(detail["timeline"]) == 2 and len(detail["graph"]["links"]) == 1
    assert "private-marker" not in repr(detail) and "sample@example.net" not in repr(detail)
    assert any(item["kind"] == "sender" for item in detail["graph"]["nodes"])
    assert client.get(route + "/profile").json()["baseline"]["model"] == "insufficient_history"
    assert (
        client.post(campaign + "/review", headers=headers, json={"status": "dismissed"}).json()[
            "status"
        ]
        == "dismissed"
    )
    assert client.post(
        campaign + "/notes", headers=headers, json={"text": "Fixture review"}
    ).is_success
    assert (
        client.post(
            route + "/campaign-search", headers=headers, json={"kind": "url", "value": URL}
        ).json()["items"][0]["id"]
        == lead["id"]
    )
    with svc.db.begin() as conn:
        conn.execute(update(preferences).values(due=0))
    assert store.refresh(svc, now + 2)
    with svc.db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(leads)).scalar_one() == 1
        assert conn.execute(select(leads.c.status)).scalar_one() == "dismissed"
        assert conn.execute(select(func.count()).select_from(samples)).scalar_one() == 2
        assert conn.execute(select(results.c.version)).scalar_one() == "locked"
    client.cookies.clear()
    other = {"X-Mailbox-CSRF": signin(client, "owner-b")}
    assert client.get(campaign).status_code == 404
    assert (
        client.post(campaign + "/review", headers=other, json={"status": "confirmed"}).status_code
        == 404
    )
    assert client.get(route + "/profile").status_code == 404
    assert client.get(route + "/anomalies").status_code == 404


def test_failed_refresh_retry_and_behavior_review(app_state, monkeypatch):
    svc, _, client = app_state
    headers = {"X-Mailbox-CSRF": signin(client)}
    owner = owner_for(svc, client)
    now = time.time()
    cid = "a" * 32
    with svc.db.begin() as conn:
        aid = seed(conn, cid, owner.name)
    store.configure(
        svc,
        owner,
        cid,
        dict(campaigns=False, behavior=True, rules=True, window_days=30, similarity=0.65),
    )
    with monkeypatch.context() as patch:

        def fail(*args):
            raise RuntimeError("fixture error")

        patch.setattr(store, "dataset", fail)
        assert store.refresh(svc, now + 1)
    with svc.db.connect() as conn:
        assert conn.execute(select(preferences.c.status)).scalar_one() == "retrying"
    assert not store.refresh(svc, now + 2)
    assert store.refresh(svc, now + 65)
    assert not store.refresh(svc, now + 66)
    route = api("insights/" + cid + "/anomalies")
    rid = "b" * 32
    anomaly = dict(email=aid, explanation="Fixture", observed=2, expected=1, strength="advisory")
    with svc.db.begin() as conn:
        conn.execute(
            anomalies.insert().values(
                id=rid,
                mailbox=cid,
                generation=1,
                acquisition=aid,
                category="volume_burst",
                detected=now,
                payload=svc.vault.seal("insight_anomaly", rid, anomaly),
            )
        )
    assert client.post(
        route + f"/{rid}/review", headers=headers, json={"status": "false_positive"}
    ).is_success
    assert (
        client.get(route + "?status=false_positive").json()["items"][0]["status"]
        == "false_positive"
    )


def test_phase12_history_index_contains_only_retained_indicators(app_state):
    from app.intelligence.store import capture

    svc, _, client = app_state
    headers = {"X-Mailbox-CSRF": signin(client)}
    owner = owner_for(svc, client)
    cid = "a" * 32
    with svc.db.begin() as conn:
        aid = seed(conn, cid, owner.name)
        capture(conn, svc, cid, 1, aid, (URL,), None, manual=True)
    store.configure(
        svc,
        owner,
        cid,
        dict(campaigns=True, behavior=True, rules=True, window_days=30, similarity=0.65),
    )
    path = api(f"insights/{cid}/history/{aid}")
    reply = client.post(path, headers=headers, json={"test_account": True})
    assert reply.json() == {"status": "indexed", "count": 2}
    assert (
        client.post(path, headers=headers, json={"test_account": True}).json()["status"]
        == "already_indexed"
    )
    with svc.db.connect() as conn:
        stored = conn.execute(select(samples)).mappings().one()
        assert stored["legacy"] and not stored["behavior"]
        data = svc.vault.open("insight_sample", f"{cid}:1:{aid}", stored["payload"])
        assert not data["features"]["body"] and data["features"]["sender"] is None
        assert "private-marker" not in repr(data)
    assert analysis.MIN_HISTORY == 32
