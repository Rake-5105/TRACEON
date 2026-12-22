"""Local response security tests using harmless mail and separate fixture owners."""

import time

import pytest
from sqlalchemy import insert, select, update
from test_connectors import api, app_state, finish, get_id, select_message, signin, start
from test_evidence import EML, workspace

from app.connectors.audit import audit_events
from app.connectors.schema import acquisitions
from app.evidence.schema import blobs, events, objects
from app.intelligence.indicators import normalize
from app.intelligence.providers import Finding
from app.intelligence.schema import preferences as intelligence
from app.intelligence.store import capture, ingest
from app.monitoring.schema import results
from app.response.recommend import decide
from app.response.schema import journal, quarantine, requests

_FIXTURE = app_state
NOTE = {"reason": "Fixture review"}


def connected(client):
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    handle = select_message(client, cid, csrf)
    headers = {"x-mailbox-csrf": csrf}
    acquired = client.post(api(f"{cid}/acquire"), headers=headers, json={"handle": handle})
    assert acquired.status_code == 200
    return cid, headers, handle


def post(client, root, headers, path, data=None):
    return client.post(root + path, headers=headers, json=NOTE if data is None else data)


def proposed(client, root, headers, aid, action="quarantine", nonce="a"):
    return post(
        client, root, headers, f"/requests/{aid}", {**NOTE, "action": action, "nonce": nonce * 32}
    )


@pytest.mark.parametrize(
    ("verdict", "intel", "block", "held", "dismissed", "expected"),
    [
        (None, set(), False, False, False, ("unknown", "escalate")),
        ("BELOW_RESEARCH_THRESHOLD", set(), False, False, False, ("low", "monitor")),
        ("RESEARCH_FLAG", set(), False, False, False, ("suspicious", "investigate")),
        ("RESEARCH_FLAG", {"benign"}, False, False, False, ("uncertain", "escalate")),
        (None, {"malicious"}, False, False, True, ("high", "recommend_quarantine")),
        (None, {"malicious", "benign"}, True, False, True, ("uncertain", "escalate")),
        (None, set(), False, True, True, ("low", "restore")),
    ],
)
def test_recommendation_does_not_treat_missing_or_conflicting_data_as_benign(
    verdict,
    intel,
    block,
    held,
    dismissed,
    expected,
):
    assert decide(verdict, intel, block, False, held, dismissed)[:2] == expected


def test_quarantine_restore_approval_and_evidence_identity(app_state):
    svc, adapter, client = app_state
    cid, headers, handle = connected(client)
    with svc.db.connect() as conn:
        original = conn.execute(select(acquisitions)).mappings().one()
    aid = original["id"]
    root = api(f"response/{cid}")
    preview = client.get(f"{root}/preview/{aid}?action=quarantine").json()
    assert preview["dry_run"] and not preview["changes_provider_mailbox"]
    assert not preview["provider_quarantine_available"]
    assert proposed(client, root, headers, aid).status_code == 409
    assert post(client, root, headers, "/policy", {"mode": "dry_run"}).status_code == 200
    assert proposed(client, root, headers, aid).status_code == 409
    assert post(client, root, headers, "/policy", {"mode": "approval"}).status_code == 200
    rid = proposed(client, root, headers, aid).json()["id"]
    assert proposed(client, root, headers, aid).json()["id"] == rid
    assert proposed(client, root, headers, aid, nonce="b").status_code == 409
    assert post(client, root, headers, f"/requests/{rid}/execute").status_code == 409
    assert post(client, root, headers, f"/requests/{rid}/approve").json()["status"] == "approved"
    assert post(client, root, headers, f"/requests/{rid}/execute").json()["status"] == "succeeded"
    assert post(client, root, headers, f"/requests/{rid}/execute").json()["status"] == "succeeded"
    assert (
        client.post(api(f"{cid}/acquire"), headers=headers, json={"handle": handle}).json()[
            "error"
        ]["code"]
        == "message_locally_quarantined"
    )
    snapshot = client.get(root).json()
    assert len(snapshot["quarantine"]) == 1
    assert sum(item["action"] == "response_execute" for item in snapshot["history"]) == 1
    page = client.get(root + "/history", params={"limit": 2, "acquisition": aid}).json()
    after = client.get(
        root + "/history",
        params={
            "limit": 2,
            "acquisition": aid,
            "before": page["next_before"],
        },
    ).json()
    assert len(page["items"]) == 2
    assert len(after["items"]) == 1 and after["next_before"] is None
    assert {item["id"] for item in page["items"]}.isdisjoint(item["id"] for item in after["items"])
    restore = proposed(client, root, headers, aid, "restore", "c").json()["id"]
    assert post(client, root, headers, f"/requests/{restore}/approve").status_code == 200
    assert post(client, root, headers, f"/requests/{restore}/execute").status_code == 200
    assert not client.get(root).json()["quarantine"]
    assert (
        client.post(api(f"{cid}/acquire"), headers=headers, json={"handle": handle}).status_code
        == 200
    )
    with svc.db.connect() as conn:
        assert conn.execute(select(acquisitions)).mappings().one() == original
        assert conn.scalar(select(quarantine.c.active)) is False
    assert adapter.exchanges == 1


def test_policy_revocation_expired_approval_and_cross_owner_denial(app_state):
    svc, _, client = app_state
    cid, headers, _ = connected(client)
    with svc.db.connect() as conn:
        aid = conn.scalar(select(acquisitions.c.id))
    root = api(f"response/{cid}")
    post(client, root, headers, "/policy", {"mode": "approval", "separate_approver": True})
    rid = proposed(client, root, headers, aid).json()["id"]
    assert post(client, root, headers, f"/requests/{rid}/approve").status_code == 403
    post(client, root, headers, "/policy", {"mode": "approval"})
    assert post(client, root, headers, f"/requests/{rid}/approve").status_code == 409
    rid = proposed(client, root, headers, aid, nonce="b").json()["id"]
    assert post(client, root, headers, f"/requests/{rid}/approve").status_code == 200
    svc.config.owner_roles["owner-a"] = "VIEWER"
    assert post(client, root, headers, f"/requests/{rid}/execute").status_code == 403
    svc.config.owner_roles["owner-a"] = "SECURITY_ANALYST"
    assert post(client, root, headers, "/policy", {"mode": "approval"}).status_code == 403
    with svc.db.begin() as conn:
        conn.execute(update(requests).where(requests.c.id == rid).values(expires=time.time() - 1))
    assert post(client, root, headers, f"/requests/{rid}/execute").status_code == 409
    other = {"x-mailbox-csrf": signin(client, "owner-b")}
    assert client.get(root).status_code == 404
    assert post(client, root, other, f"/requests/{rid}/execute").status_code == 404
    with svc.db.connect() as conn:
        assert conn.scalar(select(quarantine.c.acquisition)) is None


def test_failure_to_persist_durable_audit_rolls_back_quarantine(app_state):
    svc, _, client = app_state
    cid, headers, _ = connected(client)
    with svc.db.connect() as conn:
        aid = conn.scalar(select(acquisitions.c.id))
    root = api(f"response/{cid}")
    post(client, root, headers, "/policy", {"mode": "approval"})
    rid = proposed(client, root, headers, aid).json()["id"]
    assert post(client, root, headers, f"/requests/{rid}/approve").status_code == 200
    with svc.db.begin() as conn:
        audit_events.drop(conn)
    denied = post(client, root, headers, f"/requests/{rid}/execute")
    assert denied.status_code == 500
    assert "mailbox_security_audit" not in denied.text
    with svc.db.connect() as conn:
        assert conn.scalar(select(quarantine.c.acquisition)) is None
        assert conn.scalar(select(requests.c.status)) == "approved"
        assert "response_execute" not in conn.execute(select(journal.c.action)).scalars().all()


def test_incident_feedback_and_exact_opt_in_indicators(app_state):
    svc, _, client = app_state
    cid, headers, _ = connected(client)
    root = api(f"response/{cid}")
    with svc.db.begin() as conn:
        first = dict(conn.execute(select(acquisitions)).mappings().one())
        aid = first["id"]
        related = "c" * 32
        conn.execute(
            insert(acquisitions).values({**first, "id": related, "message_key": "fixture-two"})
        )
        conn.execute(
            insert(results).values(
                acquisition=aid,
                version="synthetic",
                state="RESEARCH_FLAG",
                observations={"fusion": {"score": 0.9, "threshold": 0.8}},
                recorded_at=time.time(),
            )
        )
    advice = client.get(f"{root}/recommendations/{aid}").json()
    assert advice["experimental"] and advice["suggest_incident"]
    assert (
        post(
            client,
            root,
            headers,
            f"/incidents/{aid}",
            {
                **NOTE,
                "status": "resolved",
                "severity": "low",
            },
        ).status_code
        == 409
    )
    for state in ("open", "investigating", "false_positive"):
        assert (
            post(
                client,
                root,
                headers,
                f"/incidents/{aid}",
                {**NOTE, "status": state, "severity": "low"},
            ).status_code
            == 200
        )
    assert (
        post(
            client,
            root,
            headers,
            f"/feedback/{aid}",
            {
                **NOTE,
                "classification": "false_positive",
            },
        ).status_code
        == 200
    )
    assert post(client, root, headers, f"/incidents/{aid}/related/{related}").status_code == 200
    assert post(client, root, headers, f"/incidents/{aid}/related/{related}").status_code == 200
    assert post(client, root, headers, f"/incidents/{aid}/related/{'f' * 32}").status_code == 404
    body = {**NOTE, "kind": "url_host", "mode": "allow", "value": "*.example.com"}
    assert post(client, root, headers, "/indicators", body).status_code == 422
    body["value"] = "EXAMPLE.NET"
    iid = post(client, root, headers, "/indicators", body).json()["id"]
    assert post(client, root, headers, "/indicators", body).status_code == 409
    with svc.db.begin() as conn:
        conn.execute(intelligence.insert().values(connection=cid, generation=1, enabled=True))
        url = "https://example.net/fixture"
        assert capture(conn, svc, cid, 1, aid, (url,), None)["count"] == 2
        ingest(
            conn,
            svc,
            "owner-a",
            "local",
            [Finding(normalize("url", url), "malicious")],
            time.time(),
            300,
        )
    recommendation = client.get(f"{root}/recommendations/{aid}").json()
    assert recommendation["risk"] == "high"
    assert recommendation["evidence"]["list_matches"] == ["allow"]
    assert (
        post(client, root, headers, f"/indicators/{iid}", {**NOTE, "enabled": False}).status_code
        == 200
    )
    snapshot = client.get(root).json()
    assert [
        entry["target"]
        for entry in snapshot["history"]
        if entry["action"] == "incident_related_message"
    ] == [related]
    assert len(snapshot["incidents"]) == 1
    assert snapshot["indicators"][0]["value"] == "example.net"
    assert not snapshot["indicators"][0]["enabled"]
    assert client.get(f"{root}/recommendations/{aid}").json()["verdict"] == "RESEARCH_FLAG"


def test_preserved_bytes_and_custody_survive_local_response(app_state):
    svc, adapter, client = app_state
    cid, case, path, headers = workspace(client)
    adapter.mime = EML
    handle = select_message(client, cid, headers["X-Mailbox-CSRF"])
    preserved = post(
        client,
        api(cid),
        headers,
        "/acquire",
        {
            "handle": handle,
            "forensic": True,
            "evidence_collection": case,
        },
    )
    assert preserved.status_code == 200, preserved.text
    oid = preserved.json()["evidence"]["ids"][0]
    with svc.db.connect() as conn:
        aid = conn.scalar(select(objects.c.acquisition).where(objects.c.id == oid))
        original = conn.scalar(select(blobs.c.ciphertext).where(blobs.c.id == oid))
        custody = conn.execute(select(events).order_by(events.c.id)).mappings().all()
    root = api(f"response/{cid}")
    post(client, root, headers, "/policy", {"mode": "approval"})
    assert case in client.get(f"{root}/recommendations/{aid}").json()["evidence"]["collections"]
    for action, nonce in [("quarantine", "a"), ("restore", "b")]:
        rid = proposed(client, root, headers, aid, action, nonce).json()["id"]
        assert post(client, root, headers, f"/requests/{rid}/approve").status_code == 200
        assert post(client, root, headers, f"/requests/{rid}/execute").status_code == 200
    with svc.db.connect() as conn:
        assert conn.scalar(select(blobs.c.ciphertext).where(blobs.c.id == oid)) == original
        assert conn.execute(select(events).order_by(events.c.id)).mappings().all() == custody
    assert post(client, path, headers, f"/items/{oid}/download").content == EML
