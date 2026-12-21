"""Phase 14 custody, immutable hashes, scope, and byte-for-byte regression fixtures."""

import base64
import io
import json
import time
from zipfile import ZipFile

import pytest
from sqlalchemy import delete, func, select, update
from test_connectors import api, app_state, finish, get_id, select_message, signin, start

from app.evidence.integrity import MAX_OBJECT, canonical, sha256, verify_package
from app.evidence.schema import alerts, blobs, events, manifests, objects
from app.evidence.store import monitor_capture
from app.insights.schema import leads, members, preferences

FIXTURES = (app_state,)
PAYLOAD = b"%PDF-1.4\r\nphase14 inert file fixture\r\n"
EML = (
    b"From: fixture@example.org\r\n"
    b"Date: Sun, 20 Dec 2026 19:10:00 +0530\r\n"
    b"Received: by example.org; Sun, 20 Dec 2026 13:50:00 +0000\r\n"
    b"Received: by example.net; malformed fixture\r\n"
    b"Message-ID: <fixture@example.org>\r\n"
    b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=traceon14\r\n\r\n"
    b"--traceon14\r\nContent-Type: text/plain\r\n\r\nHarmless test mail.\r\n"
    b"--traceon14\r\nContent-Type: image/png\r\n"
    b'Content-Disposition: attachment; filename="../../private.pdf"\r\n'
    b"Content-Transfer-Encoding: base64\r\n\r\n"
    + base64.b64encode(PAYLOAD)
    + b"\r\n--traceon14--\r\n"
)


def workspace(client):
    csrf = signin(client)
    headers = {"X-Mailbox-CSRF": csrf}
    finish(client, start(client, csrf), code="fixture")
    mailbox = get_id(client)
    root = api("evidence/" + mailbox)
    response = client.post(
        root, headers=headers, json={"reason": "Test collection", "test_account": True}
    )
    assert response.status_code == 200, response.text
    case = response.json()["id"]
    return mailbox, case, root + "/" + case, headers


def upload(client, path, headers, data=EML):
    return client.post(
        path + "/eml",
        content=data,
        headers=headers
        | {
            "Content-Type": "message/rfc822",
            "X-Evidence-Filename": "..%2Ftest.eml",
        },
    )


def test_end_to_end_exact_bytes_custody_and_export(app_state):
    svc, _, client = app_state
    _, case, path, headers = workspace(client)
    original = upload(client, path, headers)
    assert original.status_code == 200, original.text
    root, attachment = original.json()["ids"]
    assert upload(client, path, headers).json()["status"] == "duplicate"
    assert client.get(path).status_code == 403
    collection = client.get(path, headers=headers).json()
    assert collection["totals"]["verified"] == 2
    assert len(collection["items"]) == 2
    by_kind = {row["kind"]: row for row in collection["items"]}
    assert by_kind["eml"]["digest"] == sha256(EML)
    assert by_kind["attachment"]["digest"] == sha256(PAYLOAD)
    data = client.get(path + f"/items/{attachment}", headers=headers).json()["metadata"]
    assert data["parent"] == root and data["details"]["signature_mismatch"]
    assert data["details"]["filename"] == "../../private.pdf"
    dates = client.get(path + "/timeline?kind=HEADER_DATE", headers=headers).json()["items"]
    assert dates[0]["source"] == "header_claim" and dates[0]["original"].endswith("+0530")
    assert dates[0]["time"] == "2026-12-20T13:40:00+00:00"
    rows = client.get(
        path + "/timeline?kind=HEADER_RECEIVED&descending=true", headers=headers
    ).json()["items"]
    assert rows[0]["time"] == "2026-12-20T13:50:00+00:00" and rows[1]["time"] is None
    assert not client.get(
        path + "/timeline?kind=HEADER_RECEIVED&start=1797782400", headers=headers
    ).json()["items"]
    purpose = {"reason": "Fixture review"}
    assert client.post(
        path + f"/items/{root}/review", headers=headers, json=purpose | {"action": "transfer"}
    ).is_success
    sealed = client.post(path + "/manifest", headers=headers, json=purpose).json()
    assert sha256(canonical(sealed["manifest"])) == sealed["sha256"]
    assert client.get(path + "/manifest/" + sealed["id"], headers=headers).json()["verified"]
    assert client.post(
        path + f"/items/{attachment}/policy",
        headers=headers,
        json=purpose | {"restricted": True, "retain_days": 45},
    ).is_success
    assert (
        client.post(
            path + f"/items/{attachment}/download", headers=headers, json=purpose
        ).status_code
        == 403
    )
    assert client.post(path + "/export", headers=headers, json=purpose).status_code == 409
    assert client.post(
        path + f"/items/{attachment}/policy", headers=headers, json=purpose | {"restricted": False}
    ).is_success
    downloaded = client.post(path + f"/items/{root}/download", headers=headers, json=purpose)
    assert downloaded.content == EML
    assert downloaded.headers["content-type"] == "application/octet-stream"
    reply = client.post(path + "/export", headers=headers, json=purpose)
    assert reply.status_code == 200, reply.text
    assert sha256(reply.content) == reply.headers["X-Content-SHA256"]
    with ZipFile(io.BytesIO(reply.content)) as archive:
        assert verify_package(archive)["objects"] == 2
        assert archive.read(f"evidence/{root}.eml") == EML
        assert archive.read(f"attachments/{attachment}.bin") == PAYLOAD
        assert "private.pdf" not in " ".join(archive.namelist())
        assert json.loads(archive.read("manifests/evidence.json"))["manifest"]["collection"] == case
        with io.BytesIO() as modified:
            with ZipFile(modified, "w") as second:
                for name in archive.namelist():
                    second.writestr(
                        name, b"changed" if name.endswith(".eml") else archive.read(name)
                    )
            with (
                ZipFile(modified) as second,
                pytest.raises(ValueError, match="package_file_integrity"),
            ):
                verify_package(second)
    with svc.db.connect() as conn:
        assert (
            EML
            not in conn.execute(select(blobs.c.ciphertext).where(blobs.c.id == root)).scalar_one()
        )
    page = client.get(path + "/custody?limit=10", headers=headers).json()
    assert page["verified"] and page["next_offset"] == 10
    assert [row["entry"]["sequence"] for row in page["items"]] == list(range(1, 11))


@pytest.mark.parametrize(
    "damage,expected",
    [
        ("delete", "missing"),
        ("ciphertext", "corrupted"),
        ("valid_wrong_bytes", "modified"),
        ("metadata", "verification_error"),
    ],
)
def test_tamper_and_fail_closed_export(app_state, damage, expected):
    svc, _, client = app_state
    _, case, path, headers = workspace(client)
    oid = upload(client, path, headers).json()["ids"][0]
    with svc.db.begin() as conn:
        if damage == "delete":
            conn.execute(delete(blobs).where(blobs.c.id == oid))
        elif damage == "metadata":
            conn.execute(update(objects).where(objects.c.id == oid).values(metadata=b"fixture"))
        else:
            data = b"unreadable"
            if damage == "valid_wrong_bytes":
                data = svc.vault.seal("evidence_blob", f"{case}:{oid}", {"bytes": "YQ=="})
            conn.execute(update(blobs).where(blobs.c.id == oid).values(ciphertext=data))
    result = client.post(
        path + f"/items/{oid}/verify", headers=headers, json={"reason": "Fixture verification"}
    ).json()
    assert result["items"][0]["status"] == expected
    assert (
        client.post(path + "/export", headers=headers, json={"reason": "Fixture"}).status_code
        == 409
    )
    with svc.db.connect() as conn:
        assert conn.execute(
            select(objects.c.digest).where(objects.c.id == oid)
        ).scalar_one() == sha256(EML)


@pytest.mark.parametrize("damage", ["middle", "tail", "replace"])
def test_chain_detects_missing_or_changed_records(app_state, damage):
    svc, _, client = app_state
    _, case, path, headers = workspace(client)
    assert upload(client, path, headers).is_success
    with svc.db.begin() as conn:
        where = events.c.collection == case
        if damage == "replace":
            conn.execute(update(events).where(where, events.c.sequence == 2).values(kind="forged"))
        else:
            seq = (
                2
                if damage == "middle"
                else conn.execute(
                    select(func.max(events.c.sequence)).where(where),
                ).scalar_one()
            )
            conn.execute(delete(events).where(where, events.c.sequence == seq))
    assert client.get(path + "/custody", headers=headers).json()["verified"] is False
    assert (
        client.post(path + "/export", headers=headers, json={"reason": "Fixture"}).status_code
        == 409
    )
    with svc.db.connect() as conn:
        assert conn.execute(select(func.count()).select_from(alerts)).scalar_one() == 2


def test_consent_original_acquisition_and_owner_scope(app_state):
    svc, adapter, client = app_state
    cid, case, path, headers = workspace(client)
    csrf = headers["X-Mailbox-CSRF"]
    adapter.mime = EML
    handle = select_message(client, cid, csrf)
    assert client.post(api(cid + "/acquire"), headers=headers, json={"handle": handle}).is_success
    assert client.get(path, headers=headers).json()["total"] == 0
    preserved = client.post(
        api(cid + "/acquire"),
        headers=headers,
        json={
            "handle": handle,
            "forensic": True,
            "evidence_collection": case,
        },
    )
    assert preserved.status_code == 200, preserved.text
    assert preserved.json()["privacy_mode"] == "evidence_vault"
    oid = preserved.json()["evidence"]["ids"][0]
    assert client.get(path, headers=headers).json()["total"] == 3
    when = time.time()
    with svc.db.begin() as conn:
        aid = conn.execute(select(objects.c.acquisition).where(objects.c.id == oid)).scalar_one()
        lead = "e" * 32
        conn.execute(leads.insert().values(id=lead, mailbox=cid, generation=1, first_at=when,
                           last_at=when, updated=when, severity="medium", active=True))
        conn.execute(members.insert().values(campaign=lead, acquisition=aid))
        conn.execute(preferences.insert().values(mailbox=cid, generation=1, campaigns=True,
            behavior=False, window_days=30, similarity=0.65, rules=True, due=when, status="ready"))
        assert monitor_capture(conn, svc, cid, 1, "owner-a", "f" * 32, None, "", "", dict) is None
    endpoint = path + "/timeline?kind=CAMPAIGN_RELATIONSHIP"
    assert client.get(endpoint, headers=headers).json()["items"][0]["source"] == "inferred"
    with svc.db.begin() as conn:
        conn.execute(update(preferences).where(preferences.c.mailbox == cid).values(campaigns=False))
    assert client.get(endpoint, headers=headers).json()["items"] == []
    client.cookies.clear()
    assert client.get(path).status_code == 401
    outsider = {"X-Mailbox-CSRF": signin(client, "owner-b")}
    assert client.get(path, headers=outsider).status_code == 404
    assert (
        client.post(
            path + f"/items/{oid}/download",
            headers=outsider,
            json={"reason": "Unauthorised fixture"},
        ).status_code
        == 404
    )
    assert upload(client, path, outsider).status_code == 404


def test_invalid_upload_and_manifest_damage(app_state):
    svc, _, client = app_state
    _, case, path, headers = workspace(client)
    assert upload(client, path, headers, b"not a mail").status_code == 422
    assert upload(client, path, headers, b"x" * (MAX_OBJECT + 1)).status_code == 413
    assert upload(client, path, {}, EML).status_code == 403
    assert upload(client, path, headers).is_success
    manifest = client.post(path + "/manifest", headers=headers, json={"reason": "Fixture"}).json()
    with svc.db.begin() as conn:
        conn.execute(
            update(manifests).where(manifests.c.collection == case).values(digest="f" * 64)
        )
    assert client.get(path + "/manifest/" + manifest["id"], headers=headers).status_code == 409
