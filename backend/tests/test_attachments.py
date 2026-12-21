"""Owner authorization and isolated static scanner evidence."""

import hashlib
import json
import os
import statistics
import subprocess
import time
from email import policy
from email.parser import BytesParser
from pathlib import Path

import pytest
from pydantic import ValidationError
from test_connectors import api, app_state, finish, get_id, select_message, signin, start

from app import attachments

FIXTURES = (app_state,)
ROOT = Path(__file__).resolve().parents[2]
HELPER = os.getenv("PHASE11_TEST_CONTAINER")


def test_validated_reply_rejects_extra_data():
    with pytest.raises(ValidationError):
        attachments.Report.model_validate({"unexpected_raw_qr": "fixture"})
    with pytest.raises(ValidationError):
        attachments.Indicator.model_validate(
            {
                "part": "1.2",
                "page": None,
                "method": "qr",
                "status": "normalized",
                "scheme": "https",
                "host": "example.org/raw-private-content",
            }
        )


def test_manual_attachment_opt_in_and_access(app_state, monkeypatch):
    svc, adapter, client = app_state
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    path = api(f"{cid}/attachments")
    handle = select_message(client, cid, csrf)
    headers = {"X-Mailbox-CSRF": csrf}
    calls = []

    def checked(raw, ocr):
        calls.append(ocr)
        assert raw == adapter.mime
        return {"status": "observed", "parts": []}

    monkeypatch.setattr(attachments, "scan", checked)
    assert client.get(path).json() == {"enabled": False, "ocr": False}
    assert client.post(path, json={"enabled": True, "test_account": True}).status_code == 403
    assert client.post(
        path, headers=headers, json={"enabled": True, "ocr": True, "test_account": True}
    ).json() == {"enabled": True, "ocr": True}
    acquire = api(f"{cid}/acquire")
    response = client.post(acquire, headers=headers, json={"handle": handle})
    assert response.status_code == 200 and response.json()["attachments"] is None
    request = {"handle": handle, "attachments": True, "attachment_ocr": True}
    result = client.post(acquire, headers=headers, json=request).json()["attachments"]
    assert client.post(acquire, headers=headers, json=request).json()["attachments"] == result
    detail = path + "/" + result["id"]
    assert calls == [True, True] and client.get(detail).json()["status"] == "observed"
    client.cookies.clear()
    assert client.get(detail).status_code == 401
    signin(client, "owner-b")
    assert client.get(detail).status_code == 404


@pytest.mark.integration
def test_actual_static_helper():
    if not HELPER:
        pytest.skip("Start the network-denied scanner and set PHASE11_TEST_CONTAINER.")
    code = (ROOT / "backend/tests/phase11_fixture.py").read_bytes()
    generated = {}

    def exec_in_helper(arguments, data=None):
        return subprocess.run(
            ["docker", "exec", "-i", HELPER, *arguments],
            input=data,
            capture_output=True,
            check=True,
            timeout=15,
        ).stdout

    def scan(kind, ocr=False):
        cmd = ["python", "-B", "server.py", "--scan"]
        if ocr:
            cmd += ["--ocr"]
        for attempt in range(5):
            result = exec_in_helper(cmd, generated[kind])
            if json.loads(result)["status"] != "busy" or attempt == 4:
                return result
            time.sleep(0.2)
        raise AssertionError("unreachable scanner retry state")

    for kind in ("full", "plain", "image", "malformed"):
        generated[kind] = exec_in_helper(["python", "-B", "-", kind], code)
    raw = generated["full"]
    result = scan("full", True)
    report = attachments.Report.model_validate_json(result)
    assert report.acquisition_sha256 == hashlib.sha256(raw).hexdigest()
    assert len(report.parts) == 6
    assert report.parts[0].inline and set(report.parts[0].qr) == {"url", "wifi"}
    assert report.parts[0].ocr_words and report.parts[0].ocr_words > 0
    expected = list(BytesParser(policy=policy.default).parsebytes(raw).iter_parts())[1:]
    for actual, original in zip(report.parts, expected, strict=True):
        assert actual.sha256 == hashlib.sha256(original.get_payload(decode=True)).hexdigest()
    assert {"text", "pdf_text", "ocr", "qr", "office_relationship", "archive_text"} <= {
        item.method for item in report.urls
    }
    assert any(item.method == "ocr" and item.host == "example.net" for item in report.urls)
    assert any("macro_present" in part.rules and part.detected == "ooxml" for part in report.parts)
    assert any("unsafe_or_duplicate_archive_member" in part.rules for part in report.parts)
    assert any(part.status == "encrypted" for part in report.parts)
    assert b"PRIVATE-FIXTURE-TOKEN" not in result and b"/qr-fixture" not in result
    assert json.loads(scan("malformed"))["parts"][0]["status"] == "invalid_encoding"

    summary = {}
    for kind, ocr in (("plain", False), ("image", True), ("full", True)):
        wall, stage = [], []
        for _ in range(8):
            start_time = time.perf_counter()
            value = json.loads(scan(kind, ocr))
            wall.append(round((time.perf_counter() - start_time) * 1000, 2))
            assert value["status"] in ("observed", "partial"), (kind, value["status"])
            stage.append(value["scan_ms"])
        summary[kind] = {
            "n": 8,
            "wall_p50": statistics.median(wall),
            "wall_p95": max(wall),
            "stage_p50": statistics.median(stage),
            "stage_p95": max(stage),
        }
    print("PHASE11_SCANNER", json.dumps(summary))
