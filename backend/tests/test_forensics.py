"""Harmless synthetic EML and ephemeral verification keys. No provider or DNS access."""

import base64
import hashlib
import json
import socket
import statistics
from time import perf_counter

import dkim
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from test_connectors import api, app_state, finish, get_id, select_message, signin, start

from app.forensics.analysis import analyse
from app.forensics.authentication import DmarcPolicy, FixtureKeys, ReceiverEvidence, dmarc
from app.forensics.headers import MAX_HEADER, extract
from app.forensics.routing import address, classification
from app.forensics.schema import results

FIXTURES = (app_state,)
NOW = "2026-12-21T08:40:00+00:00"
MIME = (
    b"Received: from local.example ([192.0.2.44]) by mx.example with ESMTP id sample;\r\n"
    b" Tue, 02 Dec 2025 12:10:00 +0000\r\n"
    b"Authentication-Results: mx.example; spf=pass smtp.mailfrom=fixture@example.org;\r\n"
    b" dmarc=fail header.from=example.org; dkim=none\r\n"
    b"Received-SPF: softfail (fixture); client-ip=192.0.2.44; envelope-from=<>\r\n"
    b"From: =?UTF-8?Q?Research_Fixture?= <fixture@example.org>\r\n"
    b"Reply-To: reply@other.example\r\n"
    b"Return-Path: <>\r\n"
    b"Date: Tue, 02 Dec 2025 12:09:58 +0000\r\n"
    b"Message-ID: <fixture-id@example.org>\r\n"
    b"Subject: harmless fixture\r\n"
    b"\r\nHello from the bounded local fixture.\r\n"
)


def sample(raw=MIME, **kwargs):
    return analyse(raw, "local_eml_file", NOW, **kwargs)


def test_header_hash_order_folding_and_no_body_inspection(monkeypatch):
    def disabled(*args, **kwargs):
        pytest.fail("The offline analysis must not use a network socket")

    monkeypatch.setattr(socket, "getaddrinfo", disabled)
    raw = MIME + b"Authentication-Results: nested.example; dmarc=pass\r\n"
    exact = MIME.split(b"\r\n\r\n", 1)[0] + b"\r\n"
    header = extract(raw)
    assert header.raw == exact
    assert header.fields[0].raw.endswith(b"\r\n Tue, 02 Dec 2025 12:10:00 +0000\r\n")
    result = sample(raw)
    assert result["provenance"]["header_sha256"] == hashlib.sha256(exact).hexdigest()
    assert result["provenance"]["acquisition_sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["identity"]["author_domain"] == "example.org"
    assert result["identity"]["fields"]["return-path"][0]["status"] == "null_reverse_path"
    assert result["routing"]["hops"][0]["index"] == 1
    assert {r["index"] for r in result["authentication"]["reported"]} == {2, 3}
    assert "fixture-id@" not in json.dumps(result)
    assert "Hello from" not in json.dumps(result) and "harmless fixture" not in json.dumps(result)


def test_malformed_bounded_and_internationalized():
    eml = (
        "From: Fixture <α@täst.example>\r\nFrom: Other <other@example.org>\r\n"
        "Date: invalid\r\nmalformed field\r\n\r\nBody"
    ).encode()
    result = sample(eml)
    assert result["identity"]["author_status"] == "ambiguous"
    assert result["identity"]["fields"]["from"][0]["domains"] == ["xn--tst-qla.example"]
    assert result["identity"]["fields"]["date"][0]["status"] == "malformed"
    assert "malformed_field" in result["defects"]
    assert sample(b"Subject: no boundary")["status"] == "partial"
    oversized = b"From: x@example.org\r\nX-Filler: " + b"x" * MAX_HEADER
    assert sample(oversized)["provenance"]["header_sha256"] is None
    assert sample(b"From: " + b"x" * 8192 + b"\r\n\r\nx")["status"] == "partial"


def test_receiver_boundary_digest_scope_and_conflicting_reports():
    raw = (
        b"Authentication-Results: mx.example; dmarc=pass header.from=example.org\r\n"
        b"Authentication-Results: mx.example; dmarc=fail header.from=example.org\r\n" + MIME
    )
    context = ReceiverEvidence(
        "mailbox-a",
        hashlib.sha256(raw).hexdigest(),
        "synthetic_receiving_context",
        frozenset({2}),
        NOW,
    )
    default = sample(raw)["authentication"]["reported"]
    assert all(x["trust"] == "untrusted" for x in default)
    assert any(x["code"] == "conflicting_dmarc_claims" for x in sample(raw)["findings"])
    assert all(
        x["trust"] == "untrusted"
        for x in sample(
            raw,
            mailbox="mailbox-b",
            receiver=context,
        )["authentication"]["reported"]
    )
    matching = sample(raw, mailbox="mailbox-a", receiver=context)
    trusted = [x for x in matching["authentication"]["reported"] if x["trust"] != "untrusted"]
    assert len(trusted) == 1 and trusted[0]["index"] == 2 and trusted[0]["result"] == "fail"
    assert matching["authentication"]["spf"]["status"] == "not_evaluated"
    assert all(not x["eligible"] for x in matching["routing"]["indicators"])


@pytest.mark.parametrize(
    "result", ["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"]
)
def test_spf_preserves_claim_without_independent_context(result):
    raw = f"Received-SPF: {result}; helo=mx.example; client-ip=192.0.2.8\r\n\r\nFixture".encode()
    auth = sample(raw)["authentication"]
    assert auth["reported"][0]["result"] == result
    assert auth["reported"][0]["connecting_ip"] == "192.0.2.8"
    assert auth["spf"]["status"] == "not_evaluated"


@pytest.fixture(scope="module")
def signed_fixture():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    public = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    prefix = dkim.sign(
        MIME, b"phase09", b"example.org", pem, include_headers=[b"from", b"subject", b"date"]
    )
    return prefix + MIME, FixtureKeys(
        {
            b"phase09._domainkey.example.org.": b"v=DKIM1; k=rsa; p=" + base64.b64encode(public),
        }
    )


def test_real_fixture_signature_and_tamper(signed_fixture):
    raw, keys = signed_fixture

    def signature(value, **kwargs):
        return sample(value, **kwargs)["authentication"]["dkim"]["signatures"][0]

    assert signature(raw)["status"] == "not_evaluated"
    passing = signature(raw, keys=keys)
    assert passing["status"] == "pass" and passing["key_bits"] == 2048
    assert signature(raw.replace(b"Hello from", b"Altered from"), keys=keys)["status"] == "fail"
    assert (
        signature(raw.replace(b"harmless fixture", b"altered subject"), keys=keys)["status"]
        == "fail"
    )
    failed = FixtureKeys({}, failed=frozenset({b"phase09._domainkey.example.org."}))
    assert signature(raw, keys=failed)["status"] == "temperror"
    assert signature(raw, keys=FixtureKeys({}))["reason"] == "key_missing"
    for response, reason in (
        (b"v=DKIM1; p=", "key_revoked"),
        (b"v=DKIM1; p=AAAA", "malformed_key"),
    ):
        rejected = signature(raw, keys=FixtureKeys({name: response for name in keys.records}))
        assert rejected["status"] == "permerror" and rejected["reason"] == reason
    assert sample(raw.partition(b"\r\n\r\n")[0], keys=keys)["status"] == "partial"
    prefixed = (
        b"DKIM-Signature: v=1; d=example.org; s=alt; a=ed25519-sha256; h=from;"
        b" b=ZA==; bh=ZA==\r\n" + raw
    )
    signatures = sample(prefixed, keys=keys)["authentication"]["dkim"]["signatures"]
    assert [item["status"] for item in signatures] == ["unsupported", "pass"]


def test_dkim_policy_and_arc_structure(signed_fixture):
    raw, keys = signed_fixture
    expired = (
        b"DKIM-Signature: v=1; d=example.org; s=phase09; a=rsa-sha256; h=from;"
        b" t=1; x=2; b=ZA==; bh=ZA==\r\n" + raw
    )
    assert sample(expired, keys=keys)["authentication"]["dkim"]["signatures"][0]["reason"] == (
        "expired_signature"
    )
    complete_arc = (
        b"ARC-Seal: i=1; d=relay.example; cv=none\r\n"
        b"ARC-Message-Signature: i=1; d=relay.example\r\n"
        b"ARC-Authentication-Results: i=1; relay.example; dmarc=pass header.from=example.org\r\n"
    )
    assert sample(complete_arc + MIME)["authentication"]["arc"]["structure"] == "present"
    broken = sample(b"ARC-Seal: i=3; cv=pass\r\n" + complete_arc + MIME)
    assert set(broken["authentication"]["arc"]["defects"]) >= {"instance_gap", "missing_component"}
    assert broken["authentication"]["arc"]["status"] == "not_evaluated"


def test_dmarc_supported_exact_and_unknown_boundaries(signed_fixture):
    raw, keys = signed_fixture
    policy = DmarcPolicy("example.org", "none", "s", "s")
    assert sample(raw, keys=keys, policy=policy)["authentication"]["dmarc"]["status"] == "pass"
    assert dmarc("example.org", policy, [], "example.org")["status"] == "pass"
    assert dmarc("example.org", policy, [], "child.example.org")["status"] == "not_evaluated"
    assert (
        dmarc("example.org", DmarcPolicy("example.org", "none"), [], "child.example.org")["status"]
        == "unsupported"
    )
    assert dmarc("example.org", DmarcPolicy("example.org", "invalid"), [])["status"] == "permerror"
    assert dmarc("bank.example", DmarcPolicy("example", "reject", psd="y"), [])["status"] == (
        "unsupported"
    )
    assert dmarc("example.org", policy, [])["p"] == "none"
    assert dmarc("example.org", policy, [])["status"] == "not_evaluated"


@pytest.mark.parametrize(
    ("literal", "expected"),
    [
        ("[IPv6:::ffff:192.0.2.4]", "documentation"),
        ("100.64.0.8", "shared"),
        ("::1", "loopback"),
        ("169.254.0.4", "link_local"),
        ("10.10.0.2", "private"),
        ("2001:db8::4", "documentation"),
        ("3fff::2", "documentation"),
        ("ff02::1", "multicast"),
        ("0.0.0.0", "unspecified"),
        ("240.1.1.1", "reserved"),
        ("198.18.0.5", "special_use"),
        ("8.8.8.8", "public"),
    ],
)
def test_ip_categories(literal, expected):
    assert classification(address(literal)) == expected


def test_routing_untrusted_ip_and_fake_queue_literal():
    raw = (
        b"Received: from first.example ([8.8.8.8]) by mx.example id [1.1.1.1];\r\n"
        b" Tue, 02 Dec 2025 12:00:00 +0000\r\n"
        b"Received: from second.example ([fe80::1%local]) by mx.example;\r\n"
        b" Tue, 02 Dec 2025 12:30:00 +0000\r\n"
        b"X-Originating-IP: [1.1.1.1]\r\n" + MIME
    )
    routing = sample(raw)["routing"]
    assert routing["hops"][0]["peer"] == "8.8.8.8"
    assert routing["hops"][1]["peer"] is None
    assert "claimed_timestamp_order_or_clock_skew" in routing["hops"][1]["warnings"]
    assert all(not item["eligible"] for item in routing["indicators"])
    assert [item["role"] for item in routing["indicators"] if item["address"] == "1.1.1.1"] == [
        "claimed_client"
    ]
    for malformed in ("010.0.0.1", "[8.8.8.8", "8.8.8.8]", "[IPv6:8.8.8.8]"):
        assert address(malformed) is None
    context = ReceiverEvidence(
        "a", hashlib.sha256(raw).hexdigest(), "fixture", frozenset(), NOW, 1, "8.8.8.8"
    )
    supported = sample(raw, mailbox="a", receiver=context)["routing"]
    assert [item["address"] for item in supported["indicators"] if item["eligible"]] == ["8.8.8.8"]


def test_manual_forensic_consent_idempotency_and_owner_scoped_detail(app_state, monkeypatch):
    from app.forensics import store

    def failed_analyser(*args, **kwargs):
        raise RuntimeError("private fixture text")

    svc, adapter, client = app_state
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    adapter.mime = MIME
    handle = select_message(client, cid, csrf)
    headers = {"X-Mailbox-CSRF": csrf}
    assert client.get(api(f"{cid}/forensics")).json() == {"enabled": False}
    url = api(f"{cid}/acquire")
    with monkeypatch.context() as patch:
        patch.setattr(store, "analyse", failed_analyser)
        interrupted = client.post(url, headers=headers, json={"handle": handle, "forensic": True})
        assert interrupted.status_code == 200
        assert interrupted.json()["forensic"] == {"status": "unavailable"}
        assert "private fixture text" not in interrupted.text
    unset = client.post(url, headers=headers, json={"handle": handle}).json()
    assert unset["forensic"] is None
    checked = client.post(url, headers=headers, json={"handle": handle, "forensic": True}).json()
    duplicate = client.post(url, headers=headers, json={"handle": handle, "forensic": True}).json()
    ref = checked["forensic"]["id"]
    assert duplicate["forensic"]["id"] == ref
    path = api(f"{cid}/forensics/{ref}")
    assert client.get(path).json()["provenance"]["header_size"] > 0
    with svc.db.connect() as conn:
        blobs = conn.execute(select(results.c.payload)).scalars().all()
    assert len(blobs) == 1 and b"Received:" not in blobs[0]
    assert (
        client.post(
            api(f"{cid}/forensics"), json={"test_account": True, "enabled": True}
        ).status_code
        == 403
    )
    signin(client, "owner-b")
    assert client.get(path).status_code == 404
    client.cookies.clear()
    assert client.get(path).status_code == 401


def test_measure_fixture_analysis(signed_fixture):
    raw, keys = signed_fixture
    groups = {"header": [], "rules": [], "verification": [], "forensic_total": []}
    for _ in range(3):
        sample(raw, keys=keys)
    started = perf_counter()
    for _ in range(50):
        report = sample(raw, keys=keys)
        for name in groups:
            groups[name].append(report["timing_ms"][name])
    print(
        "PHASE09_TIMING",
        json.dumps(
            {
                "n": 50,
                "wall_ms": round((perf_counter() - started) * 1000, 2),
                "stages": {
                    name: {"p50": statistics.median(values), "p95": sorted(values)[47]}
                    for name, values in groups.items()
                },
            },
            sort_keys=True,
        ),
    )
