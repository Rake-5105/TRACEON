"""Offline eligibility, licensed-source lifecycle, and mailbox authorization."""

import hashlib
import json
import socket
import statistics
import time
from pathlib import Path

import maxminddb
import pytest
from sqlalchemy import select
from test_connectors import api, app_state, finish, get_id, select_message, signin, start

from app.forensics.analysis import analyse
from app.forensics.authentication import ReceiverEvidence
from app.infrastructure import store
from app.infrastructure.analysis import lookup, occurrences
from app.infrastructure.cli import publish
from app.infrastructure.provider import LocalProvider, eligible, metadata, normalize
from app.infrastructure.schema import results

FIXTURES = (app_state,)
DATA = Path(__file__).resolve().parents[2] / ".cache" / "phase10-fixtures"
HASHES = {
    "GeoIP2-City-Test.mmdb": "1394af009121820d43b620fea19fc4b6f09141698091c00f70f225a982389035",
    "GeoIP2-Country-Test.mmdb": "fc12d6470b35b70bd3e4534dd433d3e262a6c73f7682f85c344e832d4190f02b",
    "GeoLite2-ASN-Test.mmdb": "a0f9e8614ad582ba1af3eeb18ead666f73ad6e4cbd5280f80d5d4d95bbe6c3f1",
}
MATCH = "89.160.20.112"  # Synthetic MaxMind test-data key, not a real-world location claim.
STAMP = "2026-12-21T00:00:00+00:00"
MIME = (
    b"From: Fixture <demo@example.org>\r\nSubject: Harmless fixture\r\n"
    b"Received: from relay.example.org ([89.160.20.112]) by mx.example.org; "
    b"Mon, 21 Dec 2026 00:00:00 +0000\r\n"
    b"Received: from relay.example.net ([192.0.2.2]) by relay.example.org; "
    b"Sun, 20 Dec 2026 23:58:00 +0000\r\n\r\n"
    b"Fixture literal https://89.160.20.112/path?token=discard-me"
)


@pytest.fixture
def paths():
    if not all((DATA / name).is_file() for name in HASHES):
        pytest.skip(
            "Fetch the pinned public test MMDBs using the commands in GEOLOCATION_SETUP.md."
        )
    for name, expected in HASHES.items():
        assert hashlib.sha256((DATA / name).read_bytes()).hexdigest() == expected
    return {"location": DATA / "GeoIP2-City-Test.mmdb", "network": DATA / "GeoLite2-ASN-Test.mmdb"}


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "01.2.3.4",
        "1.1.1.1/32",
        "1.1.1.1:443",
        "[::ffff:1.2.3.4",
        "0.0.0.0",
        "127.1.0.1",
        "10.1.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "192.0.2.2",
        "192.0.0.9",
        "192.31.196.1",
        "198.18.0.1",
        "240.1.2.3",
        "255.255.255.255",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::2%2",
        "fc00::1",
        "ff00::1",
        "64:ff9b::808:808",
        "100::8",
        "3fff::1",
        "::ffff:192.0.2.2",
        "2620:4f:8000::1",
        "4000::1",
        "2001:db8::12",
    ],
)
def test_special_and_invalid_addresses(raw):
    assert eligible(raw) is None


def test_distinct_roles_and_authoritative_scope():
    assert str(eligible("::ffff:89.160.20.112")) == MATCH
    assert str(eligible("2001:218::")) == "2001:218::"
    links = (
        f"https://{MATCH}/path?token=discard-me",
        "https://example.org/private",
        "https://1.1.1.1",
    )
    basic = analyse(MIME, "test", STAMP, mailbox="a")
    rows = occurrences(basic, links)
    assert [row["eligible"] for row in rows] == [False, False, True, False, True]
    assert rows[0]["hop_order"] == 1 and rows[2]["role"] == "link_host"
    assert rows[3]["domain"] == "example.org"
    assert "token" not in json.dumps(rows) and "/private" not in json.dumps(rows)
    scope = ReceiverEvidence(
        "a", hashlib.sha256(MIME).hexdigest(), "fixture", frozenset(), STAMP, 3, MATCH
    )
    attested = analyse(MIME, "test", STAMP, mailbox="a", receiver=scope)
    rows = occurrences(attested, links)
    assert rows[0]["eligible"] and rows[0]["role"] == "observed_ingress_peer"
    assert rows[0]["observed_at"] == STAMP and rows[0]["address"] == rows[2]["address"]
    assert occurrences({}, ()) == []


def test_boundary_never_calls_lookup_for_blocked_rows():
    class Spy:
        def health(self):
            return {
                kind: {"status": "available", "sha256": "new"} for kind in ("location", "network")
            }

        def lookup(self, kind, value):
            pytest.fail("Lookup attempted without eligible source or authorization")

    observations = [
        {"address": "10.0.0.1", "eligible": True},
        {"address": MATCH, "eligible": False},
    ]
    assert lookup({"observations": observations}, Spy())["enriched"] == 0
    permitted = {"observations": [{"address": MATCH, "eligible": True}]}
    assert lookup(permitted, Spy(), permission=False)["unknown"] == 1
    permitted["original_provider"] = {"location": {"sha256": "old"}, "network": {"sha256": "old"}}
    assert lookup(permitted, Spy())["unknown"] == 1


def test_real_reader_and_cache(paths, tmp_path, monkeypatch):
    def offline(*args, **kwargs):
        pytest.fail("Network attempted during local reader test")

    monkeypatch.setattr(socket, "getaddrinfo", offline)
    provider = LocalProvider(tmp_path, fixtures=paths)
    try:
        assert provider.health()["location"]["source"] == "MaxMind test MMDB"
        assert provider.lookup("location", MATCH)["radius_km"] > 0
        assert provider.lookup("network", MATCH)["asn"] > 0
        assert provider.lookup("location", "2001:218::")["country_iso"]
        assert provider.lookup("location", "1.1.1.1") == {"status": "no_match"}
        assert provider.lookup("location", "10.0.0.1") == {"status": "ineligible"}
        key = ("location", provider.data["location"]["sha256"], MATCH)
        expiry, cached = provider.cache[key]
        assert provider.lookup("location", MATCH) == cached and provider.cache[key][0] == expiry
        provider.cache[key] = (0, cached)
        provider.lookup("location", MATCH)
        assert provider.cache[key][0] > time.monotonic()
        monkeypatch.setattr("app.infrastructure.provider.CAPACITY", 1)
        provider.cache.clear()
        provider.lookup("location", MATCH)
        provider.lookup("network", MATCH)
        assert len(provider.cache) == 1
    finally:
        provider.close()
    assert not provider.cache and not provider.readers


def test_country_partial_and_normalization(paths, tmp_path):
    country = dict(paths, location=DATA / "GeoIP2-Country-Test.mmdb")
    provider = LocalProvider(tmp_path, fixtures=country)
    try:
        point = provider.lookup("location", MATCH)
        assert point["status"] == "partial" and point["country_iso"]
        assert point["latitude"] is None and point["radius_km"] is None
        assert provider.health()["location"]["sha256"] != provider.health()["network"]["sha256"]
    finally:
        provider.close()
    bad = {"country": {"iso_code": "NA!"}, "location": {"latitude": 100, "longitude": 2}}
    assert normalize("location", bad, "")["latitude"] is None
    assert normalize("network", {"autonomous_system_number": True}, "1.1.1.0/24")["asn"] is None


def test_atomic_registry_validation_and_staleness(paths, tmp_path, monkeypatch):
    source = paths["network"]
    info = metadata(source, "network")
    monkeypatch.setattr(time, "time", lambda: info["build"] + 60)
    with pytest.raises(ValueError, match="checksum_mismatch"):
        publish(source, "network", tmp_path, "f" * 64)
    assert not (tmp_path / "sources.json").exists()
    first = publish(source, "network", tmp_path, info["sha256"])
    provider = LocalProvider(tmp_path)
    assert provider.lookup("network", MATCH)["status"] == "available"
    assert publish(source, "network", tmp_path) == first
    assert len(list(tmp_path.glob("*.mmdb"))) == 1
    monkeypatch.setattr(time, "time", lambda: info["build"] + 31 * 86400)
    assert provider.lookup("network", MATCH)["status"] == "database_stale"
    provider.close()
    data = tmp_path / f"{info['sha256']}.mmdb"
    data.write_bytes(b"bad test data")
    assert LocalProvider(tmp_path).health()["network"]["status"] == "invalid_database"
    assert LocalProvider(tmp_path / "missing").health()["location"]["status"] == "database_missing"
    with pytest.raises((ValueError, maxminddb.InvalidDatabaseError)):
        metadata(source, "location")


def test_manual_api_scope_retry_and_acquisition_independence(app_state, monkeypatch, tmp_path):
    svc, adapter, client = app_state
    monkeypatch.setattr(store, "local", lambda: LocalProvider(tmp_path))
    csrf = signin(client)
    finish(client, start(client, csrf), code="fixture")
    cid = get_id(client)
    adapter.mime = MIME
    handle = select_message(client, cid, csrf)
    path = api(f"{cid}/infrastructure")
    headers = {"X-Mailbox-CSRF": csrf}
    request = {"handle": handle, "infrastructure": True}
    assert client.get(path).json() == {"enabled": False, "external": False}
    assert client.post(path, json={"enabled": True, "test_account": True}).status_code == 403
    assert (
        client.post(api(f"{cid}/acquire"), headers=headers, json={"handle": handle}).json()[
            "infrastructure"
        ]
        is None
    )
    first = client.post(api(f"{cid}/acquire"), headers=headers, json=request).json()[
        "infrastructure"
    ]
    repeat = client.post(api(f"{cid}/acquire"), headers=headers, json=request).json()[
        "infrastructure"
    ]
    assert first == repeat
    detail = path + "/" + first["id"]
    report = client.get(detail).json()
    assert report["eligible"] == 1 and report["enriched"] == 0
    assert report["observations"][-1]["network"]["status"] == "database_missing"
    with svc.db.connect() as conn:
        payloads = conn.execute(select(results.c.payload)).scalars().all()
    assert len(payloads) == 1 and b"discard-me" not in payloads[0]
    client.cookies.clear()
    assert client.get(detail).status_code == 401
    signin(client, "owner-b")
    assert client.get(detail).status_code == 404


def test_measure_local_fixture_reader(paths, tmp_path):
    def samples(operation, n=100):
        results = []
        for _ in range(n):
            start = time.perf_counter_ns()
            operation()
            results.append((time.perf_counter_ns() - start) / 1e6)
        rank = (95 * n + 99) // 100
        return {"n": n, "p50_ms": statistics.median(results), "p95_ms": sorted(results)[rank - 1]}

    def opening():
        item = LocalProvider(tmp_path, fixtures=paths)
        item.close()

    provider = LocalProvider(tmp_path, fixtures=paths)
    try:

        def misses(kind):
            provider.cache.clear()
            return provider.lookup(kind, MATCH)

        forensic = analyse(MIME, "test", STAMP)
        observations = occurrences(forensic, (f"https://{MATCH}/fixture",))
        workload = {"observations": observations}
        print(
            "PHASE10_TIMING",
            json.dumps(
                {
                    "reader_open_verify_close": samples(opening, 10),
                    "city_cache_miss": samples(lambda: misses("location")),
                    "asn_cache_miss": samples(lambda: misses("network")),
                    "asn_cache_hit": samples(lambda: provider.lookup("network", MATCH)),
                    "stage_enabled": samples(lambda: lookup(workload, provider)),
                    "stage_disabled": samples(lambda: lookup(workload, provider, permission=False)),
                },
                sort_keys=True,
            ),
        )
    finally:
        provider.close()
