"""Validate a Phase 07 upgrade and two provider fixtures with real Linux Celery."""

import hashlib
import json
import os
import statistics
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from threading import Barrier

import httpx
import pytest
from alembic.config import Config
from argon2 import PasswordHasher
from celery import Celery
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, func, insert, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateSchema, DropSchema
from test_monitoring_integration import docker, wait_for

from alembic import command
from app import attachments as static
from app.connectors.contract import Identity
from app.connectors.gmail import Gmail
from app.connectors.http import Http
from app.connectors.private import PrivateSettings, Vault
from app.connectors.schema import acquisitions, connections
from app.connectors.store import Mailboxes
from app.forensics.schema import results as forensic_results
from app.forensics.store import configure as configure_forensics
from app.forensics.store import detail as forensic_detail
from app.infrastructure import store as geo_store
from app.infrastructure.provider import LocalProvider
from app.infrastructure.schema import results as geo_results
from app.monitoring.runner import TASK
from app.monitoring.schema import events, jobs, monitors
from app.monitoring.service import Monitoring

pytestmark = pytest.mark.integration


@pytest.fixture
def isolated_database():
    url = os.environ.get("PHASE07_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set PHASE07_TEST_DATABASE_URL to dedicated development PostgreSQL.")
    test_schema = "phase08_fixture_" + uuid.uuid4().hex[:12]
    host = make_url(url)
    core = create_engine(host, hide_parameters=True)
    url = host.update_query_dict({"options": f"-csearch_path={test_schema}"})
    with core.begin() as conn:
        conn.execute(CreateSchema(test_schema))
    db = create_engine(url, hide_parameters=True)
    try:
        yield db, url
    finally:
        db.dispose()
        with core.begin() as conn:
            conn.execute(DropSchema(test_schema, cascade=True))
        core.dispose()


def migrate(monkeypatch, url, target):
    with monkeypatch.context() as local:
        local.setenv("DATABASE_URL", url.render_as_string(hide_password=False))
        command.upgrade(Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")), target)


def test_upgrade_retains_legacy_cursor_and_rejects_foreign_acquisition(
    isolated_database,
    monkeypatch,
):
    db, url = isolated_database
    migrate(monkeypatch, url, "0003_phase07_monitoring")
    a, b, aid = "a" * 32, "b" * 32, "c" * 32
    with db.begin() as conn:
        for cid in (a, b):
            conn.execute(
                insert(connections).values(
                    id=cid,
                    owner="sample-owner",
                    provider="gmail",
                    account=cid,
                    tenant="same",
                    status="connected",
                    generation=1,
                    cooldown=0,
                )
            )
        conn.execute(
            insert(monitors).values(
                connection=a,
                generation=1,
                enabled=True,
                experimental=False,
                state="active",
                transport="gmail_history",
                next_sync=1,
                cursor=b"legacy-cursor",
            )
        )
        conn.execute(
            insert(acquisitions).values(
                id=aid,
                connection=a,
                message_key="key",
                digest="digest",
                acquired_at="fixture-time",
                parser_version="1",
                representation="gmail_raw",
                byte_count=1,
            )
        )
    migrate(monkeypatch, url, "0004_phase08_accounts")
    with db.begin() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0004_phase08_accounts"
        )
        assert conn.execute(select(monitors.c.cursor)).scalar_one() == b"legacy-cursor"
        assert conn.execute(select(acquisitions.c.acquired_at)).scalar_one() == "fixture-time"
        assert conn.execute(text("SELECT count(*) FROM mailbox_account_profile")).scalar_one() == 2
        conn.execute(
            insert(monitors).values(
                connection=b,
                generation=1,
                enabled=True,
                experimental=False,
                state="active",
                transport="gmail_history",
                next_sync=1,
            )
        )
        with pytest.raises(IntegrityError), conn.begin_nested():
            conn.execute(
                insert(jobs).values(
                    id="d" * 32,
                    connection=b,
                    generation=1,
                    page=1,
                    message_key="key",
                    reference=b"x",
                    discovered_at=1,
                    state="acquired",
                    available_at=1,
                    acquisition=aid,
                )
            )

    migrate(monkeypatch, url, "0007_phase11_attachments")
    with db.connect() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0007_phase11_attachments"
        )
        assert conn.execute(
            select(monitors.c.cursor).where(monitors.c.connection == a)
        ).scalar_one() == (b"legacy-cursor")
        assert conn.execute(select(acquisitions.c.digest)).scalar_one() == "digest"
        assert conn.execute(select(func.count()).select_from(forensic_results)).scalar_one() == 0
        assert conn.execute(select(func.count()).select_from(geo_results)).scalar_one() == 0


def test_same_provider_linux_parallel_restart_and_cap(isolated_database, monkeypatch):
    image = os.environ.get("PHASE07_TEST_WORKER_IMAGE")
    if not image:
        pytest.skip("Run scripts/phase07.ps1 -Action integration to build the Linux fixture image.")
    db, url = isolated_database
    migrate(monkeypatch, url, "head")
    suffix = uuid.uuid4().hex[:10]
    queue, container = "phase08-fixture-" + suffix, "traceon-monitor-check-multi-" + suffix
    key = Fernet.generate_key()
    broker_url = make_url(os.environ["CELERY_BROKER_URL"])
    internal = broker_url.set(host="redis", port=6379)
    broker = Celery(broker=broker_url.render_as_string(hide_password=False))
    env = dict(os.environ)
    env.update(
        CELERY_BROKER_URL=internal.render_as_string(hide_password=False),
        CELERY_RESULT_BACKEND=internal.set(database="1").render_as_string(hide_password=False),
        P07_FIXTURE_CONTAINER_DB=url.set(host="postgres", port=5432).render_as_string(
            hide_password=False
        ),
        P07_FIXTURE_RESEARCH="0",
        P07_FIXTURE_KEY=key.decode(),
    )

    fixtures = Path(__file__).resolve().parents[2] / ".cache" / "phase10-fixtures"
    paths = {
        "location": fixtures / "GeoIP2-City-Test.mmdb",
        "network": fixtures / "GeoLite2-ASN-Test.mmdb",
    }
    has_fixture = all(path.exists() for path in paths.values())
    reader = LocalProvider(fixtures, fixtures=paths if has_fixture else None)
    monkeypatch.setattr(geo_store, "local", lambda: reader)
    if has_fixture:
        env["P10_FIXTURE_DATA"] = "/tmp/phase10-data"

    def launch():
        fixture = Path(__file__).with_name("monitor_worker_fixture.py")
        options = [
            arg
            for name in (
                "CELERY_BROKER_URL",
                "CELERY_RESULT_BACKEND",
                "P07_FIXTURE_CONTAINER_DB",
                "P07_FIXTURE_KEY",
                "P07_FIXTURE_RESEARCH",
            )
            for arg in ("--env", name)
        ]
        if has_fixture:
            options.extend(
                (
                    "--env",
                    "P10_FIXTURE_DATA",
                    "--mount",
                    f'type=bind,"source={fixtures}",target=/tmp/phase10-data,readonly',
                )
            )
        if channel := os.getenv("PHASE11_TEST_CHANNEL"):
            options.extend(
                (
                    "--env",
                    "TRACEON_ATTACHMENT_SOCKET=/run/traceon-static/scan.sock",
                    "--mount",
                    f"type=volume,source={channel},target=/run/traceon-static,readonly",
                )
            )
        reply = docker(
            "run",
            "-d",
            "--rm",
            "--name",
            container,
            "--network",
            os.environ.get("PHASE07_TEST_NETWORK", "email-threat-platform_internal"),
            "--init",
            "--cap-drop",
            "ALL",
            "--mount",
            f'type=bind,"source={fixture}",target=/app/backend/monitor_fixture.py,readonly',
            *options,
            image,
            "celery",
            "-A",
            "monitor_fixture:celery_app",
            "worker",
            "-Q",
            queue,
            "--loglevel=WARNING",
            "--concurrency=2",
            env=env,
            check=False,
        )
        assert reply.returncode == 0, reply.stderr.strip()

    def publish(jid, lease):
        broker.send_task(TASK, args=(jid, lease), queue=queue, retry=False, ignore_result=True)

    mail = {"multi-a": (100, []), "multi-b": (200, [])}
    throttle = set()
    measured = []
    rendezvous = None

    def provider(request):
        start = time.perf_counter()
        access = request.headers["Authorization"].removeprefix("Bearer ")
        anchor, arrivals = mail[access]
        assert request.method == "GET" and request.url.host == "gmail.googleapis.com"
        if request.url.path.endswith("/profile"):
            return httpx.Response(200, json={"historyId": str(anchor)})
        if rendezvous is not None:
            rendezvous.wait(timeout=6)
        assert request.url.params["startHistoryId"] == str(anchor - 1)
        measured.append(round((time.perf_counter() - start) * 1000, 2))
        if access in throttle:
            return httpx.Response(429, headers={"Retry-After": "2"})
        return httpx.Response(
            200,
            json={
                "historyId": str(anchor),
                "history": [
                    {
                        "messagesAdded": [
                            {"message": {"id": mid, "labelIds": ["INBOX"]}} for mid in arrivals
                        ]
                    },
                ],
            },
        )

    transport = httpx.Client(transport=httpx.MockTransport(provider))
    adapter = Gmail("fixture-client", "fixture-secret", "http://localhost", Http(transport))
    password = "fixture-only-password"
    svc = Mailboxes(
        db,
        PrivateSettings(
            owners={"sample-owner": PasswordHasher().hash(password)},
            max_active_monitors=2,
        ),
        Vault(key),
        {"gmail": adapter},
    )
    _, owner = svc.login("sample-owner", password, None)

    def mailbox(account):
        return svc.connected(
            owner,
            "gmail",
            Identity(account),
            {
                "access": account,
                "expiry": time.time() + 3600,
            },
        )

    a, b, c = (mailbox("multi-" + item) for item in ("a", "b", "c"))
    monitor = Monitoring(svc, 5)
    monitor.control(owner, a, "start")
    assert monitor.sync()
    counts = []
    sync_samples: dict[str, list[float]] = {"single": [], "two_parallel": []}

    def due(*accounts):
        with db.begin() as conn:
            conn.execute(update(monitors).values(next_sync=time.time() + 300))
            conn.execute(
                update(monitors).where(monitors.c.connection.in_(accounts)).values(next_sync=0)
            )

    def acquired(number):
        with db.connect() as conn:
            return (
                conn.execute(select(func.count()).select_from(acquisitions)).scalar_one() == number
            )

    def stages():
        with db.connect() as conn:
            return list(
                conn.execute(
                    select(events.c.connection, events.c.detail)
                    .where(
                        events.c.kind == "processing",
                        events.c.state == "analysis_disabled",
                    )
                    .order_by(events.c.id)
                ).all()
            )

    def submit_before(count):
        deadline = time.monotonic() + 15
        while len(counts) < count and time.monotonic() < deadline:
            if monitor.dispatch(publish):
                counts.append(1)
            else:
                time.sleep(0.1)
        assert len(counts) == count

    def contender(cid, ready):
        ready.wait()
        try:
            monitor.control(owner, cid, "start")
            return cid
        except Exception as error:
            assert getattr(error, "code", None) == "monitor_limit_reached"
            return None

    try:
        configure_forensics(svc, owner, a, True)
        geo_store.configure(svc, owner, a, True)
        if os.getenv("PHASE11_TEST_CHANNEL"):
            static.configure(svc, owner, a, True, False)
        launch()
        mail["multi-a"] = (101, ["fixture-shared"])
        due(a)
        started = time.perf_counter()
        assert monitor.sync()
        sync_samples["single"].append(round((time.perf_counter() - started) * 1000, 2))
        submit_before(1)
        wait_for(lambda: acquired(1))

        ready = Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = [pool.submit(contender, cid, ready) for cid in (b, c)]
            admitted = [item.result(timeout=8) for item in outcomes if item]
        assert sum(cid is not None for cid in admitted) == 1
        if admitted[0] != b:
            monitor.control(owner, c, "pause")
            monitor.control(owner, b, "start")
        due(b)
        assert monitor.sync()
        mail["multi-a"] = (102, ["fixture-a-second"])
        mail["multi-b"] = (201, ["fixture-shared"])
        due(a, b)
        rendezvous = Barrier(2)

        def sync_timed():
            started = time.perf_counter()
            result = monitor.sync()
            sync_samples["two_parallel"].append(round((time.perf_counter() - started) * 1000, 2))
            return result

        with ThreadPoolExecutor(max_workers=2) as pool:
            calls = [pool.submit(sync_timed) for _ in range(2)]
            assert all(item.result(timeout=10) for item in calls)
        rendezvous = None
        submit_before(3)
        wait_for(lambda: acquired(3))
        both = stages()[1:3]
        assert {row.connection for row in both} == {a, b}
        ends = [datetime.fromisoformat(row.detail["retrieved_at"]).timestamp() for row in both]
        starts = [
            end - row.detail["retrieval_ms"] / 1000 for end, row in zip(ends, both, strict=True)
        ]
        assert max(starts) < min(ends), "Linux fixture retrievals did not overlap"

        monitor.control(owner, a, "pause")
        mail["multi-b"] = (202, ["fixture-b-second"])
        due(a, b)
        assert monitor.sync()
        assert monitor.claim_sync() is None
        submit_before(4)
        wait_for(lambda: acquired(4))
        docker("stop", "-t", "10", container)
        monitor = Monitoring(svc, 5)
        monitor.control(owner, a, "resume")
        mail["multi-a"] = (103, ["fixture-a-third"])
        mail["multi-b"] = (203, ["fixture-b-third"])
        throttle.add("multi-a")
        due(a, b)
        assert monitor.sync() and monitor.sync()
        assert monitor.view(owner, a)["state"] == "throttled"
        submit_before(5)
        launch()
        wait_for(lambda: acquired(5))
        throttle.clear()
        with db.begin() as conn:
            conn.execute(update(connections).where(connections.c.id == a).values(cooldown=0))
        due(a)
        assert monitor.sync()
        submit_before(6)
        wait_for(lambda: acquired(6))
        with db.connect() as conn:
            records = conn.execute(select(acquisitions.c.connection, acquisitions.c.digest)).all()
            assert {row.connection for row in records} == {a, b}
            assert len(records) == 6
            first = (
                conn.execute(
                    select(acquisitions.c.digest).where(
                        acquisitions.c.message_key == hashlib.sha256(b"fixture-shared").hexdigest()
                    )
                )
                .scalars()
                .all()
            )
            assert len(first) == 2 and len(set(first)) == 1
            scoped = conn.execute(
                select(
                    forensic_results.c.acquisition,
                    forensic_results.c.payload,
                    acquisitions.c.connection,
                    acquisitions.c.digest,
                ).join(acquisitions, acquisitions.c.id == forensic_results.c.acquisition)
            ).all()
            assert len(scoped) == 3 and {row.connection for row in scoped} == {a}
            assert all(
                b"Subject:" not in row.payload and b"fixture" not in row.payload for row in scoped
            )
        forensic_samples = []
        for row in scoped:
            result = forensic_detail(svc, owner, a, row.acquisition)
            assert result["provenance"]["acquisition_sha256"] == row.digest
            assert result["provenance"]["header_sha256"]
            assert result["authentication"]["spf"]["status"] == "not_evaluated"
            forensic_samples.append(result["timing_ms"])
        stage_rows = stages()
        refs = [row.detail["forensic"] for row in stage_rows if "forensic" in row.detail]
        assert all(set(ref) == {"id", "status"} for ref in refs)
        assert {ref["id"] for ref in refs} == {row.acquisition for row in scoped}
        print(
            "PHASE09_FORENSIC_WORKER",
            json.dumps({"opted_in": 3, "opted_out": 0, "timing_ms": forensic_samples}),
        )
        with db.connect() as conn:
            stored_geos = conn.execute(
                select(geo_results.c.id, acquisitions.c.connection).join(
                    acquisitions,
                    acquisitions.c.id == geo_results.c.acquisition,
                )
            ).all()
        assert len(stored_geos) == 3 and {row.connection for row in stored_geos} == {a}
        geo_refs = [
            row.detail["infrastructure"] for row in stage_rows if "infrastructure" in row.detail
        ]
        assert {ref["id"] for ref in geo_refs} == {row.id for row in stored_geos}
        geo_reports = [geo_store.detail(svc, owner, a, ref["id"]) for ref in geo_refs]
        if has_fixture:
            assert all(row["enriched"] == 1 for row in geo_reports)
        print(
            "PHASE10_WORKER",
            json.dumps(
                {
                    "opted_in": len(geo_reports),
                    "opted_out": 0,
                    "real_test_reader": has_fixture,
                    "stage_ms": [row["original_lookup_ms"] for row in geo_reports],
                }
            ),
        )
        if os.getenv("PHASE11_TEST_CHANNEL"):
            with db.connect() as conn:
                attachments = conn.execute(
                    select(static.results.c.id, acquisitions.c.connection).join(
                        acquisitions,
                        acquisitions.c.id == static.results.c.acquisition,
                    )
                ).all()
            assert len(attachments) == 3 and {item.connection for item in attachments} == {a}
            parts = [static.detail(svc, owner, a, item.id) for item in attachments]
            assert all(
                item["parts"][0]["sha256"] and item["urls"][0]["host"] == "example.org"
                for item in parts
            )
            print(
                "PHASE11_WORKER",
                json.dumps({"results": len(parts), "stage_ms": [p["scan_ms"] for p in parts]}),
            )
        geo_store.configure(svc, owner, a, False)
        assert not geo_store.detail(svc, owner, a, geo_refs[0]["id"])["enriched"]
        svc.disconnect(owner, a)
        reader.close()
        assert monitor.view(owner, b)["enabled"]
        resources = docker(
            "stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", container, check=False
        )

        def stats(values):
            return {"n": len(values), "p50": statistics.median(values), "p95": max(values)}

        print(
            "PHASE08_WORKER",
            json.dumps(
                {
                    "single": {
                        name: stats([stage_rows[0].detail[name]])
                        for name in ("queue_wait_ms", "retrieval_ms", "parse_ms")
                    },
                    "two_parallel": {
                        name: stats([row.detail[name] for row in both])
                        for name in ("queue_wait_ms", "retrieval_ms", "parse_ms")
                    },
                    "discovery_fixture_ms": stats(measured),
                    "sync_round_ms": {name: stats(values) for name, values in sync_samples.items()},
                    "worker_resource_snapshot": resources.stdout.strip()
                    if resources.returncode == 0
                    else None,
                    "acquired": 6,
                    "overlap_verified": True,
                },
                sort_keys=True,
            ),
        )
    finally:
        docker("stop", "-t", "10", container, check=False)
        with broker.connection_for_write() as conn:
            conn.default_channel.queue_delete(queue)
        broker.close()
        transport.close()
