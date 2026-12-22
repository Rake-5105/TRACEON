"""Actual Linux Celery, live local PostgreSQL and Redis, fake provider transport."""

import json
import os
import statistics
import subprocess
import time
import uuid
from pathlib import Path

import httpx
import pytest
from argon2 import PasswordHasher
from celery import Celery
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, func, select, update
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from app.connectors.contract import Identity
from app.connectors.gmail import Gmail
from app.connectors.http import Http
from app.connectors.private import PrivateSettings, Vault
from app.connectors.schema import acquisitions
from app.connectors.store import Mailboxes
from app.monitoring.runner import TASK
from app.monitoring.schema import events, jobs, monitors, results
from app.monitoring.service import Monitoring

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


def docker(*args, env=None, check=True):
    return subprocess.run(
        ["docker", *args],
        env=env,
        capture_output=True,
        text=True,
        check=check,
        timeout=55,
    )


def wait_for(predicate, timeout=35):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.25)
    pytest.fail("The isolated Linux worker did not reach the expected durable state.")


def test_dedicated_linux_worker_restart_without_ui(monkeypatch):
    host = os.environ.get("PHASE07_TEST_DATABASE_URL")
    image = os.environ.get("PHASE07_TEST_WORKER_IMAGE")
    if not host or not image:
        pytest.skip("Use scripts/phase07.ps1 -Action integration to enable the Linux worker test.")
    network = os.environ.get("PHASE07_TEST_NETWORK", "email-threat-platform_internal")
    research_enabled = os.environ.get("PHASE07_TEST_RESEARCH") == "1"
    # Include Docker startup and cold CPU bundle load in this test-only observation window.
    observation_timeout = 85 if research_enabled else 35
    base = create_engine(host, hide_parameters=True)
    suffix = uuid.uuid4().hex[:12]
    scoped = "phase07_fixture_" + suffix
    queue = "mailbox-fixture-" + suffix
    container = "traceon-monitor-check-" + suffix
    host_url = make_url(host).update_query_dict({"options": f"-csearch_path={scoped}"})
    database = create_engine(host_url, hide_parameters=True)
    broker_host = make_url(os.environ["CELERY_BROKER_URL"])
    redis_internal = broker_host.set(host="redis", port=6379)
    secret = Fernet.generate_key()
    env = dict(os.environ)
    env["P07_FIXTURE_CONTAINER_DB"] = host_url.set(host="postgres", port=5432).render_as_string(
        hide_password=False
    )
    env["CELERY_BROKER_URL"] = redis_internal.render_as_string(hide_password=False)
    env["CELERY_RESULT_BACKEND"] = redis_internal.set(database="1").render_as_string(
        hide_password=False
    )
    env["P07_FIXTURE_RESEARCH"] = "1" if research_enabled else "0"
    env["P07_FIXTURE_KEY"] = secret.decode()
    connection = Celery(broker=broker_host.render_as_string(hide_password=False))
    connection.conf.update(broker_connection_timeout=1, task_publish_retry=False)
    broken = Celery(broker="redis://127.0.0.1:1/0")
    broken.conf.update(broker_connection_timeout=1, task_publish_retry=False)
    with base.begin() as conn:
        conn.execute(CreateSchema(scoped))

    def publish(jid, lease):
        connection.send_task(TASK, args=(jid, lease), queue=queue, retry=False, ignore_result=True)

    def launch():
        fixture = Path(__file__).with_name("monitor_worker_fixture.py")
        mounts = [
            "--mount",
            f'type=bind,"source={fixture}",target=/app/backend/monitor_fixture.py,readonly',
        ]
        if research_enabled:
            for local, target in (
                ("datasets/raw/suffixes.dat", "/app/datasets/raw/suffixes.dat"),
                (
                    "datasets/private/phase045b/experiments/weak-v1/lock.json",
                    "/app/datasets/private/phase045b/experiments/weak-v1/lock.json",
                ),
                (
                    "datasets/private/phase045b/experiments/weak-v1/content.json",
                    "/app/datasets/private/phase045b/experiments/weak-v1/content.json",
                ),
                (
                    "datasets/private/phase045b/experiments/weak-v1/fusion.json",
                    "/app/datasets/private/phase045b/experiments/weak-v1/fusion.json",
                ),
                ("models/url/phi-v1/lock.json", "/app/models/url/phi-v1/lock.json"),
                ("models/url/phi-v1/bundle.json", "/app/models/url/phi-v1/bundle.json"),
            ):
                mounts.extend(
                    ["--mount", f'type=bind,"source={ROOT / local}",target={target},readonly']
                )
        names = [
            "CELERY_BROKER_URL",
            "CELERY_RESULT_BACKEND",
            "P07_FIXTURE_CONTAINER_DB",
            "P07_FIXTURE_KEY",
            "P07_FIXTURE_RESEARCH",
        ]
        options = [arg for name in names for arg in ("--env", name)]
        launched = docker(
            "run",
            "-d",
            "--rm",
            "--name",
            container,
            "--network",
            network,
            "--init",
            "--cap-drop",
            "ALL",
            *mounts,
            *options,
            image,
            "celery",
            "-A",
            "monitor_fixture:celery_app",
            "worker",
            "-Q",
            queue,
            "--loglevel=WARNING",
            "--concurrency=1",
            f"--hostname={container}@%h",
            env=env,
            check=False,
        )
        assert launched.returncode == 0, launched.stderr.strip()

    try:
        from test_multi_account_integration import migrate

        migrate(monkeypatch, host_url, "head")
        references = []
        scan_target = 100

        def provider(request):
            assert request.method == "GET" and request.url.host == "gmail.googleapis.com"
            if request.url.path.endswith("/profile"):
                return httpx.Response(200, json={"historyId": "100"})
            assert request.url.path.endswith("/history")
            assert int(request.url.params["startHistoryId"]) < scan_target
            return httpx.Response(
                200,
                json={
                    "historyId": str(scan_target),
                    "history": [
                        {
                            "messagesAdded": [
                                {"message": {"id": key, "labelIds": ["INBOX"]}}
                                for key in references
                            ],
                        }
                    ],
                },
            )

        provider_client = httpx.Client(transport=httpx.MockTransport(provider))
        adapter = Gmail(
            "fixture-client", "fixture-secret", "http://localhost", Http(provider_client)
        )
        password = "fixture-only-password"
        svc = Mailboxes(
            database,
            PrivateSettings(
                owners={"sample-owner": PasswordHasher().hash(password)},
                research_enabled=research_enabled,
            ),
            Vault(secret),
            {"gmail": adapter},
        )
        _, owner = svc.login("sample-owner", password, None)
        cid = svc.connected(
            owner,
            "gmail",
            Identity("phase07-harmless-account"),
            {"access": "fixture-access", "expiry": time.time() + 3600},
        )
        monitor = Monitoring(svc)
        monitor.control(owner, cid, "start", research_enabled)
        assert monitor.sync()

        def intake(*keys):
            nonlocal scan_target
            scan_target += 1
            references[:] = keys
            with database.begin() as conn:
                conn.execute(update(monitors).values(next_sync=0))
            assert monitor.sync()

        def state(expected):
            with database.connect() as conn:
                done = conn.execute(
                    select(func.count())
                    .select_from(jobs)
                    .where(
                        jobs.c.state.in_(("acquired", "unavailable")),
                    )
                ).scalar_one()
            return done == expected

        intake("fixture-one", "fixture-two")
        with broken.connection_for_write(url="redis://127.0.0.1:1/0") as offline:
            assert not monitor.dispatch(
                lambda *args: broken.send_task(
                    TASK,
                    args=args,
                    queue=queue,
                    retry=False,
                    connection=offline,
                    ignore_result=True,
                )
            )
        with database.begin() as conn:
            assert conn.execute(select(func.count()).select_from(jobs)).scalar_one() == 2
            assert conn.execute(select(monitors.c.cursor)).scalar_one()
            conn.execute(update(jobs).values(available_at=0))
        assert monitor.dispatch(publish)
        assert monitor.dispatch(publish)
        launch()
        wait_for(lambda: state(2), timeout=observation_timeout)
        docker("stop", "-t", "10", container)

        monitor.control(owner, cid, "pause")
        assert monitor.claim_sync() is None
        monitor = Monitoring(svc)
        monitor.control(owner, cid, "resume")
        intake("fixture-one", "fixture-three", "missing")
        sent = []
        assert monitor.dispatch(lambda *args: sent.append(args))
        with database.begin() as conn:
            conn.execute(
                update(jobs)
                .where(jobs.c.id == sent[0][0])
                .values(state="running", attempts=1, leased_until=0)
            )
        for _ in range(3):
            assert monitor.dispatch(publish)
        publish(*sent[0])  # stale lease delivered after the recovery enqueue
        launch()
        wait_for(lambda: state(5), timeout=observation_timeout)
        with database.connect() as conn:
            assert conn.execute(select(func.count()).select_from(acquisitions)).scalar_one() == 3
            assert (
                conn.execute(
                    select(func.count())
                    .select_from(jobs)
                    .where(
                        jobs.c.state == "unavailable",
                    )
                ).scalar_one()
                == 1
            )
            persisted = conn.execute(select(results.c.state)).scalars().all()
            if research_enabled:
                assert len(persisted) == 3
            else:
                assert persisted == []
            stage_rows = (
                conn.execute(
                    select(events.c.detail).where(
                        events.c.kind.in_(("alert", "processing")),
                    )
                )
                .scalars()
                .all()
            )
        stages = {}
        for field in ("queue_wait_ms", "retrieval_ms", "parse_ms", "inference_ms"):
            values = sorted(row[field] for row in stage_rows if row.get(field) is not None)
            if values:
                stages[field] = {
                    "count": len(values),
                    "p50": statistics.median(values),
                    "p95_nearest_rank": values[-1],
                }
        for runtime in ("cold", "warm"):
            values = sorted(
                row["inference_ms"] for row in stage_rows
                if row.get("inference_ms") is not None
                and row.get("observations", {}).get("runtime") == runtime
            )
            if values:
                stages[f"{runtime}_inference_ms"] = {
                    "count": len(values), "p50": statistics.median(values),
                    "p95_nearest_rank": values[-1],
                }
        print(
            "PHASE07_ACTUAL_WORKER",
            json.dumps(
                {
                    "durable_jobs": 5,
                    "acquisitions": 3,
                    "unavailable": 1,
                    "research_states": persisted,
                    "stages": stages,
                },
                sort_keys=True,
            ),
        )
        svc.disconnect(owner, cid)
        assert monitor.claim_sync() is None
    finally:
        docker("stop", "-t", "10", container, check=False)
        with connection.connection_for_write() as conn:
            conn.default_channel.queue_delete(queue)
        connection.close()
        broken.close()
        database.dispose()
        with base.begin() as conn:
            conn.execute(DropSchema(scoped, cascade=True))
        base.dispose()
