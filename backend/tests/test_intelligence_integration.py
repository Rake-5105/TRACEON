"""Exercise the additive migration and durable reassessment through Linux Celery."""

import os
import time
import uuid
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from celery import Celery
from cryptography.fernet import Fernet
from sqlalchemy import select, text, update
from sqlalchemy.engine import make_url
from test_intelligence import seed
from test_monitoring_integration import docker, wait_for
from test_multi_account_integration import isolated_database, migrate

from app.connectors.contract import Acquired
from app.connectors.private import PrivateSettings, Vault
from app.connectors.schema import acquisitions
from app.connectors.store import Mailboxes, utc
from app.features import parse_message
from app.insights.schema import leads, preferences
from app.insights.store import capture as capture_insight
from app.intelligence.indicators import normalize
from app.intelligence.providers import Finding
from app.intelligence.refresh import TASK, dispatch
from app.intelligence.schema import revisions
from app.intelligence.store import capture, ingest

FIXTURES = (isolated_database,)
pytestmark = pytest.mark.integration


@pytest.mark.parametrize("phase", [12, 13])
def test_postgres_upgrade_and_celery_reassessment(isolated_database, monkeypatch, phase):
    image = os.environ.get("PHASE07_TEST_WORKER_IMAGE")
    if not image:
        pytest.skip("Build the existing monitoring fixture image to test Linux Celery.")
    db, url = isolated_database
    previous = "0007_phase11_attachments" if phase == 12 else "0008_phase12_intelligence"
    target = "0008_phase12_intelligence" if phase == 12 else "0009_phase13_insights"
    migrate(monkeypatch, url, previous)
    cid = "a" * 32
    with db.begin() as conn:
        aid = seed(conn, cid)
        conn.execute(update(acquisitions).where(acquisitions.c.id == aid).values(acquired_at=utc()))
    migrate(monkeypatch, url, target)
    key = Fernet.generate_key()
    config = PrivateSettings(owners={"owner-a": PasswordHasher().hash("fixture-only-password")})
    svc = Mailboxes(db, config, Vault(key), {})
    with db.begin() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == target
        assert conn.execute(select(acquisitions.c.id)).scalar_one() == aid
        capture(conn, svc, cid, 1, aid, ("https://example.org/mail",), None, manual=True)
        ingest(
            conn,
            svc,
            "owner-a",
            "local",
            [Finding(normalize("domain", "example.org"), "malicious", reference="case")],
            time.time(),
            3600,
        )
        if phase == 13:
            conn.execute(
                preferences.insert().values(
                    mailbox=cid,
                    generation=1,
                    campaigns=True,
                    behavior=True,
                    window_days=30,
                    similarity=0.65,
                    rules=True,
                    due=0,
                    status="queued",
                )
            )
            other = uuid.uuid4().hex
            raw = b"From: sample@example.org\r\nSubject: Fixture\r\n\r\nhttps://example.org/mail"
            conn.execute(
                acquisitions.insert().values(
                    id=other,
                    connection=cid,
                    message_key="two",
                    digest="fixture",
                    byte_count=len(raw),
                    parser_version="1",
                    acquired_at=utc(),
                    representation="fixture",
                )
            )
            parsed = parse_message(raw)
            for acquisition in (aid, other):
                capture_insight(
                    conn,
                    svc,
                    cid,
                    1,
                    acquisition,
                    Acquired(raw, None, "fixture"),
                    parsed,
                    parsed.links or (),
                    None,
                    context={},
                )
            ingest(
                conn,
                svc,
                "owner-a",
                "local",
                [Finding(normalize("url", "https://example.org/mail"), "malicious")],
                time.time(),
                3600,
            )
    ident = uuid.uuid4().hex[:12]
    queue = "phase12-" + ident
    container = "traceon-phase12-" + ident
    dsn = url.set(host="postgres", port=5432).render_as_string(hide_password=False)
    broker_url = make_url(os.environ["CELERY_BROKER_URL"])
    internal = broker_url.set(host="redis", port=6379)
    env = dict(os.environ)
    env.update(
        P07_FIXTURE_CONTAINER_DB=dsn,
        P07_FIXTURE_KEY=key.decode(),
        CELERY_BROKER_URL=internal.render_as_string(hide_password=False),
        CELERY_RESULT_BACKEND=internal.set(database="1").render_as_string(hide_password=False),
        APP_ENV="test",
        APP_VERSION="phase12-test",
        DATABASE_URL=dsn,
        REDIS_URL=internal.set(database="1").render_as_string(hide_password=False),
        DEV_API_TOKEN="fixture-only-token-for-intelligence-tests",
        TI_URLHAUS_ENABLED="false",
        TI_ABUSEIPDB_ENABLED="false",
    )
    broker = Celery(broker=broker_url.render_as_string(hide_password=False))
    fixture = Path(__file__).with_name("monitor_worker_fixture.py")
    names = (
        "P07_FIXTURE_CONTAINER_DB",
        "P07_FIXTURE_KEY",
        "CELERY_BROKER_URL",
        "CELERY_RESULT_BACKEND",
        "APP_ENV",
        "APP_VERSION",
        "DATABASE_URL",
        "REDIS_URL",
        "DEV_API_TOKEN",
        "TI_URLHAUS_ENABLED",
        "TI_ABUSEIPDB_ENABLED",
    )
    options = [arg for name in names for arg in ("--env", name)]
    command = [
        "run",
        "-d",
        "--rm",
        "--name",
        container,
        "--network",
        os.environ.get("PHASE07_TEST_NETWORK", "email-threat-platform_internal"),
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
        "--concurrency=1",
        "--loglevel=WARNING",
    ]
    published = []

    def publish(token):
        broker.send_task(TASK, args=(token,), queue=queue, retry=False, ignore_result=True)
        published.append(token)

    def history():
        with db.connect() as conn:
            return conn.execute(select(revisions.c.state)).scalars().all()

    def projected():
        with db.connect() as conn:
            return conn.execute(select(leads.c.severity)).scalars().all()

    try:
        dispatch(svc, publish)
        dispatch(svc, publish)
        assert len(published) == 1
        assert history() == []
        started = docker(*command, env=env, check=False)
        assert started.returncode == 0, "Could not start the isolated Phase 12 fixture worker"
        expected = ["malicious"] * (2 if phase == 13 else 1)
        assert wait_for(lambda: history() == expected)
        if phase == 13:
            assert wait_for(projected) == ["medium"]
        broker.send_task(TASK, args=(published[0],), queue=queue, ignore_result=True)
        assert history() == expected
    finally:
        docker("stop", "--time", "5", container, check=False)
        broker.close()
