"""Validate the additive Phase 14 schema and real PostgreSQL serialization."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from test_evidence import EML
from test_intelligence import seed
from test_multi_account_integration import isolated_database, migrate

from app.connectors.contract import Acquired
from app.connectors.private import PrivateSettings, Vault
from app.connectors.schema import acquisitions
from app.connectors.store import Mailboxes, utc
from app.evidence.integrity import sha256
from app.evidence.schema import events, objects, preferences
from app.evidence.store import append, create, custody, monitor_capture

FIXTURES = (isolated_database,)


@pytest.mark.integration
def test_postgres_migration_monitored_preservation_and_concurrent_custody(
    isolated_database,
    monkeypatch,
):
    db, url = isolated_database
    migrate(monkeypatch, url, "0009_phase13_insights")
    cid = "a" * 32
    with db.begin() as conn:
        aid = seed(conn, cid)
        conn.execute(
            update(acquisitions).where(acquisitions.c.id == aid).values(digest=sha256(EML))
        )
    migrate(monkeypatch, url, "head")
    config = PrivateSettings(owners={"owner-a": PasswordHasher().hash("fixture-only-password")})
    svc = Mailboxes(db, config, Vault(Fernet.generate_key()), {})
    _, owner = svc.login("owner-a", "fixture-only-password", None)
    case = create(svc, owner, cid, "Fixture evidence")["id"]
    with db.begin() as conn:
        assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one() == (
            "0012_phase16_response"
        )
        assert conn.execute(select(acquisitions.c.digest)).scalar_one() == sha256(EML)
        conn.execute(preferences.insert().values(mailbox=cid, generation=1, collection=case))
        message = Acquired(EML, "2026-12-20T14:10:00+00:00", "fixture_mime")
        assert (
            monitor_capture(
                conn,
                svc,
                cid,
                2,
                owner.name,
                aid,
                message,
                utc(),
                "fixture",
                dict,
            )
            is None
        )
        retained = monitor_capture(
            conn,
            svc,
            cid,
            1,
            owner.name,
            aid,
            message,
            utc(),
            "fixture",
            dict,
        )
        assert retained is not None and retained["status"] == "preserved"

    def write(index):
        with db.begin() as conn:
            return append(
                conn,
                svc,
                case,
                "EVIDENCE_REVIEWED",
                owner.name,
                evidence=retained["ids"][0],
                reason=str(index),
            )

    with ThreadPoolExecutor(max_workers=4) as executor:
        appended = list(executor.map(write, range(8)))
    assert len({event["sequence"] for event in appended}) == 8
    with db.begin() as conn:
        valid, journal = custody(conn, svc, case)
        assert valid and len(journal) == 15
        assert all(
            event["entry"]["previous_event"] == previous["entry"]["id"]
            for previous, event in zip(journal[:-1], journal[1:], strict=True)
        )
        assert any(event["entry"]["actor"] == "monitor_service" for event in journal)
        with pytest.raises(DBAPIError), conn.begin_nested():
            conn.execute(update(events).where(events.c.collection == case).values(kind="changed"))
        with pytest.raises(DBAPIError), conn.begin_nested():
            conn.execute(
                update(objects).where(objects.c.collection == case).values(digest="f" * 64)
            )
        assert custody(conn, svc, case)[0]
