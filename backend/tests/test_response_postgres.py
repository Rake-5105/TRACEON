"""Exercise the Phase 16 migration and mailbox serialization on disposable PostgreSQL."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from test_intelligence import seed
from test_multi_account_integration import isolated_database, migrate

from app.connectors.contract import Unavailable
from app.connectors.private import PrivateSettings, Vault
from app.connectors.schema import acquisitions
from app.connectors.store import Mailboxes
from app.response import store
from app.response.schema import journal, quarantine

_FIXTURE = isolated_database


@pytest.mark.integration
def test_phase16_upgrade_and_concurrent_local_execution(isolated_database, monkeypatch):
    db, url = isolated_database
    migrate(monkeypatch, url, "0011_phase15_audit")
    cid = "a" * 32
    with db.begin() as conn:
        aid = seed(conn, cid)
        original = conn.execute(select(acquisitions)).mappings().one()
    migrate(monkeypatch, url, "head")
    config = PrivateSettings(owners={"owner-a": PasswordHasher().hash("fixture-only-password")})
    svc = Mailboxes(db, config, Vault(Fernet.generate_key()), {})
    _, owner = svc.login("owner-a", "fixture-only-password", None)
    with db.begin() as conn:
        svc.connection(conn, owner, cid, locked=True)
        assert (
            conn.scalar(text("SELECT version_num FROM alembic_version")) == "0012_phase16_response"
        )
        store.set_policy(
            conn,
            svc,
            owner,
            cid,
            {"mode": "approval", "risk_required": False, "separate_approver": False},
            "fixture",
        )

    def submit(nonce):
        try:
            with db.begin() as conn:
                mailbox = svc.connection(conn, owner, cid, locked=True)
                return store.propose(
                    conn,
                    svc,
                    owner,
                    mailbox,
                    aid,
                    {
                        "nonce": nonce * 32,
                        "action": "quarantine",
                        "reason": "fixture review",
                    },
                    "fixture",
                )["id"]
        except Unavailable as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outputs = list(pool.map(submit, ["1", "2"]))
    assert outputs.count("response_already_pending") == 1
    rid = next(value for value in outputs if value != "response_already_pending")

    def transition(decision):
        with db.begin() as conn:
            mailbox = svc.connection(conn, owner, cid, locked=True)
            svc.alive(conn, owner)
            return store.transition(
                conn, svc, owner, mailbox, rid, decision, "fixture review", "fixture"
            )["status"]

    assert transition("approve") == "approved"
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(transition, ["execute", "execute"])) == ["succeeded", "succeeded"]
    with db.connect() as conn:
        assert conn.scalar(select(quarantine.c.active)) is True
        assert (
            conn.scalar(
                select(func.count())
                .select_from(journal)
                .where(journal.c.action == "response_execute")
            )
            == 1
        )
        assert conn.execute(select(acquisitions)).mappings().one() == original
    with pytest.raises(DBAPIError, match="immutable evidence relation"), db.begin() as conn:
        conn.execute(text("DELETE FROM response_journal"))
