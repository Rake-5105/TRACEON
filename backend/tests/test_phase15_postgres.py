"""Exercise the Phase 15 migration only in the disposable fixture schema."""

import statistics
import time
from pathlib import Path

import pytest
from alembic.config import Config
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from test_multi_account_integration import isolated_database, migrate

from alembic import command

_FIXTURE = isolated_database


@pytest.mark.integration
def test_phase15_migration_audit_history_and_query(isolated_database, monkeypatch):
    db, url = isolated_database
    migrate(monkeypatch, url, "0010_phase14_evidence")
    with db.begin() as conn:
        conn.execute(
            text("""
            INSERT INTO mailbox_owner_session (sid, owner, csrf, expiry)
            VALUES ('phase14-fixture', 'owner-a', 'fixture', 2147483647)
        """)
        )
    migrate(monkeypatch, url, "0011_phase15_audit")
    with db.begin() as conn:
        assert conn.scalar(text("SELECT owner FROM mailbox_owner_session")) == "owner-a"
        conn.execute(
            text("""
            INSERT INTO mailbox_security_audit
                (id, at, actor, action, route, status, outcome, request_id)
            SELECT n::text, now() + n * interval '1 second',
                'owner-' || (n % 8), 'POST', '/fixture', 200, 'success', 'fixture'
            FROM generate_series(1, 4000) AS n
        """)
        )
        conn.execute(text("ANALYZE mailbox_security_audit"))
        query = """
            SELECT id, at, actor, action, route, status, outcome, request_id
            FROM mailbox_security_audit WHERE actor = 'owner-1'
            ORDER BY at DESC, id DESC LIMIT 30
        """
        plan = "\n".join(conn.execute(text("EXPLAIN " + query)).scalars())
        assert "ix_mailbox_audit_actor_time" in plan
        sample = []
        for _ in range(25):
            before = time.perf_counter()
            assert len(conn.execute(text(query)).all()) == 30
            sample.append(1000 * (time.perf_counter() - before))
        print(
            f"PHASE15_AUDIT_QUERY n=25 p50_ms={statistics.median(sample):.3f} "
            f"p95_ms={sorted(sample)[23]:.3f}"
        )
    for statement in (
        "UPDATE mailbox_security_audit SET outcome = 'fixture'",
        "DELETE FROM mailbox_security_audit",
        "TRUNCATE mailbox_security_audit",
    ):
        with pytest.raises(DBAPIError, match="immutable evidence relation"), db.begin() as conn:
            conn.execute(text(statement))
    with db.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM mailbox_security_audit")) == 4000
    with monkeypatch.context() as local:
        local.setenv("DATABASE_URL", url.render_as_string(hide_password=False))
        command.downgrade(
            Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")),
            "0010_phase14_evidence",
        )
    with db.connect() as conn:
        assert conn.scalar(text("SELECT owner FROM mailbox_owner_session")) == "owner-a"
