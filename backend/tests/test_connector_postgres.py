"""Dedicated PostgreSQL schema, provider-shaped fixture, and concurrent duplicate check."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor

import pytest
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, func, select
from sqlalchemy.schema import CreateSchema, DropSchema
from test_connectors import Fake
from test_multi_account_integration import migrate

from app.connectors.contract import Identity
from app.connectors.private import PrivateSettings, Vault
from app.connectors.schema import acquisitions
from app.connectors.store import Mailboxes


@pytest.mark.integration
def test_postgres_concurrent_dedup_and_owner_boundary(monkeypatch):
    url = os.environ.get("PHASE06_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set the explicit local Phase 06 test database URL")
    from sqlalchemy.engine import make_url

    target = make_url(url)
    if target.get_backend_name() != "postgresql" or target.host not in ("127.0.0.1", "localhost"):
        pytest.fail("Expected a dedicated local PostgreSQL test resource")
    name = "phase06_fixture_" + uuid.uuid4().hex
    admin = create_engine(url, hide_parameters=True)
    con = create_engine(
        url, hide_parameters=True, connect_args={"options": f"-csearch_path={name}"}
    )
    with admin.begin() as tx:
        tx.execute(CreateSchema(name))
    try:
        migrate(monkeypatch, target.update_query_dict({"options": f"-csearch_path={name}"}), "head")
        fake = Fake()
        password = PasswordHasher().hash("unique-fixture-password")
        config = PrivateSettings(owners={"alpha-fixture": password, "beta-fixture": password})
        svc = Mailboxes(con, config, Vault(Fernet.generate_key()), {"gmail": fake})
        _, owner = svc.login("alpha-fixture", "unique-fixture-password", None)
        _, other = svc.login("beta-fixture", "unique-fixture-password", None)
        cid = svc.connected(
            owner,
            "gmail",
            Identity("same-provider-account"),
            {
                "access": "fixture",
                "expiry": fake.expiry,
            },
            oauth_callback=True,
        )
        other_id = svc.connected(
            other,
            "gmail",
            Identity("same-provider-account"),
            {
                "access": "fixture",
                "expiry": fake.expiry,
            },
            oauth_callback=True,
        )
        assert cid != other_id
        handle = svc.inbox(owner, cid, 5)[0]["handle"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(svc.acquire, owner, cid, handle, False) for _ in range(2)]
            assert sorted(f.result(timeout=10)["duplicate"] for f in futures) == [False, True]
        other_handle = svc.inbox(other, other_id, 5)[0]["handle"]
        assert svc.acquire(other, other_id, other_handle, False)["duplicate"] is False
        with con.connect() as read:
            assert read.execute(select(func.count()).select_from(acquisitions)).scalar_one() == 2
    finally:
        con.dispose()
        with admin.begin() as tx:
            tx.execute(DropSchema(name, cascade=True))
        admin.dispose()
