"""Acquisition-scoped access to sanitized forensic results."""

import json
import logging
from typing import TYPE_CHECKING, Any

from sqlalchemy import Connection, Select, select

from app.connectors.contract import Acquired, Secret, Unavailable
from app.connectors.schema import acquisitions, connections

from .analysis import POLICY, VERSION, analyse
from .schema import results, settings

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes, Owner

LOGGER = logging.getLogger(__name__)
CONTEXT = "offline"
MAX_RESULT = 98304


def enabled(conn: Connection, cid: str, generation: int) -> bool:
    return bool(
        conn.execute(
            select(settings.c.enabled).where(
                settings.c.connection == cid,
                settings.c.generation == generation,
            )
        ).scalar_one_or_none()
    )


def configure(svc: "Mailboxes", owner: "Owner", cid: str, value: bool) -> Secret:
    from app.monitoring.service import event

    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid, locked=True)
        svc.check(mailbox)
        generation = mailbox["generation"]
        stmt = svc.insert_unique(conn, settings).values(
            connection=cid,
            generation=generation,
            enabled=value,
        )
        conn.execute(
            stmt.on_conflict_do_update(
                index_elements=["connection"], set_={"generation": generation, "enabled": value}
            )
        )
        event(conn, cid, "account", "forensics_enabled" if value else "forensics_disabled")
    return {"enabled": value}


def key(cid: str, acquisition: str) -> str:
    return f"{cid}:{acquisition}:{VERSION}:{POLICY}:{CONTEXT}"


def result_query(acquisition: str) -> Select[Any]:
    return select(results).where(
        results.c.acquisition == acquisition,
        results.c.parser == VERSION,
        results.c.policy == POLICY,
        results.c.context == CONTEXT,
    )


def save(
    conn: Connection,
    svc: "Mailboxes",
    cid: str,
    acquisition: str,
    message: Acquired,
    acquired_at: str,
) -> tuple[Secret, bool]:
    """Caller holds the owning connection lock and has checked consent/authorization."""
    try:
        with conn.begin_nested():
            saved = conn.execute(result_query(acquisition)).mappings().first()
            if saved:
                return {"id": acquisition, "status": saved["status"]}, False
            report = analyse(message.mime, message.representation, acquired_at, mailbox=cid)
            if len(json.dumps(report, ensure_ascii=True).encode("utf-8")) > MAX_RESULT:
                return {"status": "unavailable"}, False
            payload = svc.vault.seal("header_forensics", key(cid, acquisition), report)
            conn.execute(
                results.insert().values(
                    acquisition=acquisition,
                    parser=VERSION,
                    policy=POLICY,
                    context=CONTEXT,
                    status=report["status"],
                    payload=payload,
                )
            )
            return {"id": acquisition, "status": report["status"]}, True
    except Exception:  # The enclosing transaction can still commit the acquisition.
        LOGGER.warning("forensics_result_unavailable")
        return {"status": "unavailable"}, False


def detail(svc: "Mailboxes", owner: "Owner", cid: str, aid: str) -> Secret:
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        row = (
            conn.execute(
                result_query(aid)
                .join(
                    acquisitions,
                    acquisitions.c.id == results.c.acquisition,
                )
                .join(connections, connections.c.id == acquisitions.c.connection)
                .where(
                    acquisitions.c.connection == cid,
                    connections.c.owner == owner.name,
                )
            )
            .mappings()
            .first()
        )
    if row is None:
        raise Unavailable("forensic_result_not_found", 404)
    return svc.vault.open("header_forensics", key(cid, aid), row["payload"])
