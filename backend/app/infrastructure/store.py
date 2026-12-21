"""Persist scoped occurrence provenance and source status. Provider values stay transient."""

import hashlib
import json
import logging
from typing import TYPE_CHECKING

from sqlalchemy import Connection, select

from app.connectors.contract import Acquired, Secret, Unavailable
from app.connectors.schema import acquisitions, connections
from app.forensics.analysis import analyse

from .analysis import MECHANISMS, POLICY, VERSION, lookup, occurrences
from .provider import local
from .schema import results, settings

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes, Owner

LOGGER = logging.getLogger(__name__)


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
            connection=cid, generation=generation, enabled=value
        )
        conn.execute(
            stmt.on_conflict_do_update(
                index_elements=["connection"], set_={"enabled": value, "generation": generation}
            )
        )
        event(
            conn, cid, "account", "infrastructure_enabled" if value else "infrastructure_disabled"
        )
    return {"enabled": value, "external": False}


def save(
    conn: Connection,
    svc: "Mailboxes",
    cid: str,
    aid: str,
    message: Acquired,
    when: str,
    links: tuple[str, ...],
    *,
    generation: int,
    manual: bool = False,
) -> tuple[Secret, bool]:
    try:
        with conn.begin_nested():
            provider = local()
            sources = provider.health()
            context = [
                (kind, sources[kind].get("sha256"), sources[kind]["status"]) for kind in MECHANISMS
            ]
            rid = hashlib.sha256(
                json.dumps([cid, aid, VERSION, POLICY, context, generation, manual]).encode()
            ).hexdigest()[:32]
            if conn.execute(select(results.c.id).where(results.c.id == rid)).scalar_one_or_none():
                return {"id": rid, "status": "recorded"}, False

            forensic = analyse(message.mime, message.representation, when, mailbox=cid)
            report = dict(
                schema=VERSION,
                policy=POLICY,
                acquisition=aid,
                mailbox=cid,
                provenance=forensic["provenance"],
                forensic_parser=forensic["parser"],
                forensic_policy=forensic["policy"],
                external=False,
                link_limit_reached=len(links) > 32,
                observations=occurrences(forensic, links),
                generation=generation,
                manual=manual,
            )
            evaluated = lookup(report, provider)
            for original, observed in zip(
                report["observations"], evaluated["observations"], strict=True
            ):
                original["original_status"] = {
                    kind: observed[kind]["status"] for kind in MECHANISMS
                }
            report.update(
                original_provider=sources,
                original_lookup_at=evaluated["looked_up_at"],
                original_lookup_ms=evaluated["lookup_ms"],
            )
            payload = svc.vault.seal("infrastructure", f"{cid}:{rid}", report)
            conn.execute(results.insert().values(id=rid, acquisition=aid, payload=payload))
            return {"id": rid, "status": "recorded"}, True
    except Exception:
        LOGGER.warning("infrastructure_unavailable")
        return {"status": "unavailable"}, False


def detail(svc: "Mailboxes", owner: "Owner", cid: str, rid: str) -> Secret:
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid, locked=True)
        payload = conn.execute(
            select(results.c.payload)
            .join(
                acquisitions,
                acquisitions.c.id == results.c.acquisition,
            )
            .join(connections, connections.c.id == acquisitions.c.connection)
            .where(
                results.c.id == rid,
                connections.c.id == cid,
                connections.c.owner == owner.name,
            )
        ).scalar_one_or_none()
        if payload is None:
            raise Unavailable("infrastructure_result_not_found", 404)
        report = svc.vault.open("infrastructure", f"{cid}:{rid}", payload)
        permitted = (
            mailbox["status"] == "connected"
            and mailbox["generation"] == report["generation"]
            and (report["manual"] or enabled(conn, cid, mailbox["generation"]))
        )
        return lookup(report, local(), permission=permitted)
