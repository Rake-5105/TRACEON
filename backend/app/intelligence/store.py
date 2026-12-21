"""Intelligence persistence and bounded, transactional reassessment."""

import logging
import time
from collections.abc import Iterable
from typing import TYPE_CHECKING

from sqlalchemy import Connection, and_, select, update
from sqlalchemy.engine import RowMapping

from app.connectors.contract import Secret
from app.connectors.schema import acquisitions, connections
from app.intelligence.indicators import VERSION, Indicator, observed
from app.intelligence.providers import Finding
from app.intelligence.schema import audit, findings, preferences, revisions, sightings
from app.monitoring.schema import results

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes, Owner

LOGGER = logging.getLogger(__name__)
SHARED = ""
BATCH = 100
LOCK = 120001
PRIORITY = {"unknown": 0, "benign": 1, "suspicious": 2, "malicious": 3}


def record_audit(conn: Connection, owner: str, operation: str, count: int) -> None:
    conn.execute(
        audit.insert().values(
            owner=owner,
            operation=operation,
            recorded=time.time(),
            count=count,
        )
    )


def configure(svc: "Mailboxes", owner: "Owner", cid: str, enabled: bool) -> Secret:
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        mailbox = svc.connection(conn, owner, cid, locked=True)
        svc.check(mailbox)
        values = {"generation": mailbox["generation"], "enabled": enabled}
        stmt = svc.insert_unique(conn, preferences).values(connection=cid, **values)
        conn.execute(stmt.on_conflict_do_update(index_elements=["connection"], set_=values))
        record_audit(conn, owner.name, "consent", int(enabled))
    return {"enabled": enabled}


def capture(
    conn: Connection,
    svc: "Mailboxes",
    cid: str,
    generation: int,
    acquisition: str,
    links: tuple[str, ...],
    scan: Secret | None,
    *,
    manual: bool = False,
    extra: tuple[tuple[Indicator, str], ...] = (),
) -> Secret | None:
    try:
        with conn.begin_nested():
            if (
                not manual
                and not conn.execute(
                    select(preferences.c.enabled).where(
                        preferences.c.connection == cid,
                        preferences.c.generation == generation,
                    )
                ).scalar_one_or_none()
            ):
                return None
            indicators = {
                (item.kind, item.value): (item, origin)
                for item, origin in (*extra, *observed(links, scan))
            }
            values = []
            for indicator, origin in indicators.values():
                key = svc.vault.intelligence_key(indicator.kind, indicator.value)
                payload = svc.vault.seal(
                    "ti_sighting",
                    f"{acquisition}:{key}",
                    dict(original=indicator.original, normalized=indicator.value, origin=origin),
                )
                values.append(
                    dict(acquisition=acquisition, kind=indicator.kind, key=key, payload=payload)
                )
            if values:
                stmt = svc.insert_unique(conn, sightings)
                conn.execute(
                    stmt.on_conflict_do_nothing(
                        index_elements=["acquisition", "kind", "key"],
                    ),
                    values,
                )
            return {"status": "indexed", "count": len(values), "acquisition": acquisition}
    except Exception:
        LOGGER.warning("intelligence_index_unavailable")
        return {"status": "unavailable"}


def ingest(
    conn: Connection,
    svc: "Mailboxes",
    scope: str,
    source: str,
    rows: Iterable[Finding],
    now: float,
    ttl: int,
) -> int:
    from app.monitoring.service import serialize

    serialize(conn, LOCK)
    unique: dict[str, Finding] = {}
    for row in rows:
        key = svc.vault.intelligence_key(row.indicator.kind, row.indicator.value)
        prior = unique.get(key)
        if prior is None or (PRIORITY[row.classification], row.observed or 0) > (
            PRIORITY[prior.classification],
            prior.observed or 0,
        ):
            unique[key] = row
    changed = 0
    keys = list(unique)
    for offset in range(0, len(keys), 250):
        chunk = keys[offset : offset + 250]
        matches = select(sightings.c.key).where(sightings.c.key.in_(chunk))
        if scope != SHARED:
            matches = matches.join(acquisitions, acquisitions.c.id == sightings.c.acquisition)
            matches = matches.join(connections, connections.c.id == acquisitions.c.connection)
            matches = matches.where(connections.c.owner == scope)
        historical: set[str] = set(conn.execute(matches.distinct()).scalars())
        previous = {
            row["key"]: row
            for row in conn.execute(
                select(findings).where(
                    findings.c.scope == scope,
                    findings.c.source == source,
                    findings.c.current.is_(True),
                    findings.c.key.in_(chunk),
                )
            ).mappings()
        }
        replacement = []
        retire = []
        renew = []
        for key in chunk:
            row = unique[key]
            old = previous.get(key)
            if (
                old is not None
                and old["expires"] > now
                and old["classification"] == row.classification
                and old["score"] == row.score
                and old["reference"] == row.reference
            ):
                renew.append(old["id"])
                continue
            if old is not None:
                retire.append(old["id"])
            payload = svc.vault.seal(
                "ti_finding",
                f"{scope}:{source}:{key}",
                dict(original=row.indicator.original, normalized=row.indicator.value),
            )
            replacement.append(
                dict(
                    scope=scope,
                    source=source,
                    kind=row.indicator.kind,
                    key=key,
                    classification=row.classification,
                    score=row.score,
                    reference=row.reference,
                    provider_observed=row.observed,
                    first_seen=now,
                    last_seen=now,
                    expires=now + ttl,
                    payload=payload,
                    current=True,
                    pending=key in historical,
                )
            )
        if renew:
            conn.execute(
                update(findings)
                .where(findings.c.id.in_(renew))
                .values(
                    last_seen=now,
                    expires=now + ttl,
                )
            )
        if retire:
            conn.execute(update(findings).where(findings.c.id.in_(retire)).values(current=False))
        if replacement:
            conn.execute(findings.insert(), replacement)
            changed += len(replacement)
    return changed


def current(conn: Connection, owner: str, kind: str, key: str) -> list[RowMapping]:
    return list(
        conn.execute(
            select(findings)
            .where(
                findings.c.scope.in_((owner, SHARED)),
                findings.c.kind == kind,
                findings.c.key == key,
                findings.c.current.is_(True),
            )
            .order_by(findings.c.source)
        ).mappings()
    )


def public_finding(row: RowMapping, now: float) -> Secret:
    return dict(
        id=row["id"],
        source=row["source"],
        classification=row["classification"],
        provider_score=row["score"],
        reference=row["reference"],
        provider_observed_at=row["provider_observed"],
        first_observed_at=row["first_seen"],
        looked_up_at=row["last_seen"],
        expires_at=row["expires"],
        stale=row["expires"] <= now,
        reassessment_pending=row["pending"],
    )


def assessment(rows: list[RowMapping], now: float, *, unavailable: bool = False) -> Secret:
    fresh = {row["classification"] for row in rows if row["expires"] > now}
    if "benign" in fresh and fresh.intersection({"malicious", "suspicious"}):
        state = "conflicting"
    elif fresh:
        state = max(fresh, key=PRIORITY.__getitem__)
    elif rows:
        state = "stale"
    else:
        state = "unavailable" if unavailable else "unknown"
    return dict(state=state, policy=VERSION, findings=[public_finding(row, now) for row in rows])


def assess_sighting(
    conn: Connection, sighting: RowMapping, finding: RowMapping, reason: str, now: float
) -> None:
    from app.connectors.store import Mailboxes

    owned: str = conn.execute(
        select(connections.c.owner)
        .join(
            acquisitions,
            acquisitions.c.connection == connections.c.id,
        )
        .where(acquisitions.c.id == sighting["acquisition"])
    ).scalar_one()
    evidence = assessment(current(conn, owned, sighting["kind"], sighting["key"]), now)
    ml = conn.execute(
        select(results.c.state, results.c.version)
        .where(
            results.c.acquisition == sighting["acquisition"],
        )
        .order_by(results.c.recorded_at.desc(), results.c.version.desc())
        .limit(1)
    ).first()
    prior = conn.execute(
        select(revisions.c.state)
        .where(
            revisions.c.sighting == sighting["id"],
        )
        .order_by(revisions.c.id.desc())
        .limit(1)
    ).scalar_one_or_none()
    stmt = Mailboxes.insert_unique(conn, revisions).values(
        sighting=sighting["id"],
        finding=finding["id"],
        recorded=now,
        reason=reason,
        prior_state=prior,
        state=evidence["state"],
        ml_state=ml.state if ml else None,
        ml_version=ml.version if ml else None,
        evidence=evidence,
    )
    conn.execute(stmt.on_conflict_do_nothing(index_elements=["sighting", "finding"]))


def reconcile(svc: "Mailboxes", now: float) -> bool:
    """A failed or killed batch rolls back both its cursor and its revisions."""
    from app.monitoring.service import serialize

    with svc.db.begin() as conn:
        serialize(conn, LOCK)
        finding = (
            conn.execute(
                select(findings)
                .where(findings.c.pending.is_(True))
                .order_by(findings.c.id)
                .limit(1)
            )
            .mappings()
            .first()
        )
        if finding is not None:
            query = (
                select(sightings)
                .join(
                    acquisitions,
                    acquisitions.c.id == sightings.c.acquisition,
                )
                .join(connections, connections.c.id == acquisitions.c.connection)
                .where(
                    and_(
                        sightings.c.id > finding["cursor"],
                        sightings.c.kind == finding["kind"],
                        sightings.c.key == finding["key"],
                    )
                )
            )
            if finding["scope"] != SHARED:
                query = query.where(connections.c.owner == finding["scope"])
            batch = list(conn.execute(query.order_by(sightings.c.id).limit(BATCH)).mappings())
            for sighting in batch:
                assess_sighting(conn, sighting, finding, "intelligence_changed", now)
            conn.execute(
                update(findings)
                .where(findings.c.id == finding["id"])
                .values(
                    cursor=batch[-1]["id"] if batch else finding["cursor"],
                    pending=len(batch) == BATCH,
                )
            )
        pending = conn.execute(
            select(sightings, connections.c.owner)
            .join(acquisitions, acquisitions.c.id == sightings.c.acquisition)
            .join(connections, connections.c.id == acquisitions.c.connection)
            .where(sightings.c.pending.is_(True))
            .order_by(sightings.c.id)
            .limit(BATCH)
        ).mappings()
        batch = list(pending)
        for sighting in batch:
            for match in current(conn, sighting["owner"], sighting["kind"], sighting["key"]):
                assess_sighting(conn, sighting, match, "new_sighting", now)
        if batch:
            conn.execute(
                update(sightings)
                .where(
                    sightings.c.id.in_([row["id"] for row in batch]),
                )
                .values(pending=False)
            )
        return finding is not None or bool(batch)
