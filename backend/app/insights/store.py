"""Generation-fenced capture and durable, mailbox-scoped insight refresh."""

import hashlib
import json
import logging
import time
from collections import defaultdict
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from sqlalchemy import Connection, or_, select, update
from sqlalchemy.engine import RowMapping

from app.connectors.contract import Acquired, Secret, Unavailable
from app.connectors.schema import acquisitions, connections
from app.features import Message
from app.insights.analysis import BATCH, DAY, Email, behavior, campaigns
from app.insights.features import snapshot
from app.insights.schema import anomalies, edges, indicators, leads, members, preferences, samples
from app.intelligence.schema import findings, sightings
from app.intelligence.store import record_audit
from app.monitoring.schema import results
from app.monitoring.service import ADVISORIES

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes, Owner

LOGGER = logging.getLogger(__name__)
REFRESH_INTERVAL = 300
EXPLANATIONS = {
    "new_sender_with_intelligence": "A new sender claim coincided with a current threat indicator.",
    "new_sender_attachment": "A new sender claim included an uncommon detected attachment type.",
    "volume_burst": "Recent acquisition volume exceeded the earlier hourly observations.",
    "model_outlier": "The latest observation differs from the earlier mailbox feature vectors.",
}


def identity(*fields: object) -> str:
    return hashlib.sha256(
        json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()[:32]


def preference(conn: Connection, mailbox: str, generation: int) -> RowMapping | None:
    return (
        conn.execute(
            select(preferences).where(
                preferences.c.mailbox == mailbox,
                preferences.c.generation == generation,
            )
        )
        .mappings()
        .first()
    )


def configure(
    svc: "Mailboxes",
    owner: "Owner",
    mailbox: str,
    settings: Secret,
) -> None:
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        account = svc.connection(conn, owner, mailbox, locked=True)
        svc.check(account)
        previous = preference(conn, mailbox, account["generation"])
        if previous and previous["requested"] and previous["requested"] > time.time() - 5:
            raise Unavailable("insights_request_limit", 429, retry=5)
        values = dict(
            **settings,
            generation=account["generation"],
            due=time.time(),
            requested=time.time(),
            profile=None,
            last_run=None,
            status="queued" if settings["behavior"] or settings["campaigns"] else "disabled",
        )
        stmt = svc.insert_unique(conn, preferences).values(mailbox=mailbox, **values)
        conn.execute(stmt.on_conflict_do_update(index_elements=["mailbox"], set_=values))
        record_audit(conn, owner.name, "insight_consent", 1)


def capture(
    conn: Connection,
    svc: "Mailboxes",
    mailbox: str,
    generation: int,
    acquisition: str,
    message: Acquired,
    parsed: Message | None,
    links: tuple[str, ...],
    scan: Secret | None,
    *,
    context: Secret,
) -> None:
    try:
        with conn.begin_nested():
            config = preference(conn, mailbox, generation)
            if not config or not (config["campaigns"] or config["behavior"]):
                return

            def key(purpose: str, value: str) -> str:
                return svc.vault.intelligence_key(f"p13:{mailbox}:{generation}:{purpose}", value)

            features = snapshot(
                message.mime,
                parsed,
                scan,
                key,
                svc.vault.intelligence_key,
                campaigns=config["campaigns"],
                behavior=config["behavior"],
                links=links,
            )
            binding = f"{mailbox}:{generation}:{acquisition}"
            payload = svc.vault.seal(
                "insight_sample",
                binding,
                dict(
                    features=features,
                    context=context,
                ),
            )
            stmt = svc.insert_unique(conn, samples).values(
                acquisition=acquisition,
                generation=generation,
                campaigns=config["campaigns"],
                behavior=config["behavior"],
                legacy=False,
                payload=payload,
            )
            # The first snapshot preserves the observation context and acquisition identity.
            inserted = conn.execute(
                stmt.on_conflict_do_update(
                    index_elements=["acquisition", "generation"],
                    set_={
                        "legacy": False,
                        "payload": payload,
                        "campaigns": config["campaigns"],
                        "behavior": config["behavior"],
                    },
                    where=samples.c.legacy.is_(True),
                )
            ).rowcount
            if inserted:
                conn.execute(
                    update(preferences)
                    .where(
                        preferences.c.mailbox == mailbox,
                        preferences.c.generation == generation,
                        preferences.c.due > time.time() + 10,
                    )
                    .values(due=time.time() + 10, status="queued")
                )
    except Exception:
        LOGGER.warning("insight_capture_unavailable")


def index_history(svc: "Mailboxes", owner: "Owner", mailbox: str, aid: str) -> Secret:
    with svc.db.begin() as conn:
        svc.alive(conn, owner)
        account = svc.connection(conn, owner, mailbox, locked=True)
        svc.check(account)
        generation = account["generation"]
        config = preference(conn, mailbox, generation)
        if config is None or not config["campaigns"]:
            raise Unavailable("insights_disabled", 404)
        exists = conn.execute(
            select(acquisitions.c.id).where(
                acquisitions.c.id == aid,
                acquisitions.c.connection == mailbox,
            )
        ).scalar_one_or_none()
        if exists is None:
            raise Unavailable("acquisition_not_found", 404)
        hints = []
        for row in conn.execute(
            select(sightings)
            .where(sightings.c.acquisition == aid)
            .order_by(sightings.c.id)
            .limit(132)
        ).mappings():
            protected = svc.vault.open("ti_sighting", f"{aid}:{row['key']}", row["payload"])
            hints.append((row["kind"], row["key"], protected["origin"]))
        if not hints:
            return {"status": "no_stored_indicators", "count": 0}
        features = snapshot(
            b"",
            None,
            None,
            svc.vault.intelligence_key,
            svc.vault.intelligence_key,
            campaigns=False,
            links=(),
        )
        features["indicators"] = hints
        payload = svc.vault.seal(
            "insight_sample",
            f"{mailbox}:{generation}:{aid}",
            dict(features=features, context={"evidence": "phase12_sightings"}),
        )
        stmt = svc.insert_unique(conn, samples).values(
            acquisition=aid,
            generation=generation,
            campaigns=True,
            behavior=False,
            legacy=True,
            payload=payload,
        )
        added = conn.execute(stmt.on_conflict_do_nothing()).rowcount == 1
        if added:
            conn.execute(
                update(preferences)
                .where(preferences.c.mailbox == mailbox)
                .values(due=time.time(), status="queued")
            )
        record_audit(conn, owner.name, "insight_history", int(added))
    return {"status": "indexed" if added else "already_indexed", "count": len(hints)}


def dataset(
    conn: Connection,
    svc: "Mailboxes",
    config: RowMapping,
    now: float,
) -> list[tuple[Email, RowMapping]]:
    mailbox, generation = config["mailbox"], config["generation"]
    cutoff = datetime.fromtimestamp(now - config["window_days"] * DAY, UTC).isoformat()
    observed = list(
        conn.execute(
            select(samples, acquisitions.c.acquired_at)
            .join(
                acquisitions,
                acquisitions.c.id == samples.c.acquisition,
            )
            .where(
                acquisitions.c.connection == mailbox,
                acquisitions.c.acquired_at >= cutoff,
                samples.c.generation == generation,
            )
            .order_by(acquisitions.c.acquired_at.desc(), acquisitions.c.id.desc())
            .limit(BATCH)
        ).mappings()
    )[::-1]
    opened = []
    for row in observed:
        aid = row["acquisition"]
        features = svc.vault.open("insight_sample", f"{mailbox}:{generation}:{aid}", row["payload"])
        opened.append((features, row))
    keys = sorted({key for data, _ in opened for _, key, _ in data["features"]["indicators"]})
    matched: dict[tuple[str, str], list[int]] = defaultdict(list)
    disputed = set()
    for index in range(0, len(keys), 300):
        query = select(
            findings.c.id, findings.c.kind, findings.c.key, findings.c.classification
        ).where(
            findings.c.key.in_(keys[index : index + 300]),
            findings.c.current.is_(True),
            findings.c.scope.in_(("", config["owner"])),
            findings.c.expires > now,
        )
        for finding in conn.execute(query).mappings():
            fid, kind, key, classification = (
                finding["id"], finding["kind"], finding["key"], finding["classification"],
            )
            if classification == "malicious":
                matched[kind, key].append(fid)
            elif classification == "benign":
                disputed.add((kind, key))
    out = []
    ml = {}
    if observed:
        for prediction in conn.execute(
            select(
                results.c.acquisition,
                results.c.state,
                results.c.version,
            )
            .where(results.c.acquisition.in_([r["acquisition"] for r in observed]))
            .order_by(results.c.recorded_at, results.c.version)
        ):
            ml[prediction.acquisition] = dict(
                state=prediction.state, version=prediction.version,
                advisory=prediction.state in ADVISORIES,
            )
    for data, row in opened:
        features = data["features"]
        intel = {
            (kind, key): matched[kind, key]
            for kind, key, _ in features["indicators"]
            if (kind, key) in matched and (kind, key) not in disputed
        }
        aid = row["acquisition"]
        email = Email(
            aid,
            datetime.fromisoformat(row["acquired_at"]).timestamp(),
            features,
            intel,
            dict(**data["context"], ml=ml.get(aid)),
        )
        out.append((email, row))
    return out


def save_campaigns(
    conn: Connection,
    svc: "Mailboxes",
    config: RowMapping,
    emails: list[Email],
    now: float,
) -> None:
    mailbox, generation = config["mailbox"], config["generation"]
    active_ids = []
    for lead in campaigns(emails, config["similarity"]):
        cid = identity(mailbox, generation, lead["members"], lead["links"])
        active_ids.append(cid)
        stmt = svc.insert_unique(conn, leads).values(
            id=cid,
            mailbox=mailbox,
            generation=generation,
            first_at=lead["first_at"],
            last_at=lead["last_at"],
            updated=now,
            severity=lead["severity"],
            active=True,
        )
        conn.execute(stmt.on_conflict_do_update(index_elements=["id"], set_={"active": True}))
        assoc = svc.insert_unique(conn, members).on_conflict_do_nothing()
        conn.execute(assoc, [dict(campaign=cid, acquisition=aid) for aid in lead["members"]])
        index = set()
        for left, right, evidence in lead["links"]:
            a, b = sorted((left, right))
            for item in evidence["matches"]:
                index.add((item["kind"], item["key"]))
            sealed = svc.vault.seal("insight_edge", f"{cid}:{a}:{b}", evidence)
            stmt = svc.insert_unique(conn, edges).values(
                campaign=cid,
                left_email=a,
                right_email=b,
                payload=sealed,
            )
            conn.execute(stmt.on_conflict_do_nothing())
        if index:
            stmt = svc.insert_unique(conn, indicators).on_conflict_do_nothing()
            conn.execute(stmt, [dict(campaign=cid, kind=k, key=v) for k, v in sorted(index)])
    conn.execute(
        update(leads)
        .where(
            leads.c.mailbox == mailbox,
            leads.c.generation == generation,
            leads.c.active.is_(True),
            leads.c.id.not_in(active_ids),
        )
        .values(active=False)
    )


def save_behavior(
    conn: Connection,
    svc: "Mailboxes",
    config: RowMapping,
    emails: list[Email],
    now: float,
) -> bytes:
    mailbox, generation = config["mailbox"], config["generation"]
    profile, alerts = behavior(emails, config["rules"])
    for alert in alerts:
        aid, category = alert["email"], alert["category"]
        rid = identity(mailbox, generation, aid, category)
        sealed = svc.vault.seal(
            "insight_anomaly",
            rid,
            dict(alert, explanation=EXPLANATIONS[category]),
        )
        stmt = svc.insert_unique(conn, anomalies).values(
            id=rid,
            mailbox=mailbox,
            generation=generation,
            acquisition=aid,
            category=category,
            detected=now,
            payload=sealed,
        )
        conn.execute(stmt.on_conflict_do_nothing())
    return svc.vault.seal("insight_profile", f"{mailbox}:{generation}", profile)


def refresh(svc: "Mailboxes", now: float) -> bool:
    """Commit one bounded mailbox projection and its next due time together."""
    with svc.db.begin() as conn:
        row = (
            conn.execute(
                select(preferences, connections.c.owner)
                .join(
                    connections,
                    connections.c.id == preferences.c.mailbox,
                )
                .where(
                    connections.c.status == "connected",
                    connections.c.generation == preferences.c.generation,
                    preferences.c.due <= now,
                    or_(preferences.c.campaigns.is_(True), preferences.c.behavior.is_(True)),
                )
                .order_by(preferences.c.due, preferences.c.mailbox)
                .limit(1)
                .with_for_update(of=preferences, skip_locked=True)
            )
            .mappings()
            .first()
        )
        if row is None:
            return False
        # A savepoint rolls back partial projections but leaves a durable retry time.
        profile = row["profile"]
        try:
            with conn.begin_nested():
                rows = dataset(conn, svc, row, now)
                if row["campaigns"]:
                    save_campaigns(
                        conn,
                        svc,
                        row,
                        [email for email, sample in rows if sample["campaigns"]],
                        now,
                    )
                if row["behavior"]:
                    profile = save_behavior(
                        conn, svc, row, [email for email, sample in rows if sample["behavior"]], now
                    )
        except Exception:
            LOGGER.warning("insight_refresh_interrupted")
            conn.execute(
                update(preferences)
                .where(preferences.c.mailbox == row["mailbox"])
                .values(status="retrying", due=now + 60)
            )
            return True
        conn.execute(
            update(preferences)
            .where(preferences.c.mailbox == row["mailbox"])
            .values(due=now + REFRESH_INTERVAL, last_run=now, status="ready", profile=profile)
        )
        return True
