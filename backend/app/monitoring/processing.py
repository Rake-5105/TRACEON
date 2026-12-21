"""Read-only worker acquisition and allowlisted, versioned advisory results."""

import math
import re
import time

from sqlalchemy import Connection, insert, select, update
from sqlalchemy.engine import RowMapping

from app import attachments as static
from app.connectors.contract import Acquired, MessageRef, Secret, Unavailable
from app.connectors.schema import connections
from app.connectors.store import Mailboxes, utc
from app.features import Message
from app.forensics.store import enabled as forensic_enabled
from app.forensics.store import save as save_forensics
from app.infrastructure.store import enabled as infrastructure_enabled
from app.infrastructure.store import save as save_infrastructure
from app.monitoring.schema import jobs, results
from app.monitoring.service import (
    ADVISORIES,
    MAX_ATTEMPTS,
    RESEARCH_VERSION,
    VERDICTS,
    WORK_LEASE,
    delay,
    event,
    monitor_row,
    running,
    work_scope,
)

UNAVAILABLE = {
    "message_unavailable",
    "selection_expired",
    "outside_recovery_boundary",
    "message_too_large",
}


def numeric(value: object) -> float | None:
    if isinstance(value, (int, float)) and math.isfinite(value):
        return float(value)
    return None


def enum(value: object) -> str | None:
    return (
        value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value) else None
    )


FUSION_FEATURES = frozenset(
    {
        "content_score",
        "url_max",
        "url_mean",
        "url_available",
        "url_accepted",
        "url_unique",
        "url_rejected",
        "url_partial",
        "url_absent",
        "attachment_count",
        "attachment_known",
    }
)


def observations(prediction: Secret) -> Secret:
    packaged: Secret = {}
    for component in ("content", "url", "metadata", "fusion"):
        source = prediction.get(component)
        if not isinstance(source, dict):
            continue
        fields: Secret = {
            key: value
            for key in ("score", "max", "threshold", "evaluated")
            if (value := numeric(source.get(key))) is not None
        }
        fields.update(
            {
                key: name
                for key in ("model", "version", "status", "rules_version", "schema", "reason")
                if (name := enum(source.get(key))) is not None
            }
        )
        explanation = source.get("explanation")
        if isinstance(explanation, dict):
            fields["explanation"] = {
                key: value
                for key in ("intercept", "raw_decision", "remaining_contribution")
                if (value := numeric(explanation.get(key))) is not None
            }
            top = explanation.get("top")
            if isinstance(top, list):
                fields["explanation"]["top"] = [
                    {"feature": item["feature"], "contribution": amount}
                    for item in top[:5]
                    if isinstance(item, dict)
                    and isinstance(item.get("feature"), str)
                    and item["feature"] in FUSION_FEATURES
                    and (amount := numeric(item.get("contribution"))) is not None
                ]
            contributions = explanation.get("top_anonymized_contributions")
            if isinstance(contributions, list):
                fields["explanation"]["anonymized_contributions"] = [
                    amount for value in contributions[:5] if (amount := numeric(value)) is not None
                ]
        rules = source.get("observations")
        if isinstance(rules, list):
            fields["observations"] = [
                {"rule_id": enum(rule.get("rule_id")), "status": enum(rule.get("status"))}
                for rule in rules[:32]
                if isinstance(rule, dict) and enum(rule.get("rule_id"))
            ]
        packaged[component] = fields
    reason = enum(prediction.get("decision_reason"))
    if reason:
        packaged["decision_reason"] = reason
    return packaged


def research(
    conn: Connection,
    svc: Mailboxes,
    acquisition: str,
    mime: bytes,
    *,
    automatic: bool = True,
) -> tuple[str, Secret, float | None, bool]:
    existing = (
        conn.execute(
            select(results).where(
                results.c.acquisition == acquisition,
                results.c.version == RESEARCH_VERSION,
            )
        )
        .mappings()
        .first()
    )
    if existing is not None:
        saved = dict(existing["observations"])
        emit = automatic and not saved.pop("monitor_reported", False)
        saved.pop("monitor_reported", None)
        if emit:
            conn.execute(
                update(results)
                .where(
                    results.c.acquisition == acquisition,
                    results.c.version == RESEARCH_VERSION,
                )
                .values(observations=dict(saved, monitor_reported=True))
            )
        return existing["state"], saved, None, emit
    if svc.analyse is None or not svc.config.research_enabled:
        return "analysis_unavailable", {}, None, False
    started = time.perf_counter()
    try:
        response = svc.analyse(mime)
        prediction = response.get("prediction")
        if not isinstance(prediction, dict) or prediction.get("state") not in VERDICTS:
            return (
                "analysis_unavailable",
                {},
                round((time.perf_counter() - started) * 1000, 2),
                False,
            )
        summary = observations(prediction)
        if response.get("runtime") in ("cold", "warm"):
            summary["runtime"] = response["runtime"]
    except Exception:
        # Keep the acquisition and record unavailable analysis without logging private exceptions.
        return "analysis_failed", {}, round((time.perf_counter() - started) * 1000, 2), False
    state = prediction["state"]
    conn.execute(
        insert(results).values(
            acquisition=acquisition,
            version=RESEARCH_VERSION,
            state=state,
            observations=dict(summary, monitor_reported=automatic),
            recorded_at=time.time(),
        )
    )
    return state, summary, round((time.perf_counter() - started) * 1000, 2), True


class Processor:
    def __init__(self, svc: Mailboxes):
        self.svc = svc
        self.db = svc.db

    def claim(self, jid: str, lease: str) -> Secret | None:
        with self.db.begin() as conn:
            job = conn.execute(select(jobs).where(jobs.c.id == jid)).mappings().first()
            if job is None:
                return None
            cid, generation = job["connection"], job["generation"]
            mailbox = work_scope(conn, cid, generation)
            running(conn, cid, generation)
            changed = conn.execute(
                update(jobs)
                .where(
                    jobs.c.id == jid,
                    jobs.c.lease == lease,
                    jobs.c.state == "queued",
                    jobs.c.leased_until > time.time(),
                    jobs.c.attempts < MAX_ATTEMPTS,
                )
                .values(
                    state="running",
                    attempts=jobs.c.attempts + 1,
                    leased_until=time.time() + WORK_LEASE,
                )
            ).rowcount
            if not changed:
                return None
            return dict(job, owner=mailbox["owner"], attempts=job["attempts"] + 1)

    def process(self, jid: str, lease: str) -> str:
        job = self.claim(jid, lease)
        if job is None:
            return "stale"
        cid, generation, owner = job["connection"], job["generation"], job["owner"]

        def guard(conn: Connection, mailbox: RowMapping) -> None:
            self.svc.check(mailbox, generation)
            state = monitor_row(conn, cid)
            active = conn.execute(
                select(jobs.c.id).where(
                    jobs.c.id == jid,
                    jobs.c.lease == lease,
                    jobs.c.state == "running",
                    jobs.c.leased_until > time.time(),
                )
            ).scalar_one_or_none()
            if not state or not state["enabled"] or not active:
                raise Unavailable("monitor_inactive", 409)

        try:
            reference = MessageRef(
                **self.svc.vault.open("monitor_reference", jid, job["reference"])
            )
            adapter, secret, _ = self.svc.credentials(owner, cid, guard)
            with self.db.connect() as conn:
                mailbox = (
                    conn.execute(
                        select(connections).where(
                            connections.c.id == cid,
                            connections.c.owner == owner,
                        )
                    )
                    .mappings()
                    .one()
                )
                guard(conn, mailbox)
            started_at = time.time()
            started = time.perf_counter()
            message = adapter.fetch(secret, reference, self.svc.config.max_mime)
            acquired_at = utc()
            fetch_ms = round((time.perf_counter() - started) * 1000, 2)
            _, digest, parse_ms, links, analysis_input = self.svc.inspect_message(message)
            with self.db.connect() as conn:
                preference = static.preferences(conn, cid, generation)
            scanned = (
                static.scan(message.mime, preference["ocr"]) if preference["enabled"] else None
            )
            return self.finish(
                job,
                reference,
                message,
                digest,
                acquired_at,
                started_at,
                fetch_ms,
                parse_ms,
                links,
                scanned,
                preference["ocr"],
                analysis_input,
            )
        except Unavailable as error:
            return self.failed(job, error)

    def finish(
        self,
        job: Secret,
        reference: MessageRef,
        message: Acquired,
        digest: str,
        acquired_at: str,
        started_at: float,
        fetch_ms: float,
        parse_ms: float,
        links: tuple[str, ...],
        scanned: Secret | None,
        ocr: bool,
        analysis_input: Message,
    ) -> str:
        cid, generation = job["connection"], job["generation"]
        with self.db.begin() as conn:
            mailbox_scope = work_scope(conn, cid, generation)
            state = running(conn, cid, generation)
            self.own_lease(conn, job)
            acquisition, created = self.svc.save_acquisition(
                conn,
                cid,
                reference,
                message,
                digest,
                acquired_at,
            )
            summary: Secret = {}
            verdict, inference, new_result = "analysis_disabled", None, False
            if state["experimental"]:
                verdict, summary, inference, new_result = research(
                    conn,
                    self.svc,
                    acquisition,
                    message.mime,
                )
            conn.execute(
                update(jobs)
                .where(jobs.c.id == job["id"])
                .values(
                    state="acquired",
                    acquisition=acquisition,
                    lease=None,
                    leased_until=0,
                    error=verdict if verdict not in VERDICTS else None,
                )
            )
            forensic_ref: Secret | None = None
            forensic_created = False
            if forensic_enabled(conn, cid, generation):
                forensic_ref, forensic_created = save_forensics(
                    conn, self.svc, cid, acquisition, message, acquired_at
                )
            geo_ref: Secret | None = None
            geo_created = False
            if infrastructure_enabled(conn, cid, generation):
                geo_ref, geo_created = save_infrastructure(
                    conn,
                    self.svc,
                    cid,
                    acquisition,
                    message,
                    acquired_at,
                    links,
                    generation=generation,
                )
            static_ref: Secret | None = None
            static_created = False
            if scanned is not None and static.preferences(conn, cid, generation) == {
                "enabled": True,
                "ocr": ocr,
            }:
                static_ref, static_created = static.save(
                    conn,
                    self.svc,
                    cid,
                    acquisition,
                    generation,
                    scanned,
                    ocr,
                )
            from app.intelligence.store import capture

            capture(conn, self.svc, cid, generation, acquisition, links,
                    scanned if static_ref is not None else None)
            from app.insights.store import capture as capture_insights

            capture_insights(
                conn, self.svc, cid, generation, acquisition, message, analysis_input, links,
                scanned if static_ref and static_ref.get("id") else None,
                context=dict(
                    forensics=forensic_ref, infrastructure=geo_ref, attachments=static_ref,
                ),
            )
            from app.evidence.snapshots import analysis_outputs
            from app.evidence.store import monitor_capture

            evidence_ref = monitor_capture(
                conn, self.svc, cid, generation, mailbox_scope["owner"], acquisition,
                message, acquired_at, reference.key,
                lambda: analysis_outputs(
                    conn, self.svc, cid, acquisition,
                    scanned if static_ref and static_ref.get("id") else None,
                    dict(state=verdict, observations=summary) if summary else None,
                    forensic=forensic_ref is not None,
                    geo_id=geo_ref.get("id") if geo_ref else None,
                ),
            )
            # Retry and repeated provider hints never create duplicate verdict/alert records.
            if (
                created
                or new_result
                or forensic_created
                or geo_created
                or static_created
                or evidence_ref is not None and evidence_ref["status"] != "duplicate"
                or state["experimental"]
                and verdict not in VERDICTS
            ):
                event(
                    conn,
                    cid,
                    "alert" if new_result and verdict in ADVISORIES else "processing",
                    verdict,
                    advisory_only=True,
                    version=RESEARCH_VERSION if verdict in VERDICTS else None,
                    observations=summary,
                    **({"forensic": forensic_ref} if forensic_ref else {}),
                    **({"infrastructure": geo_ref} if geo_ref else {}),
                    **({"attachments": static_ref} if static_ref else {}),
                    **({"evidence": evidence_ref} if evidence_ref is not None else {}),
                    provider_time=message.received,
                    discovered_at=job["discovered_at"],
                    retrieved_at=acquired_at,
                    queue_wait_ms=round(max(0, started_at - job["discovered_at"]) * 1000, 2),
                    retrieval_ms=fetch_ms,
                    parse_ms=round(parse_ms, 2),
                    inference_ms=inference,
                )
        return "acquired"

    @staticmethod
    def own_lease(conn: Connection, job: Secret) -> None:
        if (
            conn.execute(
                select(jobs.c.id)
                .where(
                    jobs.c.id == job["id"],
                    jobs.c.lease == job["lease"],
                    jobs.c.state == "running",
                )
                .with_for_update()
            ).scalar_one_or_none()
            is None
        ):
            raise Unavailable("monitor_inactive", 409)

    def failed(self, job: Secret, error: Unavailable) -> str:
        cid, generation = job["connection"], job["generation"]
        if error.code in {"reauthorization_required", "provider_permission_denied"}:
            self.svc.invalidate(job["owner"], cid, generation, error)
            return "reauthorization_required"
        if error.retry:
            self.svc.invalidate(job["owner"], cid, generation, error)
        if error.code in {"monitor_inactive", "mailbox_disconnected"}:
            return "stale"
        try:
            with self.db.begin() as conn:
                work_scope(conn, cid, generation)
                running(conn, cid, generation)
                self.own_lease(conn, job)
                state = "pending"
                if error.code in UNAVAILABLE:
                    state = "unavailable"
                elif error.code == "invalid_mime" or job["attempts"] >= MAX_ATTEMPTS:
                    state = "failed"
                conn.execute(
                    update(jobs)
                    .where(jobs.c.id == job["id"])
                    .values(
                        state=state,
                        error=error.code,
                        lease=None,
                        leased_until=0,
                        available_at=time.time() + delay(job["attempts"], error),
                    )
                )
                if state != "pending":
                    event(conn, cid, "processing", state, reason=error.code)
            return state
        except Unavailable:
            return "stale"
