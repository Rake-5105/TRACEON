"""Mailbox-scoped, transactional local response workflow."""

import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import uuid4

from sqlalchemy import Connection, insert, select, update

from app.connectors.audit import audit_events
from app.connectors.contract import Secret, Unavailable
from app.connectors.permissions import require
from app.connectors.schema import acquisitions
from app.response.recommend import evaluate
from app.response.schema import incidents, journal, policies, quarantine, requests

if TYPE_CHECKING:
    from sqlalchemy.engine import RowMapping

    from app.connectors.store import Mailboxes, Owner

APPROVAL_SECONDS = 900
DEFAULT_POLICY: Secret = dict(
    version=0, mode="monitoring", separate_approver=False, risk_required=False, at=None, actor=None
)
TRANSITIONS = {
    "open": {"investigating", "response_pending", "resolved", "false_positive"},
    "investigating": {"response_pending", "contained", "resolved", "false_positive"},
    "response_pending": {"investigating", "contained", "resolved", "false_positive"},
    "contained": {"investigating", "resolved", "false_positive"},
    "resolved": {"investigating"},
    "false_positive": {"investigating"},
}


def acquisition(conn: Connection, cid: str, aid: str) -> "RowMapping":
    row = (
        conn.execute(
            select(acquisitions).where(
                acquisitions.c.connection == cid,
                acquisitions.c.id == aid,
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        raise Unavailable("acquisition_not_found", 404)
    return row


def policy(conn: Connection, cid: str) -> Secret:
    row = (
        conn.execute(
            select(policies)
            .where(policies.c.mailbox == cid)
            .order_by(policies.c.version.desc())
            .limit(1)
        )
        .mappings()
        .first()
    )
    return dict(row) if row else dict(DEFAULT_POLICY)


def append(
    conn: Connection,
    svc: "Mailboxes",
    owner: "Owner",
    cid: str,
    event: str,
    correlation: str,
    *,
    aid: str | None = None,
    target: str | None = None,
    current: Secret | None = None,
    note: Secret | None = None,
    model: str | None = None,
) -> None:
    event_id = uuid4().hex
    now = time.time()
    conn.execute(
        insert(journal).values(
            id=event_id,
            mailbox=cid,
            acquisition=aid,
            target=target,
            actor=owner.name,
            action=event,
            at=now,
            request_id=correlation,
            model_version=model,
            policy_version=current["version"] if current is not None else None,
            detail=svc.vault.seal("response_journal", f"{cid}:{event_id}", note) if note else None,
        )
    )
    conn.execute(
        insert(audit_events).values(
            id=event_id,
            at=datetime.fromtimestamp(now, UTC),
            actor=owner.name,
            action="POST",
            route="/api/v1/mailboxes/response/{cid}",
            status=200,
            outcome=event,
            request_id=correlation,
        )
    )


def set_policy(
    conn: Connection,
    svc: "Mailboxes",
    owner: "Owner",
    cid: str,
    data: Secret,
    correlation: str,
) -> Secret:
    require(svc.config.owner_roles.get(owner.name, "ADMIN"), "operate")
    previous = policy(conn, cid)
    current = {**data, "version": previous["version"] + 1, "actor": owner.name, "at": time.time()}
    conn.execute(insert(policies).values(mailbox=cid, **current))
    append(conn, svc, owner, cid, "response_policy_changed", correlation, current=current)
    return current


def active(conn: Connection, aid: str) -> bool:
    return bool(conn.scalar(select(quarantine.c.active).where(quarantine.c.acquisition == aid)))


def gate(current: Secret, proposed: str, held: bool, risk: str) -> None:
    if current["mode"] != "approval":
        raise Unavailable("response_policy_blocks_execution", 409)
    if held == (proposed == "quarantine"):
        raise Unavailable("response_state_conflict", 409)
    if proposed == "quarantine" and current["risk_required"] and risk != "high":
        raise Unavailable("response_risk_requirement", 409)


def public_request(svc: "Mailboxes", row: "RowMapping") -> Secret:
    out = dict(row)
    out["reason"] = svc.vault.open(
        "local_response",
        f"{row['mailbox']}:{row['id']}",
        row["reason"],
    )["reason"]
    return out


def propose(
    conn: Connection,
    svc: "Mailboxes",
    owner: "Owner",
    mailbox: "RowMapping",
    aid: str,
    data: Secret,
    correlation: str,
) -> Secret:
    cid = mailbox["id"]
    svc.check(mailbox)
    acquisition(conn, cid, aid)
    prior = (
        conn.execute(
            select(requests).where(
                requests.c.mailbox == cid,
                requests.c.nonce == data["nonce"],
            )
        )
        .mappings()
        .first()
    )
    if prior is not None:
        result = public_request(svc, prior)
        if (result["acquisition"], result["action"], result["reason"], result["requester"]) != (
            aid,
            data["action"],
            data["reason"],
            owner.name,
        ):
            raise Unavailable("response_idempotency_conflict", 409)
        return result
    now = time.time()
    current = policy(conn, cid)
    advice = evaluate(conn, svc.vault, mailbox, aid, current)
    gate(current, data["action"], active(conn, aid), advice["risk"])
    if (
        conn.scalar(
            select(requests.c.id)
            .where(
                requests.c.mailbox == cid,
                requests.c.acquisition == aid,
                requests.c.status.in_(("pending", "approved")),
                requests.c.expires > now,
                requests.c.policy_version == current["version"],
                requests.c.generation == mailbox["generation"],
            )
            .limit(1)
        )
        is not None
    ):
        raise Unavailable("response_already_pending", 409)
    rid = uuid4().hex
    fields = dict(
        id=rid,
        mailbox=cid,
        acquisition=aid,
        generation=mailbox["generation"],
        action=data["action"],
        nonce=data["nonce"],
        status="pending",
        requester=owner.name,
        created=now,
        expires=now + APPROVAL_SECONDS,
        policy_version=current["version"],
        model_version=advice["model_version"],
    )
    conn.execute(
        insert(requests).values(
            **fields,
            reason=svc.vault.seal(
                "local_response",
                f"{cid}:{rid}",
                {"reason": data["reason"]},
            ),
        )
    )
    append(
        conn,
        svc,
        owner,
        cid,
        "response_requested",
        correlation,
        aid=aid,
        target=rid,
        current=current,
        model=advice["model_version"],
        note={
            "risk": advice["risk"],
            "recommendation": advice["action"],
            "evidence": advice["evidence"],
        },
    )
    return {**fields, "reason": data["reason"]}


def transition(
    conn: Connection,
    svc: "Mailboxes",
    owner: "Owner",
    mailbox: "RowMapping",
    rid: str,
    decision: str,
    reason: str,
    correlation: str,
) -> Secret:
    cid = mailbox["id"]
    row = (
        conn.execute(
            select(requests).where(
                requests.c.mailbox == cid,
                requests.c.id == rid,
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        raise Unavailable("response_request_not_found", 404)
    aid = row["acquisition"]
    acquisition(conn, cid, aid)
    if decision == "execute" and row["status"] == "succeeded":
        return public_request(svc, row)
    if (decision == "execute" and row["status"] != "approved") or (
        decision != "execute"
        and row["status"] not in (("pending", "approved") if decision == "cancel" else ("pending",))
    ):
        raise Unavailable("invalid_response_transition", 409)
    now = time.time()
    current = policy(conn, cid)
    changes: Secret = {
        "status": {
            "approve": "approved",
            "reject": "rejected",
            "cancel": "cancelled",
            "execute": "succeeded",
        }[decision]
    }
    if decision in {"approve", "execute"}:
        svc.check(mailbox, row["generation"])
        if row["expires"] <= now or row["policy_version"] != current["version"]:
            raise Unavailable("response_approval_stale", 409)
        advice = evaluate(conn, svc.vault, mailbox, aid, current)
        gate(current, row["action"], active(conn, aid), advice["risk"])
        if row["model_version"] != advice["model_version"]:
            raise Unavailable("response_approval_stale", 409)
        approver = owner.name if decision == "approve" else row["approver"]
        if approver not in svc.config.owners or (
            current["separate_approver"] and approver == row["requester"]
        ):
            raise Unavailable("response_separate_approval_required", 403)
        require(svc.config.owner_roles.get(approver, "ADMIN"), "write")
        if decision == "approve":
            changes.update(approver=approver, approved=now)
        else:
            evidence = select(quarantine.c.acquisition).where(quarantine.c.acquisition == aid)
            values = dict(active=row["action"] == "quarantine", request=rid, updated=now)
            if conn.scalar(evidence) is None:
                conn.execute(insert(quarantine).values(acquisition=aid, mailbox=cid, **values))
            else:
                conn.execute(
                    update(quarantine).where(quarantine.c.acquisition == aid).values(**values)
                )
    conn.execute(update(requests).where(requests.c.id == rid).values(**changes))
    append(
        conn,
        svc,
        owner,
        cid,
        "response_" + decision,
        correlation,
        aid=aid,
        target=rid,
        current=current,
        model=row["model_version"],
        note={"reason": reason, "operation": row["action"], "status": changes["status"]},
    )
    return {**public_request(svc, row), **changes}


def incident(
    conn: Connection,
    svc: "Mailboxes",
    owner: "Owner",
    cid: str,
    aid: str,
    data: Secret,
    correlation: str,
) -> Secret:
    acquisition(conn, cid, aid)
    prior = conn.execute(select(incidents).where(incidents.c.acquisition == aid)).mappings().first()
    status, now = data["status"], time.time()
    if status == "contained" and not active(conn, aid):
        raise Unavailable("incident_containment_required", 409)
    if prior and status != prior["status"] and status not in TRANSITIONS[prior["status"]]:
        raise Unavailable("invalid_incident_transition", 409)
    if not prior and status != "open":
        raise Unavailable("incident_must_open", 409)
    values = dict(status=status, severity=data["severity"], updated=now)
    created = prior["created"] if prior else now
    if prior:
        conn.execute(update(incidents).where(incidents.c.acquisition == aid).values(**values))
    else:
        conn.execute(insert(incidents).values(acquisition=aid, mailbox=cid, created=now, **values))
    append(
        conn,
        svc,
        owner,
        cid,
        "incident_updated",
        correlation,
        aid=aid,
        note={"reason": data["reason"], **values},
    )
    return dict(acquisition=aid, mailbox=cid, created=created, **values)
