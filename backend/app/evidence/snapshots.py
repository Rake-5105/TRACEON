"""Copy explicitly captured Phase 09–12 analysis output into evidence envelopes."""

from typing import TYPE_CHECKING

from sqlalchemy import Connection, select

from app.connectors.contract import Secret

if TYPE_CHECKING:
    from app.connectors.store import Mailboxes


def analysis_outputs(
    conn: Connection,
    svc: "Mailboxes",
    mailbox: str,
    acquisition: str,
    scan: Secret | None,
    research: Secret | None,
    *,
    forensic: bool = False,
    geo_id: str | None = None,
    intelligence: bool = False,
) -> Secret:
    from app.forensics import store
    from app.infrastructure.schema import results
    from app.intelligence.schema import revisions, sightings

    header = conn.execute(store.result_query(acquisition)).mappings().first() if forensic else None
    geo = (
        conn.execute(
            select(results).where(
                results.c.acquisition == acquisition,
                results.c.id == geo_id,
            )
        )
        .mappings()
        .first()
        if geo_id
        else None
    )
    findings = (
        list(
            conn.execute(
                select(
                    revisions.c.id,
                    revisions.c.state,
                    revisions.c.evidence,
                    revisions.c.recorded,
                )
                .join(sightings, sightings.c.id == revisions.c.sighting)
                .where(sightings.c.acquisition == acquisition)
                .order_by(revisions.c.id.desc())
                .limit(12)
            ).mappings()
        )
        if intelligence
        else []
    )
    return dict(
        headers=svc.vault.open(
            "header_forensics", store.key(mailbox, acquisition), header["payload"]
        )
        if header
        else None,
        infrastructure=svc.vault.open("infrastructure", f"{mailbox}:{geo['id']}", geo["payload"])
        if geo
        else None,
        attachments=scan,
        research=research if research and research.get("status") != "disabled" else None,
        intelligence=[dict(row) for row in findings] if findings else None,
    )
