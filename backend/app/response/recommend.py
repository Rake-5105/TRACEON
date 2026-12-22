"""Explainable local policy over already-recorded, mailbox-scoped signals."""

import math
import time
from typing import TYPE_CHECKING

from sqlalchemy import Connection, and_, or_, select

from app import attachments
from app.connectors.contract import Secret
from app.evidence.schema import collections, objects
from app.forensics.schema import settings as header_settings
from app.insights.schema import anomalies, leads, members
from app.insights.schema import preferences as insights
from app.intelligence.schema import findings, sightings
from app.intelligence.schema import preferences as intelligence
from app.monitoring.schema import results as models
from app.response.schema import incidents, indicators, quarantine

if TYPE_CHECKING:
    from sqlalchemy.engine import RowMapping

    from app.connectors.private import Vault

VERSION = "response-1"


def decide(
    verdict: str | None,
    intel: set[str],
    block: bool,
    supporting: bool,
    held: bool,
    false_positive: bool,
) -> tuple[str, str, str]:
    conflict = ("benign" in intel and bool(intel & {"suspicious", "malicious"})) or (
        verdict == "RESEARCH_FLAG" and "benign" in intel
    )
    strong = "malicious" in intel or (verdict == "RESEARCH_FLAG" and "suspicious" in intel)
    if conflict:
        return "uncertain", "escalate", "Conflicting observations require analyst review."
    if strong:
        return (
            "high",
            "investigate" if held else "recommend_quarantine",
            ("Current malicious intelligence or corroboration supports local containment review."),
        )
    if false_positive and not (block or verdict == "RESEARCH_FLAG" or "suspicious" in intel):
        return "low", "restore" if held else "dismiss", "An analyst recorded a false positive."
    if (
        verdict in {"RESEARCH_FLAG", "REVIEW_REQUIRED"}
        or block
        or "suspicious" in intel
        or supporting
    ):
        return "suspicious", "investigate", "Recorded signals merit review and remain advisory."
    if verdict == "BELOW_RESEARCH_THRESHOLD":
        return "low", "monitor", "The research result is below its threshold."
    return "unknown", "escalate", "There is insufficient evidence to assess this acquisition."


def evaluate(
    conn: Connection,
    vault: "Vault",
    mailbox: "RowMapping",
    aid: str,
    policy: Secret,
) -> Secret:
    from app.forensics.store import key as forensic_key
    from app.forensics.store import result_query
    from app.intelligence.store import SHARED

    cid, owner, generation = mailbox["id"], mailbox["owner"], mailbox["generation"]
    now = time.time()
    prediction = (
        conn.execute(
            select(models)
            .where(models.c.acquisition == aid)
            .order_by(models.c.recorded_at.desc(), models.c.version.desc())
            .limit(1)
        )
        .mappings()
        .first()
    )
    verdict = prediction["state"] if prediction else None
    parts = prediction["observations"] if prediction else {}
    components = {}
    for key in ("content", "url", "fusion", "metadata"):
        part = parts.get(key, {})
        components[key] = {
            name: val
            for name in ("score", "max", "threshold", "version", "status", "rules_version")
            if isinstance((val := part.get(name)), str)
            or (type(val) in {float, int} and math.isfinite(val))
        }
    metadata_rules = [
        row
        for row in parts.get("metadata", {}).get("observations", [])
        if row.get("status") == "matched"
    ][:12]
    intel: set[str] = set(
        conn.execute(
            select(findings.c.classification)
            .distinct()
            .join(
                sightings,
                and_(sightings.c.kind == findings.c.kind, sightings.c.key == findings.c.key),
            )
            .join(
                intelligence,
                and_(
                    intelligence.c.connection == cid,
                    intelligence.c.generation == generation,
                    intelligence.c.enabled,
                ),
            )
            .where(
                sightings.c.acquisition == aid,
                findings.c.scope.in_((owner, SHARED)),
                findings.c.current,
                findings.c.expires > now,
            )
        ).scalars()
    )
    list_modes: set[str] = set(
        conn.execute(
            select(indicators.c.mode)
            .distinct()
            .join(
                sightings,
                and_(
                    indicators.c.lookup == sightings.c.key,
                    or_(
                        indicators.c.kind == sightings.c.kind,
                        and_(indicators.c.kind == "url_host", sightings.c.kind == "domain"),
                    ),
                ),
            )
            .join(
                intelligence,
                and_(
                    intelligence.c.connection == cid,
                    intelligence.c.generation == generation,
                    intelligence.c.enabled,
                ),
            )
            .where(
                indicators.c.mailbox == cid,
                sightings.c.acquisition == aid,
                indicators.c.enabled,
                or_(indicators.c.expires.is_(None), indicators.c.expires > now),
            )
        ).scalars()
    )
    header = (
        conn.execute(
            result_query(aid).join(
                header_settings,
                and_(
                    header_settings.c.connection == cid,
                    header_settings.c.generation == generation,
                    header_settings.c.enabled,
                ),
            )
        )
        .mappings()
        .first()
    )
    authentication = []
    header_reviews = []
    if header:
        report = vault.open("header_forensics", forensic_key(cid, aid), header["payload"])
        authentication = [
            {field: item[field] for field in ("mechanism", "result", "trust")}
            for item in report["authentication"]["reported"][:12]
            if item["mechanism"] in {"spf", "dkim", "dmarc"}
        ]
        header_reviews = [
            item["code"] for item in report["findings"] if item["strength"] == "review"
        ][:12]
        identity = report["identity"]
        if identity["author_status"] == "valid":
            domains = identity["fields"]["from"][0]["domains"]
            keys = [vault.intelligence_key("sender_domain", domain) for domain in domains]
            list_modes.update(
                conn.execute(
                    select(indicators.c.mode)
                    .distinct()
                    .where(
                        indicators.c.mailbox == cid,
                        indicators.c.kind == "sender_domain",
                        indicators.c.lookup.in_(keys),
                        indicators.c.enabled,
                        or_(indicators.c.expires.is_(None), indicators.c.expires > now),
                    )
                ).scalars()
            )
    campaigns: list[str] = list(
        conn.execute(
            select(leads.c.id)
            .join(members, members.c.campaign == leads.c.id)
            .join(
                insights,
                and_(
                    insights.c.mailbox == cid,
                    insights.c.generation == generation,
                    insights.c.campaigns,
                ),
            )
            .where(
                members.c.acquisition == aid,
                leads.c.mailbox == cid,
                leads.c.generation == generation,
                leads.c.active,
            )
            .limit(10)
        ).scalars()
    )
    behavior: list[str] = list(
        conn.execute(
            select(anomalies.c.category)
            .join(
                insights,
                and_(
                    insights.c.mailbox == cid,
                    insights.c.generation == generation,
                    insights.c.behavior,
                ),
            )
            .where(
                anomalies.c.acquisition == aid,
                anomalies.c.mailbox == cid,
                anomalies.c.generation == generation,
                anomalies.c.status == "new",
            )
            .limit(10)
        ).scalars()
    )
    held = conn.scalar(select(quarantine.c.active).where(quarantine.c.acquisition == aid))
    status = conn.scalar(select(incidents.c.status).where(incidents.c.acquisition == aid))
    risk, action, explanation = decide(
        verdict,
        intel,
        "block" in list_modes,
        bool(campaigns or behavior or metadata_rules or header_reviews),
        bool(held),
        status == "false_positive",
    )
    return {
        "acquisition": aid,
        "mailbox": cid,
        "risk": risk,
        "action": action,
        "suggest_incident": status is None and risk in {"high", "suspicious", "uncertain"},
        "explanation": explanation,
        "policy": policy,
        "engine_version": VERSION,
        "model_version": prediction["version"] if prediction else None,
        "experimental": bool(prediction),
        "verdict": verdict,
        "observed_at": now,
        "limitations": "Stored research scores are advisory. Missing signals remain unknown.",
        "components": components,
        "metadata_rules": metadata_rules,
        "evidence": {
            "header_status": header["status"] if header else None,
            "header_authentication": authentication,
            "header_review_codes": header_reviews,
            "attachment_scan": bool(
                conn.scalar(
                    select(attachments.results.c.id)
                    .where(attachments.results.c.acquisition == aid)
                    .limit(1)
                )
            ),
            "intelligence": sorted(intel),
            "list_matches": sorted(list_modes),
            "campaign_leads": campaigns,
            "behavior": behavior,
            "collections": list(
                conn.execute(
                    select(objects.c.collection)
                    .distinct()
                    .join(collections, collections.c.id == objects.c.collection)
                    .where(objects.c.acquisition == aid, collections.c.mailbox == cid)
                    .limit(10)
                ).scalars()
            ),
        },
    }
