"""Build scoped occurrences from the established header and URL contracts."""

import time

from app.connectors.contract import Secret
from app.features import parse_url
from app.forensics.routing import address, classification

from .provider import OfflineProvider, eligible, utc

VERSION = "infrastructure-1"
POLICY = "iana-conservative-1"
LINK_CAP = 32
MECHANISMS = ("location", "network")


def occurrences(
    forensic: Secret, links: tuple[str, ...], *, review_claims: bool = False
) -> list[Secret]:
    records: list[Secret] = []
    routing = forensic.get("routing", {})
    hops = {item["index"]: item["order"] for item in routing.get("hops", [])}
    for item in routing.get("indicators", []):
        if item.get("schema") != "ip-indicator-v1":
            continue
        trusted = (
            item["role"] == "observed_ingress_peer"
            and item["trust"] == "verified_boundary"
            and item["eligible"] is True
        )
        allowed = trusted or review_claims
        records.append(
            dict(
                id=f"header-{item['field_index']}",
                role=item["role"],
                trust=item["trust"],
                source=item["source"],
                field_index=item["field_index"],
                hop_order=hops.get(item["field_index"]),
                address=item["address"],
                observed_at=item["observed_at"],
                exclusion=None if allowed else item["exclusion_reason"] or "unverified_origin",
            )
        )
    for index, url in enumerate(links[:LINK_CAP], 1):
        row = dict(
            id=f"url-{index}",
            role="link_host",
            trust="content_observation",
            source="phase04_parsed_url",
            url_index=index,
            observed_at=None,
        )
        try:
            host, features = parse_url(url)
            row.update(
                address=host if features.ip_literal else None,
                domain=None if features.ip_literal else host,
                exclusion=None if features.ip_literal else "domain_resolution_disabled",
            )
        except ValueError:
            row.update(address=None, exclusion="invalid_url")
        records.append(row)
    for row in records:
        value = row["address"]
        ip = address(value) if isinstance(value, str) else None
        if ip is not None:
            row.update(address=str(ip), family=ip.version, classification=classification(ip))
            if eligible(str(ip)) is None:
                row["exclusion"] = (
                    "special_use" if classification(ip) == "public" else classification(ip)
                )
        else:
            row.update(address=None, family=None, classification=None)
            row["exclusion"] = row["exclusion"] or "invalid_ip"
        row["eligible"] = row["exclusion"] is None
    return records


def lookup(report: Secret, provider: OfflineProvider, *, permission: bool = True) -> Secret:
    started = time.perf_counter()
    sources = provider.health()
    original = report.get("original_provider", {})
    rows = []
    for observation in report["observations"]:
        detail = dict(observation)
        for kind in MECHANISMS:
            if not detail["eligible"] or eligible(detail["address"]) is None:
                detail[kind] = {"status": "ineligible"}
            elif not permission:
                detail[kind] = {"status": "disabled"}
            elif sources[kind]["status"] != "available":
                detail[kind] = {"status": sources[kind]["status"]}
            elif kind in original and original[kind].get("sha256") != sources[kind].get("sha256"):
                detail[kind] = {"status": "source_changed_reacquisition_required"}
            else:
                detail[kind] = provider.lookup(kind, detail["address"])
        rows.append(detail)
    targets = sum(bool(row["eligible"]) for row in rows)
    enriched = sum(
        any(row[key]["status"] in {"available", "partial"} for key in MECHANISMS) for row in rows
    )
    return dict(
        report,
        observations=rows,
        provider=sources,
        looked_up_at=utc(time.time()),
        eligible=targets,
        enriched=enriched,
        excluded=len(rows) - targets,
        unknown=targets - enriched,
        lookup_ms=round((time.perf_counter() - started) * 1000, 3),
    )
