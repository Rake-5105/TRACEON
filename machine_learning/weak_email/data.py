import json
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
from research.grouping import Groups
from research.pipeline import EMAIL_LABELS, URL_LABELS, records
from research.sources import RAW, digest
from signals import ORDER, lexical
from signals import SCHEMA as URL_SCHEMA
from verify_data import require

from benchmark import FOLDER, PATTERNS, PIN, read_split
from content_model import CONFIG, prepared
from review_pilot.recovery import EXPECTED, MEMBERS, SCHEMA, baseline, index_members

PROTOCOL = json.loads(Path(__file__).with_name("protocol.json").read_bytes())
PROFILE = PROTOCOL["profile"]
CLASSES = tuple(PROTOCOL["target"])
SIDECAR = FOLDER.parents[1] / "private" / "phase045b" / "pilot-v1"
WEAK = {"reported_benign": 0, "reported_phishing": 1}


def sidecar(path=SIDECAR):
    base = baseline()
    require(
        EMAIL_LABELS == {"0.0": "reported_benign", "1.0": "reported_phishing"},
        "Email label polarity changed",
    )
    require(
        URL_LABELS == {"0": "phishing_url", "1": "legitimate_url"}, "URL label polarity changed"
    )
    selection = json.loads((path / "selection.json").read_bytes())
    expected = selection["files"]["features.jsonl"]
    require(
        selection["schema"] == SCHEMA
        and selection["snapshot"] == PIN
        and selection["url_schema"] == URL_SCHEMA
        and selection["features"] == ORDER
        and selection["membership_sha256"] == base["outputs"]["meajor/membership.jsonl"]
        and selection["source_sha256"] == base["inputs"]["meajor.csv"]
        and digest(path / "features.jsonl") == expected,
        "Sidecar pin mismatch",
    )
    members = {item["id"]: item for item in index_members(MEMBERS).values()}
    known = {}
    counts = Counter()
    with (path / "features.jsonl").open(encoding="utf8") as stream:
        for line in stream:
            row = json.loads(line)
            uid = row.pop("id")
            member = members.pop(uid, None)
            require(
                member and row["split"] == member["split"] and row["row"] == member["row"],
                "Ambiguous or unmatched sidecar row",
            )
            link = row["links"]
            require(
                link["accepted"] == len(link["occurrences"]) + link["truncated"]
                and link["total"] == link["accepted"] + link["rejected"] + link["parser_failures"]
                and row["transport"] is None
                and row["authentication"] is None,
                "Sidecar link count or provenance mismatch",
            )
            counts.update(
                {
                    row["split"]: 1,
                    "development": 1,
                    "accepted": link["accepted"],
                    "has_link": bool(link["accepted"]),
                    "no_accepted_link": not link["accepted"],
                }
            )
            known[uid] = row
    require(
        not members and all(counts[k] == v for k, v in EXPECTED.items() if k != "complete"),
        "Development membership discrepancy",
    )
    archived = json.loads((path / "aggregate.json").read_bytes())
    require(archived["counts"]["complete"] == EXPECTED["complete"], "Pilot aggregate mismatch")
    return known, expected, base


def text_cues(content):
    return [
        key
        for key, pattern in PATTERNS.items()
        if key != "promotion_screen"
        and pattern.search(
            content.text[: content.subject_length or 0] if key == "subject_prefix" else content.text
        )
    ]


def email_rows(split, known):
    require(split in {"train", "validation"}, "Experimental split is sealed")
    rows, cues, raw, complete = [], Counter(), Counter(), 0
    for item, content, label in read_split(FOLDER / "meajor", split):
        assert item["source"] in ("trec5", "trec6")
        row = known[item["id"]]
        target = WEAK[label]
        raw[label] += 1
        complete += bool(
            row["links"]["accepted"]
            and row["sender_domain_proxy"] == "usable"
            and row["attachment"]["status"] == "consistent"
            and any(
                c.isalnum()
                for c in content.text[: content.subject_length or 0].replace("[redacted]", "")
            )
            and any(
                c.isalnum()
                for c in content.text[content.subject_length or 0 :].replace("[redacted]", "")
            )
        )
        flags = text_cues(content)
        for cue in flags:
            cues[cue] += 1
        rows.append(
            dict(
                uid=item["id"],
                group=item["group"],
                y=target,
                flags=flags,
                text="" if flags else prepared(content, CONFIG["max_chars"]),
                side=row,
            )
        )
    require(len(rows) == EXPECTED[split], "Split count mismatch")
    return rows, dict(
        raw=raw, cues=cues, excluded=sum(bool(r["flags"]) for r in rows), intersection=complete
    )


def assign(rows):
    """Keep frozen groups and retained training URL fingerprints together."""
    groups = Groups()
    groups.parent = list(range(len(rows)))
    groups.sizes = [1] * len(rows)
    for i, row in enumerate(rows):
        keys = {f"group:{row['group']}"}
        keys.update(x["fingerprint"] for x in row["side"]["links"]["occurrences"])
        for tag in keys:
            groups.merge(i, groups.owner.setdefault(tag, i), "retained_identity")
    components = defaultdict(list)
    for i in range(len(rows)):
        components[groups.root(i)].append(i)
    names = list(PROTOCOL["folds"])
    ratios = np.asarray(list(PROTOCOL["folds"].values()))
    labels = np.array([r["y"] for r in rows])
    goal = ratios[:, None] * np.bincount(labels, minlength=2)
    assigned = np.zeros_like(goal)
    folds = {name: [] for name in names}
    rng = np.random.default_rng(PROTOCOL["seed"])
    ordered = sorted(components.values(), key=lambda c: (-len(c), rng.random()))
    for group in ordered:
        size = np.bincount(labels[group], minlength=2)
        cost = ((2 * (assigned - goal) * size + size**2) / np.maximum(goal, 1)).sum(axis=1)
        j = int(cost.argmin())
        assigned[j] += size
        folds[names[j]].extend(group)
    require((assigned > 0).all(), "One-class internal fold")
    for name in names:
        folds[name] = rng.permutation(folds[name]).tolist()
    return folds, len(components), max(map(len, components.values()))


def source_keys(psl):
    """Reference only the URL model's original training pool for overlap."""
    with (FOLDER / "phiusiil" / "membership.jsonl").open(encoding="utf8") as stream:
        numbers = {i["row"] for i in map(json.loads, stream) if i["split"] == "train"}
    sites, fingerprints = set(), set()
    for number, row in records(RAW / "phiusiil.csv", {"URL"}):
        if number not in numbers:
            continue
        try:
            _, fingerprint, site = lexical(row["URL"].strip(), psl)
        except ValueError:
            continue
        sites.add(site)
        fingerprints.add(fingerprint)
    require(len(sites) == 126680 and len(fingerprints) == 163996, "URL training key mismatch")
    return sites, fingerprints


def link_keys(side):
    occurrences = side["links"]["occurrences"]
    return {o["site"] for o in occurrences}, {o["fingerprint"] for o in occurrences}


def exposure(row, email_sites, email_fps, url_sites):
    sites, fingerprints = link_keys(row["side"])
    link = row["side"]["links"]
    seen = sites & (email_sites | url_sites)
    site_type = (
        "unavailable"
        if link["truncated"]
        else "no_accepted_link"
        if not sites
        else "unseen"
        if not seen
        else "known"
        if seen == sites
        else "mixed"
    )
    shape = (
        "unavailable"
        if link["truncated"]
        else "no_accepted_link"
        if not sites
        else "deep_present"
        if any(o["vector"][11] > 1 for o in link["occurrences"])
        else "root_paths"
    )
    count = link["accepted"]
    return dict(
        links="none" if not count else "one" if count == 1 else "multiple",
        site_type=site_type,
        path=shape,
        url_model_site=bool(sites & url_sites),
        repeated_email_url=bool(fingerprints & email_fps),
        clean=not seen and not (fingerprints & email_fps) and not link["truncated"],
    )
