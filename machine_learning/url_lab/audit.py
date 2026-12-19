"""Read only the approved snapshot. Compute no test predictions here."""

import json
import re
from collections import Counter, defaultdict
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

import numpy as np
from app.features import VERSION, parse_url
from benchmark import FOLDER, PIN, read_split, verify_manifest
from research.grouping import key
from research.pipeline import EMAIL_LABELS, URL_LABELS, records
from research.sources import RAW, digest, verify
from verify_data import require

from signals import ORDER, SCHEMA, fingerprint, lexical, suffixes

URL = FOLDER / "phiusiil"
EMAIL = FOLDER / "meajor"
DEV = ("train", "validation")
SPLITS = (*DEV, "test")


def reference():
    data = verify_manifest(FOLDER)
    for name in ("phiusiil.csv", "suffixes.dat"):
        require(verify(name, RAW / name) == data["inputs"][name], "Input drift")
    for name, expected in data["outputs"].items():
        if name.startswith("phiusiil/"):
            require(digest(FOLDER / name) == expected, "Frozen output drift")
    for report in data["results"].values():
        require(
            not report["audit"]["cross_split_keys"] and not report["audit"]["duplicate_rows"],
            "Split leakage",
        )
    return data


def ownership(owners, tag, part):
    require(owners.setdefault(tag, part) == part, "Cross-split overlap")


def membership(path):
    with (path / "membership.jsonl").open(encoding="utf8") as f:
        yield from map(json.loads, f)


def join_source(path, required):
    members = iter(membership(path))
    item = next(members)
    for n, row in records(RAW / (path.name + ".csv"), required):
        if item is not None and item["row"] == n:
            yield item, row
            item = next(members, None)
    require(item is None, "Unmatched membership")


def metadata_audit():
    coverage = defaultdict(Counter)
    groups = defaultdict(set)
    owners = {}
    seen = set()
    fields = {"sender_domain", "attachment_count", "attachment_types", "has_attachments"}
    for item, row in join_source(EMAIL, fields):
        part = item["split"]
        ownership(owners, item["group"], part)
        require(item["id"] not in seen, "Email ID overlap")
        seen.add(item["id"])
        groups[part].add(item["group"])
        if part not in DEV:
            continue
        name = item["source"] + "/" + EMAIL_LABELS[row["label"]]
        groups[name].add(item["group"])
        c = coverage[name]
        c["n"] += 1
        for field in fields:
            c[field] += int(bool(row[field].strip()))
        count = row["attachment_count"].strip()
        if re.fullmatch(r"[0-9]{1,8}(?:\.0+)?", count):
            c["valid_attachment_count"] += 1
            c["attachment_present"] += int(float(count) > 0)
    for part in DEV:
        for item, content, label in read_split(EMAIL, part):
            c = coverage[item["source"] + "/" + label]
            for name in ("received_count", "has_reply_to", "has_auth_results"):
                c[name] += int(getattr(content, name) is not None)
    return dict(
        coverage=coverage,
        groups={k: len(v) for k, v in groups.items()},
        independent_target_groups=0,
        supervised="DEFERRED",
    )


def target(label):
    return {"phishing_url": 1, "legitimate_url": 0}.get(label)


@dataclass
class Partition:
    x: np.ndarray
    y: np.ndarray
    groups: np.ndarray
    examples: list[str]
    exclusions: dict


def partition(rows):
    conflicts = set()
    observed = {}
    for _, label, _, _, fp in rows:
        if observed.setdefault(fp, label) != label:
            conflicts.add(fp)
    kept = []
    exclusions = defaultdict(Counter)
    seen = set()
    for vector, label, group, value, fp in rows:
        reason = None
        if fp in conflicts:
            reason = "ambiguous"
        elif vector is None:
            reason = "invalid_or_unregistrable"
        elif fp in seen:
            reason = "duplicate"
        if reason:
            exclusions[reason][str(label)] += 1
            continue
        seen.add(fp)
        kept.append((vector, label, group, value))
    require({r[1] for r in kept} == {0, 1}, "Missing URL class")
    return Partition(
        np.array([r[0] for r in kept], dtype=np.float32),
        np.array([r[1] for r in kept]),
        np.array([r[2] for r in kept]),
        [r[3] for r in kept],
        dict(exclusions),
    )


def load_parts(parts, psl, check_groups=False):
    require(parts in (DEV, ("test",)), "Isolate test from development")
    rows = {p: [] for p in parts}
    owners, sites, fingerprints = {}, {}, {}
    seen = set()
    group_counts = defaultdict(set)
    shapes = defaultdict(Counter)
    with ExitStack() as stack:
        handles = {
            (part, kind): stack.enter_context((URL / f"{part}.{kind}.jsonl").open(encoding="utf8"))
            for part in parts
            for kind in ("features", "labels")
        }
        for item, row in join_source(URL, {"URL", "label"}):
            part, uid, group = item["split"], item["id"], item["group"]
            if not check_groups and part not in parts:
                continue
            value = row["URL"].strip()
            require(
                uid == key(f"phiusiil:{item['row']}:{key(value)}") and uid not in seen,
                "Sample ID mismatch",
            )
            seen.add(uid)
            host, base = parse_url(value)
            fp = fingerprint(value)
            if check_groups:
                site = host if base.ip_literal else psl.site(host)
                ownership(owners, group, part)
                ownership(sites, key(site), part)
                ownership(fingerprints, fp, part)
                group_counts[part].add(group)
            if part not in parts:
                continue
            x, y = (json.loads(next(handles[part, k])) for k in ("features", "labels"))
            require(
                x["id"] == y["id"] == uid
                and x["features"] == asdict(base)
                and y["label"] == URL_LABELS.get(row["label"]),
                "Feature or target drift",
            )
            label = target(y["label"])
            require(label is not None, "Unapproved label")
            try:
                vector, _, _ = lexical(value, psl)
            except ValueError:
                vector = None
            rows[part].append((vector, label, group, value, fp))
            if part in DEV:
                name = part + "/" + y["label"]
                group_counts[name].add(group)
                c = shapes[name]
                u = urlsplit(value)
                c["n"] += 1
                c["https"] += int(base.https)
                c["http"] += int(not base.https)
                c["non_root_path"] += int(u.path not in ("", "/"))
                c["bare_root"] += int(u.path in ("", "/") and not u.query and not u.fragment)
                c["www"] += int(host.startswith("www."))
                c["ip"] += int(base.ip_literal)
        require(all(not f.readline() for f in handles.values()), "Trailing records")
    report = dict(
        ids=len(seen),
        unique_sites=len(sites),
        fingerprints=len(fingerprints),
        groups={s: len(v) for s, v in group_counts.items()},
        shapes=shapes,
    )
    return {p: partition(v) for p, v in rows.items()}, report


def preflight():
    data = reference()
    psl = suffixes()
    parts, url = load_parts(DEV, psl, True)
    email = metadata_audit()
    for name, groups in (("meajor", email["groups"]), ("phiusiil", url["groups"])):
        require(sum(groups[p] for p in SPLITS) == data["results"][name]["groups"], "Group drift")
    summary = dict(
        snapshot=PIN[:16],
        manifest=PIN,
        inputs=data["inputs"],
        schema=VERSION,
        url_schema=SCHEMA,
        features=ORDER,
        use="CC BY 4.0 local research",
        mapping=URL_LABELS,
        email_mapping=EMAIL_LABELS,
        url=url,
        email=email,
        partitions={
            k: {
                f: v[f] for f in ("raw", "dropped", "partitions", "audit", "conflicting_identities")
            }
            for k, v in data["results"].items()
        },
        exclusions={k: v.exclusions for k, v in parts.items()},
    )
    print(json.dumps(summary, indent=2), flush=True)
    return parts, summary, psl
