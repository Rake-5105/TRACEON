"""Read the approved Phase 02 benchmark. Never promote a reported spam-derived target."""

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

from app.features import VERSION, Content
from research.grouping import key
from research.pipeline import EMAIL_LABELS, FAMILIES
from research.sources import RAW, ROOT, digest, verify
from verify_data import inspect_partition_files, require

PROJECT = Path(__file__).resolve().parents[1]
PIN = "34cdf538d403acc7c51b563f857decc8f4f52ba8b86f07763a1087ef32a561ce"
FOLDER = ROOT / "processed" / PIN[:16]
# Pin only after independent, blinded review of a private ID -> disposition file.
REVIEW_SHA256: dict[str, str] = {}
REVIEW = ROOT / "private" / "phase03"
CLASSES = ("BENIGN", "PHISHING")
CUES = {
    "subject_prefix": r"^(?:\W*(?:spam|phishing|junk|ham|benign)\b)",
    "folder_or_source": r"\b(?:trec[-_]?0?[567]|nazario|nigerian_fraud)\b|[/\\](?:spam|ham)[/\\]",
    "warning": r"\b(?:external (?:mail|email)|warning.{0,20}phishing|suspected spam)\b",
    "filter": r"\b(?:x-spam-(?:status|flag|score)|spamassassin|spam status:)",
    "label": r"\b(?:reported_phishing|reported_benign|label\s*[:=]\s*"
    r"(?:0|1|spam|ham|phishing|benign))\b",
    "promotion_screen": r"\b(?:viagra|cialis|levitra|prescription drugs|online pharmacy)\b",
}
PATTERNS = {name: re.compile(expr) for name, expr in CUES.items()}


@dataclass(frozen=True)
class Row:
    uid: str
    group: int
    content: Content
    y: int


def target(label):
    return CLASSES.index(label) if label in CLASSES else None


def check_membership(items):
    groups = defaultdict(set)
    seen = set()
    for item in items:
        uid, part = item["id"], item["split"]
        require(uid not in seen and FAMILIES[item["source"]] == part, "Duplicate ID or source")
        seen.add(uid)
        groups[part].add(item["group"])
    require(set(groups) == set(FAMILIES.values()), "Empty partition")
    require(len(set.union(*groups.values())) == sum(map(len, groups.values())), "Group leakage")
    return {k: len(v) for k, v in groups.items()}


def read_split(folder, split):
    require(split in FAMILIES.values(), "Invalid split")
    with (
        (folder / "membership.jsonl").open(encoding="utf8") as members,
        (folder / f"{split}.features.jsonl").open(encoding="utf8") as features,
        (folder / f"{split}.labels.jsonl").open(encoding="utf8") as labels,
    ):
        indices = (i for i in map(json.loads, members) if i["split"] == split)
        for i, x, y in zip(
            indices, map(json.loads, features), map(json.loads, labels), strict=True
        ):
            content = Content(**x["features"])
            uid = key(f"meajor:{i['row']}:{key(content.text)}")
            require(uid == i["id"] == x["id"] == y["id"], "ID mismatch")
            require(y["label"] in EMAIL_LABELS.values(), "Unexpected source label")
            yield i, content, y["label"]


def verify_manifest(folder):
    manifest = folder / "manifest.json"
    require(digest(manifest) == PIN, "Manifest mismatch")
    data = json.loads(manifest.read_bytes())
    ref = json.loads((PROJECT / "docs/phase02-manifest.json").read_bytes())
    require(ref.pop("snapshot") == PIN[:16] and data == ref, "Reference mismatch")
    require(data["schema"] == VERSION, "Feature schema mismatch")
    require(digest(PROJECT / "backend/app/features.py") == data["code"]["features.py"], "Drift")
    require(verify("meajor.csv", RAW / "meajor.csv") == data["inputs"]["meajor.csv"], "Raw drift")
    for name, expected in data["outputs"].items():
        if name.startswith("meajor/"):
            require(digest(folder / name) == expected, "Split mismatch")
    return data


def preflight():
    data = verify_manifest(FOLDER)
    folder = FOLDER / "meajor"
    stats = data["results"]["meajor"]
    inspect_partition_files(folder, stats)
    with (folder / "membership.jsonl").open(encoding="utf8") as f:
        groups = check_membership(map(json.loads, f))
    require(
        not stats["audit"]["cross_split_keys"] and not stats["audit"]["duplicate_rows"],
        "Unresolved overlap",
    )
    counts = defaultdict(Counter)
    signals = defaultdict(Counter)
    for split in ("train", "validation"):
        for item, content, label in read_split(folder, split):
            source = item["source"]
            counts[source][label] += 1
            text = content.text
            for name, regex in PATTERNS.items():
                field = text[: content.subject_length or 0] if name == "subject_prefix" else text
                if regex.search(field):
                    signals[source + "/" + label][name] += 1
    for source, split in FAMILIES.items():
        require(all(stats["partitions"][split].get(k) for k in EMAIL_LABELS.values()), "One class")
        if split != "test":
            require(counts[source] == stats["partitions"][split], "Source mismatch")
    report = dict(
        manifest=PIN,
        schema=VERSION,
        use="MeAJOR v2 CC BY 4.0 offline research",
        groups=groups,
        audit=stats["audit"],
        development_sources=counts,
        publisher_counts=stats["partitions"],
        excluded=stats["dropped"],
        development_screens=signals,
        actual_campaign_ids=None,
        adjudication_pin=REVIEW_SHA256,
        eligible_without_review=0,
    )
    print(json.dumps(report, indent=2), flush=True)
    return report


def reviewed(split):
    if set(REVIEW_SHA256) != set(FAMILIES.values()):
        raise ValueError("PARTIAL: no approved independent phishing adjudication for MeAJOR")
    path = REVIEW / f"{split}.json"
    require(digest(path) == REVIEW_SHA256[split], "Untrusted adjudication")
    mapping = json.loads(path.read_bytes())
    rows = []
    exclusions = Counter()
    for item, content, _ in read_split(FOLDER / "meajor", split):
        disposition = mapping.pop(item["id"], "UNKNOWN")
        if any(
            pattern.search(content.text)
            for name, pattern in PATTERNS.items()
            if name in {"filter", "label", "folder_or_source", "warning"}
        ):
            disposition = "LEAK"
        if PATTERNS["subject_prefix"].search(content.text[: content.subject_length or 0]):
            disposition = "LEAK"
        y = target(disposition)
        if y is None:
            require(
                disposition in {"SPAM", "OTHER", "SYNTHETIC", "CONFLICT", "UNKNOWN", "LEAK"},
                "Invalid review disposition",
            )
            exclusions[disposition] += 1
        else:
            rows.append(Row(item["id"], item["group"], content, y))
    require(not mapping, "Review contains IDs outside its assigned split")
    print(split, "excluded", dict(exclusions), "eligible", dict(Counter(r.y for r in rows)))
    require({r.y for r in rows} == {0, 1}, "Insufficient reviewed class coverage")
    return rows
