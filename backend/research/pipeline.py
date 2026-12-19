"""Build private feature/label partitions and a content-free, deterministic audit."""

import csv
import json
import math
import os
import platform
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import TextIO
from urllib.parse import unquote, urlsplit

from app.features import VERSION, Message, extract, parse_url
from research.grouping import (
    RATIOS,
    SEED,
    Groups,
    Record,
    Suffixes,
    allocate,
    audit,
    key,
    mail_keys,
    sketch,
    template,
)
from research.sources import RAW, ROOT, SOURCES, digest, verify

EMAIL_LABELS = {"0.0": "reported_benign", "1.0": "reported_phishing"}
URL_LABELS = {"0": "phishing_url", "1": "legitimate_url"}
FAMILIES = {"trec5": "train", "trec6": "validation", "trec7": "test"}
FORMAT = 1


def encode(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")
    )


def records(path: Path, fields: set[str]) -> Iterator[tuple[int, dict[str, str]]]:
    csv.field_size_limit(2_000_000)
    with path.open(encoding="utf-8-sig", newline="") as fp:
        reader = csv.DictReader(fp, strict=True)
        header = reader.fieldnames or []
        if not fields.issubset(header) or len(set(header)) != len(header):
            raise ValueError("Unexpected CSV schema")
        for number, row in enumerate(reader, start=1):
            if None in row or None in row.values():
                raise ValueError(f"Malformed CSV row {number}")
            yield number, row


def url_row(
    number: int, row: dict[str, str], suffixes: Suffixes
) -> tuple[Record, dict[str, object]]:
    label = URL_LABELS.get(row["label"])
    if label is None:
        raise ValueError("unknown_label")
    value = row["URL"].strip()
    host, features = parse_url(value)
    site = host if features.ip_literal else suffixes.site(host)
    keys = ["site:" + key(site)]
    url = urlsplit(value)
    path = template(unquote(url.path).casefold())
    if len(path) >= 24 and len(path.split()) >= 4:
        keys.append("path:" + key(path))
    identity = key(value)
    return Record(number, label, "phiusiil", 0, identity, tuple(keys)), asdict(features)


def mail_row(
    number: int, row: dict[str, str], grouping: bool = True
) -> tuple[Record, dict[str, object], tuple[int, ...] | None]:
    source = row["source"]
    label = EMAIL_LABELS.get(row["label"])
    if label is None or source not in FAMILIES:
        raise ValueError("unknown_label_or_source")
    try:
        year = datetime.fromisoformat(row["date"]).year
    except ValueError:
        raise ValueError("invalid_date") from None
    if (source == "trec7" and year != 2007) or (source != "trec7" and not 1990 <= year <= 2006):
        raise ValueError("outside_time_window")
    msg = Message(row["subject"].strip() or None, row["body"])
    if not msg.body.strip():
        raise ValueError("missing_body")
    features = extract(msg)
    identity = key(features.text)
    keys: tuple[str, ...] = ("content:" + identity,)
    signature = None
    if grouping:
        boundary = features.subject_length or 0
        shape = template(features.text[boundary:])
        if len(shape.replace("redacted", "").strip()) < 10:
            raise ValueError("low_information")
        keys += mail_keys(features.text[:boundary], shape)
        signature = sketch(shape)
    return Record(number, label, source, year, identity, keys), asdict(features), signature


def resolve(
    rows: list[Record], groups: Groups, email: bool, dropped: dict[int, str]
) -> tuple[list[Record], int]:
    """Remove all contradictory identities. Purge earlier sides of source bridges."""
    labels: dict[str, str] = {}
    conflicts = set()
    family: dict[int, str] = {}
    for r in rows:
        if labels.setdefault(r.exact, r.label) != r.label:
            conflicts.add(r.exact)
        r.group = groups.root(r.group)
        if email:
            family[r.group] = max(family.get(r.group, ""), r.source)
    kept = []
    seen = set()
    for r in rows:
        if r.exact in conflicts:
            dropped[r.number] = "label_conflict"
        elif email and family[r.group] != r.source:
            dropped[r.number] = "source_bridge"
        elif r.exact in seen:
            dropped[r.number] = "duplicate"
        else:
            seen.add(r.exact)
            kept.append(r)
    return kept, len(conflicts)


def fit_train(path: Path) -> dict[str, dict[str, float]]:
    """Streaming population moments for numeric inputs only, before any model exists."""
    if path.name != "train.features.jsonl":
        raise ValueError("Only the training partition can supply fitted statistics")
    state: dict[str, tuple[int, float, float]] = {}
    with path.open(encoding="utf8") as fp:
        for line in fp:
            for name, x in json.loads(line)["features"].items():
                if type(x) not in (float, int):
                    continue
                count, mean, m2 = state.get(name, (0, 0.0, 0.0))
                count += 1
                new_mean = mean + (x - mean) / count
                state[name] = count, new_mean, m2 + (x - mean) * (x - new_mean)
    return {
        name: {"count": n, "mean": m, "scale": math.sqrt(max(v, 0) / n) or 1.0}
        for name, (n, m, v) in state.items()
    }


def build(name: str, dest: Path, raw: Path) -> dict[str, object]:
    dest.mkdir()
    email = name == "meajor"
    path = raw / f"{name}.csv"
    fields = {"subject", "body", "date", "source", "label"} if email else {"URL", "label"}
    suffixes = Suffixes(raw / "suffixes.dat")
    rows = []
    groups = Groups()
    dropped = {}
    missing: Counter[str] = Counter()
    raw_counts: Counter[str] = Counter()
    origins: dict[str, Counter[str]] = defaultdict(Counter)
    for n, data in records(path, fields):
        source = data.get("source", name)
        label = data["label"]
        valid = label in (EMAIL_LABELS if email else URL_LABELS)
        tag = source if source in FAMILIES or source == "phiusiil" else "unknown"
        raw_counts[label if valid else "unknown"] += 1
        origins[tag][label if valid else "unknown"] += 1
        missing.update(k for k in fields if not data[k].strip())
        try:
            if email:
                row, _, shape = mail_row(n, data)
            else:
                row, _ = url_row(n, data, suffixes)
                shape = None
        except ValueError as exc:
            reason = str(exc)
            if reason not in {
                "unknown_label_or_source",
                "invalid_date",
                "outside_time_window",
                "unknown_label",
                "invalid_url",
                "empty",
                "missing_body",
                "low_information",
                "oversize",
            }:
                raise
            dropped[n] = reason
            continue
        rows.append(row)
        groups.add(row, shape)
    links = groups.links
    kept, conflicts = resolve(rows, groups, email, dropped)
    del rows, groups
    split = {r.group: FAMILIES[r.source] for r in kept} if email else allocate(kept)
    checks = audit(kept, split)
    selected = {r.number: r for r in kept}
    counts: dict[str, Counter[str]] = defaultdict(Counter)
    sizes = Counter(r.group for r in kept)
    years: dict[str, set[int]] = defaultdict(set)
    if len(selected) + len(dropped) != raw_counts.total():
        raise ValueError("Row accounting failed")
    with ExitStack() as stack:

        def output(filename: str) -> TextIO:
            return stack.enter_context((dest / filename).open("w", encoding="utf8", newline="\n"))

        features = {s: output(s + ".features.jsonl") for s in RATIOS}
        labels = {s: output(s + ".labels.jsonl") for s in RATIOS}
        index = output("membership.jsonl")
        rejects = output("excluded.jsonl")
        for n, data in records(path, fields):
            if n in dropped:
                print(encode({"row": n, "reason": dropped[n]}), file=rejects)
                continue
            row = selected[n]
            part = split[row.group]
            if email:
                again, inputs, _ = mail_row(n, data, False)
                years[part].add(row.year)
            else:
                again, inputs = url_row(n, data, suffixes)
            if (again.exact, again.label) != (row.exact, row.label):
                raise ValueError("Source changed between passes")
            uid = key(f"{name}:{n}:{row.exact}")
            print(encode({"id": uid, "features": inputs}), file=features[part])
            print(encode({"id": uid, "label": row.label}), file=labels[part])
            print(
                encode(
                    {
                        "id": uid,
                        "row": n,
                        "group": row.group,
                        "source": row.source,
                        "year": row.year or None,
                        "split": part,
                    }
                ),
                file=index,
            )
            counts[part][row.label] += 1
    if set(counts) != set(RATIOS) or any(len(v) != 2 for v in counts.values()):
        raise ValueError("Missing partition or class")
    if email and max(years["train"] | years["validation"]) >= min(years["test"]):
        raise ValueError("Time leakage")
    stats = fit_train(dest / "train.features.jsonl")
    (dest / "preprocessing.json").write_bytes(
        encode(
            {
                "version": VERSION,
                "fit": "train",
                "training_sha256": digest(dest / "train.features.jsonl"),
                "numeric": stats,
            }
        ).encode()
    )
    return {
        "raw": raw_counts.total(),
        "raw_labels": raw_counts,
        "sources": dict(origins),
        "missing": missing,
        "dropped": Counter(dropped.values()),
        "retained": len(kept),
        "conflicting_identities": conflicts,
        "partitions": dict(counts),
        "year_ranges": {s: [min(y), max(y)] for s, y in years.items()},
        "groups": len(split),
        "largest_group": max(sizes.values()),
        "joins": links,
        "audit": checks,
    }


def main() -> None:
    inputs = {name: verify(name, RAW / name) for name in SOURCES}
    here = Path(__file__).parent
    paths = [*here.glob("*.py"), here.parent / "app/features.py", here.parent / "uv.lock"]
    code = {p.name: digest(p) for p in paths}
    target = ROOT / "processed"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target) as folder:
        stage = Path(folder) / "snapshot"
        stage.mkdir()
        results = {}
        for name in ("phiusiil", "meajor"):
            results[name] = build(name, stage / name, RAW)
            print(name, encode(results[name]), flush=True)
        if code != {p.name: digest(p) for p in paths} or inputs != {
            name: verify(name, RAW / name) for name in SOURCES
        }:
            raise ValueError("Sources changed during processing")
        outputs = {p.relative_to(stage).as_posix(): digest(p) for p in stage.glob("*/*")}
        manifest = {
            "format": FORMAT,
            "schema": VERSION,
            "seed": SEED,
            "inputs": inputs,
            "python": platform.python_version(),
            "results": results,
            "code": code,
            "outputs": outputs,
        }
        text = encode(manifest)
        (stage / "manifest.json").write_bytes(text.encode())
        final = target / key(text)[:16]
        if final.exists():
            if (final / "manifest.json").read_bytes() != text.encode() or any(
                digest(final / p) != h for p, h in outputs.items()
            ):
                raise ValueError("Previous snapshot modified")
            print("Reproduced", final.name)
        else:
            os.rename(stage, final)
            print("Created", final.name)


if __name__ == "__main__":
    main()
