"""Independent streaming checks of an already generated local snapshot."""

import json
import re
import sys
from collections import Counter
from contextlib import ExitStack
from dataclasses import fields
from pathlib import Path
from typing import Any

from app.features import VERSION, Content, URLFeatures
from research.grouping import RATIOS
from research.pipeline import FAMILIES, fit_train
from research.sources import RAW, ROOT, SOURCES, digest, verify


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def inspect_partition_files(folder: Path, report: dict[str, Any]) -> None:
    email = folder.name == "meajor"
    names = {f.name for f in fields(Content if email else URLFeatures)}
    owners: dict[int, str] = {}
    seen: set[str] = set()
    rows: set[int] = set()
    counts: dict[str, Counter[str]] = {s: Counter() for s in RATIOS}
    with ExitStack() as stack:
        files = {
            (s, k): stack.enter_context((folder / f"{s}.{k}.jsonl").open(encoding="utf8"))
            for s in RATIOS
            for k in ("features", "labels")
        }
        membership = stack.enter_context((folder / "membership.jsonl").open(encoding="utf8"))
        for line in membership:
            item = json.loads(line)
            uid, part = item["id"], item["split"]
            require(uid not in seen and item["row"] not in rows, "Repeated ID or source row")
            rows.add(item["row"])
            seen.add(uid)
            require(owners.setdefault(item["group"], part) == part, "Group overlap")
            if email:
                require(FAMILIES[item["source"]] == part, "Source overlap")
                require(
                    (item["year"] == 2007) if part == "test" else 1990 <= item["year"] <= 2006,
                    "Date violation",
                )
            x = json.loads(next(files[part, "features"]))
            y = json.loads(next(files[part, "labels"]))
            require(x["id"] == y["id"] == uid, "Misaligned feature and label")
            require(
                set(x) == {"id", "features"} and set(x["features"]) == names,
                "Unexpected feature field",
            )
            counts[part][y["label"]] += 1
        require(all(not f.readline() for f in files.values()), "Unexpected trailing records")
    require(counts == report["partitions"] and len(owners) == report["groups"], "Totals changed")
    require(len(seen) == report["retained"], "Retention mismatch")
    rejected: Counter[str] = Counter()
    with (folder / "excluded.jsonl").open(encoding="utf8") as fp:
        for line in fp:
            row = json.loads(line)
            require(row["row"] not in rows, "Quarantined row reused")
            rows.add(row["row"])
            rejected[row["reason"]] += 1
    require(
        rejected == report["dropped"]
        and len(rows) == report["raw"]
        and min(rows) == 1
        and max(rows) == len(rows),
        "Row reconciliation failed",
    )
    fit = json.loads((folder / "preprocessing.json").read_bytes())
    train = folder / "train.features.jsonl"
    require(
        fit
        == {
            "version": VERSION,
            "fit": "train",
            "training_sha256": digest(train),
            "numeric": fit_train(train),
        },
        "Training statistics mismatch",
    )
    print(
        folder.name,
        len(rows),
        "rows reconciled,",
        len(seen),
        "aligned,",
        len(owners),
        "disjoint groups, train statistics verified",
    )


def main() -> None:
    reference = json.loads((ROOT.parent / "docs/phase02-manifest.json").read_bytes())
    snapshot = sys.argv[1] if len(sys.argv) > 1 else reference["snapshot"]
    if not re.fullmatch("[0-9a-f]{16}", snapshot):
        raise ValueError("Expected a snapshot ID")
    folder = ROOT / "processed" / snapshot
    manifest = folder / "manifest.json"
    require(digest(manifest)[:16] == snapshot, "Manifest checksum mismatch")
    data = json.loads(manifest.read_bytes())
    require(
        data["schema"] == VERSION and data["outputs"] == reference["outputs"],
        "Different schema or output from approved benchmark",
    )
    for name in SOURCES:
        require(verify(name, RAW / name) == data["inputs"][name], "Input mismatch")
    outputs = {p.relative_to(folder).as_posix(): digest(p) for p in folder.glob("*/*")}
    require(outputs == data["outputs"], "Output checksum mismatch")
    for name in ("meajor", "phiusiil"):
        inspect_partition_files(folder / name, data["results"][name])
    print(snapshot, len(outputs), "output hashes match the reference")


if __name__ == "__main__":
    main()
