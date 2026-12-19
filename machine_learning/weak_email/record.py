"""One approved development ID supplied on stdin. Output contains no identifiers."""

import argparse
import json
import re
import sys

from threadpoolctl import threadpool_limits
from verify_data import require

from benchmark import FOLDER, read_split
from content_model import prepared

from .data import PROFILE, sidecar, text_cues
from .engine import restore
from .run import RUNS


def predict_record(folder, digest, uid):
    require(re.fullmatch(r"[0-9a-f]{64}", uid), "Invalid development record reference")
    known, _, _ = sidecar()
    row = known.get(uid)
    require(
        row is not None and row["split"] in ("train", "validation"),
        "Reference is outside approved development data",
    )
    analyzer = restore(folder, digest)
    for item, content, _ in read_split(FOLDER / "meajor", row["split"]):
        if item["id"] == uid:
            cues = text_cues(content)
            text = "" if cues else prepared(content, analyzer.content.limit)
            return analyzer.evidence(
                text, row, missing_reason="filter_or_corpus_cue" if cues else None
            )
    raise ValueError("Development record unavailable")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=(PROFILE,), required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"[a-z][a-z0-9-]{0,39}", args.run), "Invalid run ID")
        with threadpool_limits(limits=1):
            result = predict_record(RUNS / args.run, args.digest, sys.stdin.readline(80).strip())
        print(json.dumps(result, indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError):
        print(
            "Development analysis stopped. Check the trusted run and input reference.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
