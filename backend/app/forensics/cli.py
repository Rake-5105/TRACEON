"""Analyze one local EML from the Phase 09 PowerShell wrapper."""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from .analysis import analyse
from .headers import MAX_MIME


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("eml", type=Path)
    args = parser.parse_args()
    with args.eml.open("rb") as stream:
        raw = stream.read(MAX_MIME + 1)
    if not raw or len(raw) > MAX_MIME:
        parser.error("Expected a non-empty EML no larger than 1 MiB.")
    print(
        json.dumps(
            analyse(raw, "local_eml_file", datetime.now(UTC).isoformat()),
            indent=2,
            ensure_ascii=True,
        )
    )


if __name__ == "__main__":
    main()
