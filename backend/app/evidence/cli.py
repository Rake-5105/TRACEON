"""Independently verify a Phase 14 ZIP without extracting any file."""

import argparse
import json
import re
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from .integrity import MAX_PACKAGE, sha256, verify_package


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("--expected-sha256", help="Independently retained export digest")
    args = parser.parse_args()
    try:
        with args.package.open("rb") as stream:
            raw = stream.read(MAX_PACKAGE + 1)
        if len(raw) > MAX_PACKAGE:
            raise ValueError("package_size")
        digest = sha256(raw)
        expected = args.expected_sha256
        if expected and (
            not re.fullmatch(r"[0-9a-fA-F]{64}", expected) or digest != expected.lower()
        ):
            raise ValueError("package_digest")
        with ZipFile(BytesIO(raw)) as archive:
            result = verify_package(archive)
    except (OSError, ValueError, TypeError, KeyError, BadZipFile, RecursionError, RuntimeError):
        parser.exit(1, "Evidence package verification failed.\n")
    print(
        json.dumps(dict(result, package_sha256=digest, independent_digest_checked=bool(expected)))
    )


if __name__ == "__main__":
    main()
