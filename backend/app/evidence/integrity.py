"""Canonical SHA-256 records and independent, read-only ZIP verification."""

import hashlib
import json
import re
from typing import Any
from zipfile import ZIP_STORED, ZipFile

ZERO = "0" * 64
MAX_OBJECT = 1048576
MAX_CASE = 8 * MAX_OBJECT
MAX_PACKAGE = 12 * MAX_OBJECT
MAX_ITEMS = 64
MAX_EVENTS = 2048
PATH = re.compile(
    r"(?:evidence/[0-9a-f]{32}\.eml|attachments/[0-9a-f]{32}\.bin|"
    r"reports/[0-9a-f]{32}\.json|manifests/evidence\.json|custody/events\.json|"
    r"timeline/events\.json|README\.md)"
)


def canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def event_digest(previous: str, event: object) -> str:
    return sha256(bytes.fromhex(previous) + canonical(event))


def chain_valid(events: list[dict[str, Any]], count: int, head: str, case: str) -> bool:
    if len(events) != count or count > MAX_EVENTS:
        return False
    previous = ZERO
    previous_id = None
    ids = set()
    for number, item in enumerate(events, 1):
        entry = item.get("entry")
        if not isinstance(entry, dict) or (
            entry.get("sequence") != number
            or entry.get("collection") != case
            or item.get("previous") != previous
            or entry.get("previous_event") != previous_id
            or not isinstance(entry.get("id"), str)
            or entry["id"] in ids
        ):
            return False
        previous = event_digest(previous, entry)
        if item.get("hash") != previous:
            return False
        previous_id = entry["id"]
        ids.add(previous_id)
    return previous == head


def verify_package(archive: ZipFile) -> dict[str, Any]:
    """Verify against the included manifest; callers independently pin the ZIP digest."""
    files = archive.infolist()
    if (
        len(files) > MAX_ITEMS + 6
        or sum(item.file_size for item in files) > MAX_PACKAGE
        or any(item.compress_type != ZIP_STORED or item.flag_bits & 1 for item in files)
    ):
        raise ValueError("package_bounds")
    names = [item.filename for item in files]
    if len(set(names)) != len(names) or any(
        name != "manifest.json" and not PATH.fullmatch(name) for name in names
    ):
        raise ValueError("package_paths")
    package = json.loads(archive.read("manifest.json"))
    if package["version"] != "traceon-package-1" or set(package["files"]) != (
        set(names) - {"manifest.json"}
    ):
        raise ValueError("package_manifest")
    for name, expected in package["files"].items():
        value = archive.read(name)
        if len(value) != expected["size"] or sha256(value) != expected["sha256"]:
            raise ValueError("package_file_integrity")
    document = json.loads(archive.read("manifests/evidence.json"))
    evidence = document["manifest"]
    if sha256(canonical(evidence)) != document["sha256"]:
        raise ValueError("manifest_integrity")
    expected_paths = set()
    for row in evidence["items"]:
        path = row["export_path"]
        if (
            path in expected_paths
            or path not in package["files"]
            or (
                row["size"] != package["files"][path]["size"]
                or row["sha256"] != package["files"][path]["sha256"]
            )
        ):
            raise ValueError("evidence_integrity")
        expected_paths.add(path)
    if expected_paths != {
        name
        for name in package["files"]
        if name.startswith(("evidence/", "attachments/", "reports/"))
    }:
        raise ValueError("evidence_inventory")
    custody = json.loads(archive.read("custody/events.json"))
    if not chain_valid(
        custody, evidence["chain_count"], evidence["chain_head"], evidence["collection"]
    ):
        raise ValueError("custody_integrity")
    return {"status": "verified", "objects": len(expected_paths), "events": len(custody)}
