"""Versioned, local-only readers and bounded process-local provider cache."""

import hashlib
import json
import os
import time
from atexit import register
from collections import OrderedDict
from datetime import UTC, datetime
from functools import cache
from ipaddress import ip_network
from pathlib import Path
from threading import RLock
from typing import Protocol

import maxminddb

from app.connectors.contract import Secret
from app.forensics.routing import IP, address, classification

MAX_BYTES = 256 * 1024 * 1024
MAX_AGE = 28 * 86400
TTL = 300
CAPACITY = 512
EDITIONS = {"location": {"GeoLite2-City", "GeoLite2-Country"}, "network": {"GeoLite2-ASN"}}
DEFAULT = Path(__file__).resolve().parents[3] / "storage" / "enrichment"
IPV6_GLOBAL = ip_network("2000::/3")
SPECIAL_V4 = tuple(
    ip_network(cidr) for cidr in ("192.31.196.0/24", "192.52.193.0/24", "192.175.48.0/24")
)
SPECIAL_V6 = (ip_network("2620:4f:8000::/48"),)


def utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def eligible(value: str) -> IP | None:
    ip = address(value)
    if ip is None or classification(ip) != "public":
        return None
    if ip.version == 6 and ip not in IPV6_GLOBAL:
        return None
    ranges = SPECIAL_V4 if ip.version == 4 else SPECIAL_V6
    return None if any(ip in network for network in ranges) else ip


class OfflineProvider(Protocol):
    def health(self) -> Secret: ...
    def lookup(self, kind: str, value: str) -> Secret: ...


def mapping(value: object) -> Secret:
    return value if isinstance(value, dict) else {}


def text(value: object, limit: int = 128) -> str | None:
    if not isinstance(value, str) or not value or len(value) > limit:
        return None
    return value if value.isprintable() else None


def name(value: object) -> str | None:
    return text(mapping(mapping(value).get("names")).get("en"))


def country_code(value: object) -> str | None:
    code = text(mapping(value).get("iso_code"), 2)
    return (
        code
        if code and len(code) == 2 and code.isascii() and code.isalpha() and code.isupper()
        else None
    )


def number(value: object, low: float, high: float) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and low <= value <= high:
        return float(value)
    return None


def normalize(kind: str, row: Secret, cidr: str) -> Secret:
    if kind == "network":
        asn = row.get("autonomous_system_number")
        return dict(
            asn=asn if type(asn) is int and 0 < asn <= 4294967295 else None,
            organization=text(row.get("autonomous_system_organization")),
            network=cidr,
        )
    position = mapping(row.get("location"))
    radius = number(position.get("accuracy_radius"), 1, 20000)
    latitude = number(position.get("latitude"), -90, 90)
    longitude = number(position.get("longitude"), -180, 180)
    # Require complete provider uncertainty and exclude the conventional null island placeholder.
    show = (
        radius is not None
        and latitude is not None
        and longitude is not None
        and (latitude, longitude) != (0, 0)
    )
    regions = row.get("subdivisions")
    region = regions[-1] if isinstance(regions, list) and regions else None
    country = row.get("country")
    return dict(
        country_iso=country_code(country),
        country=name(country),
        region=name(region),
        registered_country_iso=country_code(row.get("registered_country")),
        city=name(row.get("city")),
        latitude=latitude if show else None,
        longitude=longitude if show else None,
        radius_km=radius if show else None,
        timezone=text(position.get("time_zone"), 64),
    )


def checksum(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def metadata(path: Path, kind: str, *, fixture: bool = False) -> Secret:
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_BYTES:
        raise ValueError("invalid_file")
    with maxminddb.open_database(str(path)) as db:
        meta = db.metadata()
        edition = meta.database_type
        allowed = EDITIONS[kind]
        if fixture:
            allowed = allowed | {"GeoIP2-City", "GeoIP2-Country"}
        if (
            edition not in allowed
            or meta.binary_format_major_version != 2
            or meta.ip_version not in (4, 6)
            or not 0 < meta.build_epoch <= time.time()
        ):
            raise ValueError("invalid_edition")
        return dict(
            edition=edition,
            build=meta.build_epoch,
            sha256=checksum(path),
            retrieved_at=utc(time.time()),
            source="MaxMind test MMDB" if fixture else "MaxMind GeoLite",
        )


class LocalProvider:
    def __init__(self, root: Path, *, fixtures: dict[str, Path] | None = None) -> None:
        self.lock = RLock()
        self.data: dict[str, Secret] = {}
        self.readers: dict[str, maxminddb.Reader] = {}
        self.cache: OrderedDict[tuple[str, str, str], tuple[float, Secret]] = OrderedDict()
        index = root / "sources.json"
        try:
            manifest = (
                mapping(json.loads(index.read_bytes()))
                if index.is_file() and index.stat().st_size < 16384
                else {}
            )
        except (ValueError, OSError):
            manifest = {}
        for kind in EDITIONS:
            entry = mapping(manifest.get(kind))
            path = fixtures.get(kind) if fixtures is not None else None
            digest = entry.get("sha256")
            configured = (
                isinstance(digest, str)
                and len(digest) == 64
                and all(char in "0123456789abcdef" for char in digest)
            )
            if fixtures is None and configured:
                path = root / f"{digest}.mmdb"
            self.data[kind] = {"status": "database_missing" if not entry else "invalid_database"}
            if path is None:
                continue
            try:
                source = metadata(path, kind, fixture=fixtures is not None)
                if fixtures is None:
                    if (
                        source["sha256"] != digest
                        or source["edition"] != entry.get("edition")
                        or source["build"] != entry.get("build")
                    ):
                        raise ValueError("manifest_mismatch")
                    source["retrieved_at"] = text(entry.get("retrieved_at"), 40)
                source["build_at"] = utc(source["build"])
                source["expires_at"] = (
                    None if fixtures is not None else utc(source["build"] + MAX_AGE)
                )
                self.data[kind] = dict(status="available", **source)
                if self.state(kind) == "available":
                    self.readers[kind] = maxminddb.open_database(str(path))
            except (OSError, ValueError, TypeError, OverflowError, maxminddb.InvalidDatabaseError):
                self.data[kind] = {"status": "invalid_database"}

    def state(self, kind: str) -> str:
        data = self.data[kind]
        if data.get("source") == "MaxMind GeoLite" and time.time() >= data["build"] + MAX_AGE:
            return "database_stale"
        return str(data["status"])

    def health(self) -> Secret:
        return {key: dict(value, status=self.state(key)) for key, value in self.data.items()}

    def close(self) -> None:
        with self.lock:
            for reader in self.readers.values():
                reader.close()
            self.readers.clear()
            self.cache.clear()

    def lookup(self, kind: str, value: str) -> Secret:
        ip = eligible(value)
        if ip is None:
            return {"status": "ineligible"}
        state = self.state(kind)
        if state != "available":
            return {"status": state}
        key = kind, self.data[kind]["sha256"], str(ip)
        with self.lock:
            now = time.monotonic()
            cached = self.cache.get(key)
            if cached and cached[0] > now:
                self.cache.move_to_end(key)
                return dict(cached[1])
            row: Secret
            try:
                raw, prefix = self.readers[kind].get_with_prefix_len(str(ip))
                if raw is None:
                    row = {"status": "no_match"}
                else:
                    subnet = ip_network(f"{ip}/{prefix}", strict=False)
                    fields = normalize(kind, mapping(raw), str(subnet))
                    covered = fields["asn"] if kind == "network" else fields["country_iso"]
                    complete = covered and (kind == "network" or fields["radius_km"] is not None)
                    row = dict(status="available" if complete else "partial", **fields)
            except (KeyError, ValueError, TypeError, OSError, maxminddb.InvalidDatabaseError):
                return {"status": "lookup_error"}
            self.cache[key] = (now + TTL, row)
            self.cache.move_to_end(key)
            if len(self.cache) > CAPACITY:
                self.cache.popitem(last=False)
            return dict(row)


@cache
def local() -> LocalProvider:
    reader = LocalProvider(Path(os.getenv("TRACEON_GEO_DIR", str(DEFAULT))))
    register(reader.close)
    return reader
