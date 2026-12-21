"""Inbound-only feed adapters with fixed HTTPS destinations."""

import csv
import http.client
import io
import json
import re
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

from app.intelligence.indicators import Classification, Indicator, normalize

BODY_LIMIT = 8 * 1024 * 1024
ROW_LIMIT = 25000


@dataclass(frozen=True)
class Finding:
    indicator: Indicator
    classification: Classification
    score: int | None = None
    reference: str | None = None
    observed: float | None = None


class FeedError(Exception):
    def __init__(self, code: str, retry: int = 0):
        super().__init__(code)
        self.code, self.retry = code, retry


class Feed(Protocol):
    name: str
    minimum_interval: int

    def fetch(self, key: str, now: float) -> list[Finding]: ...


def download(host: str, path: str, headers: dict[str, str]) -> str:
    """No proxy, cookies, redirects, decompression or request logging."""
    connection = http.client.HTTPSConnection(host, timeout=5, context=ssl.create_default_context())
    deadline = time.monotonic() + 15
    try:
        connection.request("GET", path, headers={"Accept-Encoding": "identity", **headers})
        response = connection.getresponse()
        if response.status in (401, 403):
            raise FeedError("authentication_failed")
        if response.status == 429:
            retry = response.getheader("Retry-After", "")
            raise FeedError("rate_limited", int(retry) if re.fullmatch(r"[0-9]{1,8}", retry) else 0)
        if response.status != 200:
            raise FeedError("provider_unavailable")
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise FeedError("invalid_response")
        output = bytearray()
        while chunk := response.read1(65536):
            output.extend(chunk)
            if len(output) > BODY_LIMIT:
                raise FeedError("response_limit")
            if time.monotonic() > deadline:
                raise FeedError("timeout")
        return output.decode("utf-8-sig", errors="strict")
    except TimeoutError:
        raise FeedError("timeout") from None
    except (OSError, http.client.HTTPException):
        raise FeedError("provider_unavailable") from None
    except UnicodeError:
        raise FeedError("invalid_response") from None
    finally:
        connection.close()


def timestamp(value: object, now: float, *, naive: bool = False) -> float:
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("invalid_time")
    date = datetime.fromisoformat(value)
    if date.tzinfo is None:
        if not naive:
            raise ValueError("invalid_time")
        date = date.replace(tzinfo=UTC)
    result = date.timestamp()
    if not 0 < result <= now + 300:
        raise ValueError("invalid_time")
    return result


def credential(value: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{8,128}", value):
        raise FeedError("credential_unavailable")
    return value


class URLhaus:
    name = "urlhaus"
    minimum_interval = 300

    def fetch(self, key: str, now: float) -> list[Finding]:
        body = download(
            "urlhaus-api.abuse.ch",
            f"/v2/files/exports/{credential(key)}/recent.csv",
            {"Accept": "text/csv"},
        )
        output: list[Finding] = []
        try:
            for row in csv.reader(io.StringIO(body, newline=""), strict=True):
                if not row or row[0].startswith("#"):
                    continue
                if not 8 <= len(row) <= 9 or not re.fullmatch(r"[0-9]{1,20}", row[0]):
                    raise ValueError
                report, added, value, status = row[:4]
                if status not in {"online", "offline", "unknown"}:
                    raise ValueError
                observed = timestamp(added, now, naive=True)
                try:
                    indicator = normalize("url", value)
                except ValueError:
                    continue
                classification: Classification = "malicious" if status == "online" else "suspicious"
                output.append(
                    Finding(
                        indicator,
                        classification,
                        reference=report,
                        observed=observed,
                    )
                )
                if len(output) > ROW_LIMIT:
                    raise FeedError("response_limit")
        except (ValueError, csv.Error, OverflowError):
            raise FeedError("invalid_response") from None
        if not output:
            raise FeedError("invalid_response")
        return output


class AbuseIPDB:
    name = "abuseipdb"
    minimum_interval = 21600  # Four scheduled requests per day on the free-tier quota.

    def fetch(self, key: str, now: float) -> list[Finding]:
        body = download(
            "api.abuseipdb.com",
            "/api/v2/blacklist?limit=1000",
            {"Accept": "application/json", "Key": credential(key)},
        )
        try:
            data = json.loads(body)
            if not isinstance(data, dict) or not isinstance(data.get("meta"), dict):
                raise ValueError
            generated = timestamp(data["meta"].get("generatedAt"), now)
            if generated < now - 7200:
                raise FeedError("stale_response")
            rows = data.get("data")
            if not isinstance(rows, list) or len(rows) > 1000:
                raise ValueError
            output: list[Finding] = []
            for row in rows:
                if not isinstance(row, dict) or not isinstance(row.get("ipAddress"), str):
                    raise ValueError
                score = row.get("abuseConfidenceScore")
                if type(score) is not int or not 0 <= score <= 100:
                    raise ValueError
                reported = row.get("lastReportedAt")
                observed = timestamp(reported, now) if reported is not None else None
                try:
                    indicator = normalize("ip", row["ipAddress"])
                except ValueError:
                    continue
                classification: Classification = (
                    "malicious" if score == 100 else "suspicious" if score else "unknown"
                )
                output.append(Finding(indicator, classification, score, observed=observed))
            return output
        except (ValueError, RecursionError, OverflowError):
            raise FeedError("invalid_response") from None


FEEDS: dict[str, Feed] = {feed.name: feed for feed in (URLhaus(), AbuseIPDB())}
