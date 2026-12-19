import json
import time
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from .contract import Unavailable, valid_token


def bounded_body(response: httpx.Response, cap: int, deadline: float) -> bytes:
    length = response.headers.get("content-length")
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise Unavailable("unsupported_provider_encoding")
    if length and (not length.isdecimal() or len(length) > 12 or int(length) > cap):
        raise Unavailable("message_too_large", 413)
    if response.is_stream_consumed:
        if len(response.content) > cap:
            raise Unavailable("message_too_large", 413)
        return response.content
    data = bytearray()
    for block in response.iter_raw(chunk_size=16384):
        if time.monotonic() > deadline:
            raise Unavailable("provider_unavailable", 503)
        if len(data) + len(block) > cap:
            raise Unavailable("message_too_large", 413)
        data.extend(block)
    return bytes(data)


def retry_after(value: str) -> int:
    try:
        if value.isdecimal() and len(value) < 10:
            return max(int(value), 1)
        return max(1, int((parsedate_to_datetime(value) - datetime.now(UTC)).total_seconds()))
    except (ValueError, TypeError, OverflowError, IndexError):
        return 30


class Http:
    def __init__(self, client: httpx.Client | None = None):
        self.client = client

    def get(
        self,
        url: str,
        token: str | None = None,
        *,
        cap: int = 131072,
        params: dict[str, str] | None = None,
        prefer: str | None = None,
        cursor_request: bool = False,
    ) -> bytes:
        headers = {"Accept-Encoding": "identity"}
        if token is not None:
            headers["Authorization"] = "Bearer " + valid_token(token)
        if prefer:
            headers["Prefer"] = prefer
        try:
            if self.client is not None:
                return self._get(self.client, url, headers, params, cap, cursor_request)
            with httpx.Client(timeout=httpx.Timeout(8, connect=4), trust_env=False) as client:
                return self._get(client, url, headers, params, cap, cursor_request)
        except httpx.HTTPError:
            raise Unavailable("provider_unavailable", 503) from None

    @staticmethod
    def _get(
        client: httpx.Client,
        url: str,
        headers: dict[str, str],
        params: dict[str, str] | None,
        cap: int,
        cursor_request: bool,
    ) -> bytes:
        deadline = time.monotonic() + 20
        with client.stream(
            "GET", url, headers=headers, params=params, follow_redirects=False
        ) as response:
            if response.status_code == 429 or (
                response.status_code == 503 and "retry-after" in response.headers
            ):
                raise Unavailable(
                    "provider_throttled", 429, retry_after(response.headers.get("retry-after", ""))
                )
            if response.status_code == 401:
                raise Unavailable("reauthorization_required", 409)
            if response.status_code == 403:
                raise Unavailable("provider_permission_denied", 403)
            if response.status_code == 410 and cursor_request:
                raise Unavailable("cursor_expired", 409)
            if response.status_code == 404:
                raise Unavailable("message_unavailable", 404)
            if response.status_code != 200:
                raise Unavailable("provider_unavailable")
            return bounded_body(response, cap, deadline)

    def json(self, url: str, token: str | None = None, **kwargs: Any) -> dict[str, Any]:
        try:
            data = json.loads(self.get(url, token, **kwargs))
        except (ValueError, RecursionError):
            raise Unavailable("invalid_provider_response") from None
        if not isinstance(data, dict):
            raise Unavailable("invalid_provider_response")
        return data
