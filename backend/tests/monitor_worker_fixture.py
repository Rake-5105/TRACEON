"""Transport-isolated entry point used only by the Linux integration test."""

import base64
import os
import time
from email import policy
from email.parser import BytesParser
from functools import lru_cache
from pathlib import Path

import httpx
from argon2 import PasswordHasher
from sqlalchemy import create_engine

from app.connectors.gmail import Gmail
from app.connectors.http import Http
from app.connectors.private import PrivateSettings, Vault
from app.connectors.store import Mailboxes
from app.monitoring import runner
from app.workers.celery_app import celery_app

LOCAL_MIME = (
    b"From: Research Fixture <fixture@example.org>\r\nSubject: Support update\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n\r\n"
    b'<p>A harmless integration sample.</p><img src="https://example.org/never-load">\r\n'
)


def provider(request):
    assert request.method == "GET"
    assert request.url.host == "gmail.googleapis.com"
    key = request.url.path.split("/")[-1]
    token = request.headers["Authorization"].removeprefix("Bearer ")
    if token in ("multi-a", "multi-b"):
        lane = token[-1]
        assert key == "fixture-shared" or key.startswith(f"fixture-{lane}-")
        paired = (lane == "a" and key == "fixture-a-second") or (
            lane == "b" and key == "fixture-shared"
        )
        if paired:
            # Both prefork children share the isolated container's temporary directory.
            Path(f"/tmp/phase08-pair-{lane}").touch()
            peer = Path("/tmp/phase08-pair-b" if lane == "a" else "/tmp/phase08-pair-a")
            deadline = time.monotonic() + 20
            while not peer.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert peer.exists(), "Second Linux worker slot did not begin fixture retrieval"
        time.sleep(0.75)
    if key == "missing":
        return httpx.Response(404)
    assert key.startswith("fixture-")
    suffix = b"alternate representation" if key.endswith("-changed") else b""
    if os.getenv("P10_FIXTURE_DATA"):
        suffix += b' <a href="https://89.160.20.112/fixture">Local lookup only</a>'
    raw = LOCAL_MIME + suffix
    if os.getenv("TRACEON_ATTACHMENT_SOCKET"):
        message = BytesParser(policy=policy.default).parsebytes(raw)
        message.add_attachment(
            b"https://example.org/static-fixture",
            maintype="text",
            subtype="plain",
            filename="fixture.txt",
        )
        message.set_boundary("traceon-phase11-fixture-boundary")
        raw = message.as_bytes()
    return httpx.Response(
        200,
        json={
            "id": key,
            "labelIds": ["INBOX", "UNREAD"],
            "internalDate": "1797696001000",
            "raw": base64.urlsafe_b64encode(raw).decode().rstrip("="),
        },
    )


@lru_cache(maxsize=1)
def service():
    engine = create_engine(os.environ["P07_FIXTURE_CONTAINER_DB"], hide_parameters=True)
    config = PrivateSettings(
        owners={"sample-owner": PasswordHasher().hash("fixture-only-password")},
        research_enabled=os.environ.get("P07_FIXTURE_RESEARCH") == "1",
    )
    if directory := os.getenv("P10_FIXTURE_DATA"):
        from app.infrastructure import store as geo_store
        from app.infrastructure.provider import LocalProvider

        root = Path(directory)
        reader = LocalProvider(
            root,
            fixtures={
                "location": root / "GeoIP2-City-Test.mmdb",
                "network": root / "GeoLite2-ASN-Test.mmdb",
            },
        )
        geo_store.local = lambda: reader
    analyse = None
    if config.research_enabled:
        from app.monitoring.research_runtime import research_analyser

        analyse = research_analyser(Path("/app"), Path(os.environ["PHASE07_RESEARCH_PYTHON"]))
    adapter = Gmail(
        "fixture-client",
        "fixture-secret",
        "http://localhost:8001",
        Http(httpx.Client(transport=httpx.MockTransport(provider))),
    )
    return Mailboxes(
        engine, config, Vault(os.environ["P07_FIXTURE_KEY"].encode()), {"gmail": adapter}, analyse
    )


__all__ = ["celery_app"]
runner.worker_service = service
