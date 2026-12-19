"""Transport-isolated entry point used only by the Linux integration test."""

import base64
import os
from functools import lru_cache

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
    if key == "missing":
        return httpx.Response(404)
    assert key.startswith("fixture-")
    suffix = b"alternate representation" if key.endswith("-changed") else b""
    return httpx.Response(
        200,
        json={
            "id": key,
            "labelIds": ["INBOX", "UNREAD"],
            "internalDate": "1797696001000",
            "raw": base64.urlsafe_b64encode(LOCAL_MIME + suffix).decode().rstrip("="),
        },
    )


@lru_cache(maxsize=1)
def service():
    engine = create_engine(os.environ["P07_FIXTURE_CONTAINER_DB"], hide_parameters=True)
    config = PrivateSettings(
        owners={"sample-owner": PasswordHasher().hash("fixture-only-password")},
        research_enabled=os.environ.get("P07_FIXTURE_RESEARCH") == "1",
    )
    analyse = None
    if config.research_enabled:
        from pathlib import Path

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
