"""Synthetic application credential import. No provider calls."""

import json
from pathlib import Path

import pytest

from app.connectors.gmail_import import GmailImportError, import_client

URI = "http://localhost:8001/api/v1/mailboxes/oauth/gmail/callback"


@pytest.fixture
def files(tmp_path: Path):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    target = tmp_path / "connectors.json"
    target.write_text(json.dumps({"owners": {"owner-test": "$argon2id$fixture"}}, indent=2))
    key = tmp_path / "vault.key"
    key.write_bytes(b"untouched fixture bytes")
    source = tmp_path / "client_secret_fixture.json"
    web = {
        "client_id": "test-fixture.apps.googleusercontent.com",
        "client_secret": "synthetic-fixture",
        "redirect_uris": [URI],
        "refresh_token": "excluded-fixture",
    }
    source.write_text(json.dumps({"web": web}))
    return checkout, target, key, source, web


def test_import_preserves_local_config_and_ignores_token_fields(files):
    checkout, target, key, source, web = files
    assert import_client(target.parent, source, checkout)
    saved = json.loads(target.read_bytes())
    assert saved["gmail"] == {field: web[field] for field in ("client_id", "client_secret")}
    assert saved["owners"] == {"owner-test": "$argon2id$fixture"}
    assert key.read_bytes() == b"untouched fixture bytes"
    source.unlink()
    assert not import_client(target.parent, source, checkout)
    assert json.loads(target.read_bytes()) == saved


@pytest.mark.parametrize("mode", ["installed", "wrong_redirect", "repository", "oversize"])
def test_refuses_invalid_exports_without_mutation(files, mode):
    checkout, target, _, source, web = files
    if mode == "installed":
        source.write_text(json.dumps({"installed": web}))
    if mode == "wrong_redirect":
        source.write_text(json.dumps({"web": dict(web, redirect_uris=[URI + "/"])}))
    if mode == "repository":
        source = source.rename(checkout / source.name)
    if mode == "oversize":
        source.write_bytes(b" " * 65537)
    initial = target.read_bytes()
    with pytest.raises(GmailImportError) as error:
        import_client(target.parent, source, checkout)
    assert "synthetic-fixture" not in str(error.value)
    assert target.read_bytes() == initial
