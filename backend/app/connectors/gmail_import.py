"""Import only the application credentials from a Google Web client export."""

import json
import os
import tempfile
from pathlib import Path

from .private import CALLBACK, OAuth, PrivateSettings

LIMIT = 64 * 1024


class GmailImportError(ValueError):
    """An operator-readable import failure with no secret values."""


def import_client(directory: Path, source: Path, checkout: Path) -> bool:
    """Write to the already ACL-validated local configuration directory."""
    target = directory / "connectors.json"
    data = json.loads(target.read_bytes())
    config = PrivateSettings.model_validate(data)
    if config.gmail is not None:
        return False
    source = source.absolute()
    if (
        str(source).startswith(("\\\\", "//"))
        or source.suffix.lower() != ".json"
        or any(path.is_symlink() or path.is_junction() for path in (source, *source.parents))
        or source.resolve().is_relative_to(checkout.resolve())
        or not source.is_file()
    ):
        raise GmailImportError("Use a regular JSON file outside the TRACEON checkout.")
    with source.open("rb") as stream:
        payload = stream.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise GmailImportError("Google OAuth JSON exceeds the import size limit.")
    try:
        web = json.loads(payload.decode("utf-8-sig"))["web"]
        client = OAuth(client_id=web["client_id"], client_secret=web["client_secret"])
        redirects = web["redirect_uris"]
        secret = client.client_secret.get_secret_value()
        if (
            not client.client_id.endswith(".apps.googleusercontent.com")
            or not client.client_id.isascii()
            or any(char.isspace() for char in client.client_id)
            or not 1 <= len(secret) <= 1024
            or not secret.isascii()
            or not secret.isprintable()
            or any(char.isspace() for char in secret)
            or not isinstance(redirects, list)
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise GmailImportError("Expected a downloaded Google OAuth Web application JSON.") from None
    expected = config.callback_origin + CALLBACK + "/gmail/callback"
    if expected not in redirects:
        raise GmailImportError(
            f"Google Web client JSON must list the exact redirect URI {expected}."
        )

    data["gmail"] = {"client_id": client.client_id, "client_secret": secret}
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=directory,
            prefix="gmail-import-",
            suffix=".secret",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return True
