"""Local operator commands. Password input goes directly to the terminal."""

import argparse
import getpass
import json
import re
import sys
from pathlib import Path

from argon2 import PasswordHasher
from cryptography.fernet import Fernet


def init(
    path: Path, owner: str, origin: str = "http://localhost:5174",
    callback_origin: str = "http://localhost:8001",
) -> None:
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError("Use a local interactive terminal")
    if re.fullmatch(r"[a-z][a-z0-9_-]{2,63}", owner) is None:
        raise ValueError("Use a local owner name with 3–64 lowercase letters, digits, _ or -")
    target = path / "connectors.json"
    key = path / "vault.key"
    if target.exists():
        raise ValueError("A local configuration already exists")
    password = getpass.getpass("New local owner password (at least 14 characters): ")
    confirm = getpass.getpass("Confirm password: ")
    if not 14 <= len(password) <= 128 or password != confirm:
        raise ValueError("Passwords do not match the required length and confirmation")
    if not key.exists():
        with key.open("xb") as handle:
            handle.write(Fernet.generate_key())
    with target.open("x", encoding="utf8") as handle:
        json.dump(
            dict(
                origin=origin,
                callback_origin=callback_origin,
                owners={owner: PasswordHasher().hash(password)},
                gmail=None,
                graph=None,
                imap={},
                research_enabled=False,
            ),
            handle,
            indent=2,
        )
    print("Local owner configured. Providers are disabled until configured privately.")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--private-dir", type=Path, required=True)
    parser.add_argument("--owner", default="local-owner")
    parser.add_argument("--origin", default="http://localhost:5174")
    parser.add_argument("--callback-origin", default="http://localhost:8001")
    args = parser.parse_args()
    try:
        init(args.private_dir, args.owner, args.origin, args.callback_origin)
    except OSError:
        raise SystemExit("Could not write private configuration.") from None
    except ValueError as exc:
        raise SystemExit(str(exc)) from None


if __name__ == "__main__":
    main()
