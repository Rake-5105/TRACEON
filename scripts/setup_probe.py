"""Local setup checks. Never print configuration values on failure."""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from dotenv import dotenv_values  # noqa: E402


class SetupError(ValueError):
    """An operator-readable error with no credentials."""


def config():
    settings = dotenv_values(Path(__file__).resolve().parents[1] / ".env", interpolate=False)
    names = [
        "APP_ENV",
        "APP_VERSION",
        "API_PORT",
        "FRONTEND_PORT",
        "POSTGRES_PORT",
        "REDIS_PORT",
        "POSTGRES_DB",
        "POSTGRES_BOOTSTRAP_USER",
        "POSTGRES_BOOTSTRAP_PASSWORD",
        "APP_DB_USER",
        "APP_DB_PASSWORD",
        "REDIS_PASSWORD",
        "DEV_API_TOKEN",
        "DATABASE_URL",
        "REDIS_URL",
        "CELERY_BROKER_URL",
        "CELERY_RESULT_BACKEND",
    ]
    missing = [name for name in names if not settings.get(name)]
    if missing:
        raise SetupError("Missing .env keys: " + ", ".join(missing))
    conflicts = [
        name for name in names if name in os.environ and os.environ[name] != settings[name]
    ]
    if conflicts:
        raise SetupError("Process overrides differ from .env: " + ", ".join(conflicts))
    if settings["APP_ENV"] != "development" or len(settings["DEV_API_TOKEN"]) < 32:
        raise SetupError("Expected development config and a strong DEV_API_TOKEN.")
    if any(
        re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,62}", settings[key]) is None
        for key in ("POSTGRES_DB", "APP_DB_USER", "POSTGRES_BOOTSTRAP_USER")
    ):
        raise SetupError("Use a simple PostgreSQL role and database identifier.")
    if settings["APP_DB_USER"] == settings["POSTGRES_BOOTSTRAP_USER"]:
        raise SetupError("Use distinguishable application and bootstrap roles.")
    ports = {}
    for key in ("API_PORT", "FRONTEND_PORT", "POSTGRES_PORT", "REDIS_PORT"):
        if (
            not re.fullmatch(r"[0-9]{4,5}", settings[key])
            or not 1024 <= int(settings[key]) <= 65535
        ):
            raise SetupError(f"Invalid port for {key}.")
        ports[key] = int(settings[key])
    for key, scheme, port, user, password, database in (
        (
            "DATABASE_URL",
            "postgresql+psycopg",
            ports["POSTGRES_PORT"],
            settings["APP_DB_USER"],
            settings["APP_DB_PASSWORD"],
            settings["POSTGRES_DB"],
        ),
        ("REDIS_URL", "redis", ports["REDIS_PORT"], "", settings["REDIS_PASSWORD"], "1"),
        ("CELERY_BROKER_URL", "redis", ports["REDIS_PORT"], "", settings["REDIS_PASSWORD"], "0"),
        (
            "CELERY_RESULT_BACKEND",
            "redis",
            ports["REDIS_PORT"],
            "",
            settings["REDIS_PASSWORD"],
            "1",
        ),
    ):
        try:
            url = urlsplit(settings[key])
            if (
                url.scheme != scheme
                or url.hostname not in ("localhost", "127.0.0.1")
                or url.port != port
                or url.path != f"/{database}"
                or url.query
                or url.fragment
                or unquote(url.username or "") != user
                or unquote(url.password or "") != password
            ):
                raise RuntimeError
        except (RuntimeError, ValueError):
            raise SetupError(
                f"{key} does not match the local .env role, database or port."
            ) from None
    return settings, ports


def private_config(path, api, browser):
    from app.connectors.private import PrivateSettings
    from cryptography.fernet import Fernet

    try:
        value = PrivateSettings.model_validate_json((path / "connectors.json").read_bytes())
        Fernet((path / "vault.key").read_bytes())
    except Exception:
        raise SetupError("Protected connector settings or vault key are invalid.") from None
    if (
        value.origin != f"http://localhost:{browser}"
        or value.callback_origin != f"http://localhost:{api}"
    ):
        raise SetupError(
            "Requested ports differ from the protected OAuth origins. "
            "Existing origins were preserved."
        )
    return {
        "gmail": value.gmail is not None,
        "outlook": value.graph is not None,
        "imap": bool(value.imap),
        "research": value.research_enabled,
    }


def database(settings):
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from sqlalchemy import create_engine, inspect, text

    directory = Path(__file__).resolve().parents[1] / "backend"
    alembic = Config(str(directory / "alembic.ini"))
    alembic.set_main_option("script_location", str(directory / "alembic"))
    script = ScriptDirectory.from_config(alembic)
    head = script.get_current_head()
    engine = create_engine(
        settings["DATABASE_URL"], connect_args={"connect_timeout": 4}, hide_parameters=True
    )
    try:
        with engine.connect() as conn:
            values = conn.execute(
                text(
                    "select current_database(), current_user, rolsuper "
                    "from pg_roles where rolname=current_user"
                )
            ).one()
            if values != (settings["POSTGRES_DB"], settings["APP_DB_USER"], False):
                raise SetupError("Database role or database name is outside the setup contract.")
            tables = inspect(conn).get_table_names()
            revisions = (
                conn.execute(text("select version_num from alembic_version")).scalars().all()
                if "alembic_version" in tables
                else []
            )
            current = revisions[0] if len(revisions) == 1 else None
            if len(revisions) > 1 or (tables and current is None):
                raise SetupError("The target schema has unexpected objects or Alembic history.")
            if current and not any(rev.revision == current for rev in script.walk_revisions()):
                raise SetupError(
                    "The database revision is outside this checkout's migration history."
                )
            return {"head": head, "current": current}
    finally:
        engine.dispose()


def health(settings, port, host):
    import httpx

    response = httpx.get(
        f"http://{host}:{port}/api/v1/health/ready",
        headers={"Authorization": "Bearer " + settings["DEV_API_TOKEN"]},
        timeout=3,
        trust_env=False,
    )
    return {"ready": response.status_code == 200 and response.json().get("status") == "ready"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action", choices=("config", "private", "import-gmail", "database", "health", "geo", "up")
    )
    parser.add_argument("--project")
    parser.add_argument(
        "--service",
        choices=(
            "postgres",
            "redis",
            "api",
            "frontend",
            "worker",
            "monitoring-worker",
            "attachment-scanner",
        ),
    )
    parser.add_argument("--research", action="store_true")
    parser.add_argument("--geo", action="store_true")
    parser.add_argument("--attachments", action="store_true")
    parser.add_argument("--dir", type=Path)
    parser.add_argument("--oauth-json", type=Path)
    parser.add_argument("--api", type=int, default=8001)
    parser.add_argument("--browser", type=int, default=5174)
    parser.add_argument("--frontend", action="store_true")
    args = parser.parse_args()
    if args.action == "private":
        return private_config(args.dir, args.api, args.browser)
    if args.action == "import-gmail":
        from app.connectors.gmail_import import GmailImportError, import_client

        private_config(args.dir, args.api, args.browser)
        try:
            changed = import_client(args.dir, args.oauth_json, Path(__file__).resolve().parents[1])
        except GmailImportError as exc:
            raise SetupError(str(exc)) from None
        return {"imported": changed}
    if args.action == "geo":
        from app.infrastructure.provider import LocalProvider

        provider = LocalProvider(args.dir)
        try:
            return {key: value["status"] for key, value in provider.health().items()}
        finally:
            provider.close()
    settings, ports = config()
    if args.action == "database":
        return database(settings)
    if args.action == "health":
        return health(
            settings,
            args.browser if args.frontend else args.api,
            "localhost" if args.frontend else "127.0.0.1",
        )
    if args.action == "up":
        if not args.project or re.fullmatch(r"[a-z0-9][a-z0-9_-]+", args.project) is None:
            raise SetupError("Invalid Compose project name.")
        compose = ["docker", "compose", "-p", args.project, "-f", "compose.yaml"]
        if args.service in ("monitoring-worker", "attachment-scanner"):
            compose += ["-f", "compose.phase07.yaml"]
            for enabled, name in (
                (args.research, "compose.phase07-research.yaml"),
                (args.geo, "compose.phase10.yaml"),
                (args.attachments, "compose.phase11.yaml"),
            ):
                if enabled:
                    compose.extend(("-f", name))
        redis = "redis://:" + quote(settings["REDIS_PASSWORD"], safe="") + "@redis:6379/"
        database_url = (
            "postgresql+psycopg://"
            + settings["APP_DB_USER"]
            + ":"
            + quote(settings["APP_DB_PASSWORD"], safe="")
            + "@postgres:5432/"
            + settings["POSTGRES_DB"]
        )
        environment = dict(
            os.environ,
            TRACEON_INTERNAL_DATABASE_URL=database_url,
            TRACEON_INTERNAL_REDIS_URL=redis + "1",
            TRACEON_INTERNAL_BROKER_URL=redis + "0",
        )
        child = subprocess.run(
            [
                *compose,
                "up",
                "-d",
                "--no-deps",
                "--no-recreate",
                "--wait",
                "--wait-timeout",
                "80",
                args.service,
            ],
            env=environment,
            capture_output=True,
            timeout=720,
        )
        if child.returncode:
            raise SetupError(
                f"Compose could not start {args.service}. Check local service health and ports."
            )
        return {"started": args.service}
    return ports


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except SetupError as exc:
        print(json.dumps({"error": str(exc)}))
    except Exception:
        print(json.dumps({"error": "Local prerequisite or connection check failed."}))
