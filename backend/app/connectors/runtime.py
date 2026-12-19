import logging
from pathlib import Path

from fastapi import FastAPI

from .analysis import local_analyser
from .private import read_private
from .store import Mailboxes


def quiet_provider_logs() -> None:
    for dependency in ("httpx", "httpcore", "msal", "google", "oauthlib", "urllib3"):
        logging.getLogger(dependency).setLevel(logging.CRITICAL + 1)


def configure_mailboxes(app: FastAPI, private_dir: str) -> None:
    quiet_provider_logs()
    project = Path(__file__).resolve().parents[3]
    try:
        config, vault, adapters = read_private(Path(private_dir), project)
        app.state.mailboxes = Mailboxes(
            app.state.database_engine,
            config,
            vault,
            adapters,
            local_analyser(project) if config.research_enabled else None,
        )
    except (OSError, ValueError, ImportError, TypeError):
        logging.getLogger(__name__).warning("local_connector_configuration_unavailable")
