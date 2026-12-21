"""Optional authenticated provider hints with independent cursor reconciliation."""

import base64
import hmac
import json
import logging
import re
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Any

import httpx
import requests
from google.auth.transport.requests import Request
from google.oauth2 import service_account
from sqlalchemy import Connection, delete, insert, select, text, update
from sqlalchemy.exc import SQLAlchemyError

from app.connectors.contract import Secret, Unavailable, iso, valid_token
from app.connectors.gmail import Gmail
from app.connectors.graph import Graph, graph_id
from app.connectors.http import bounded_body, retry_after
from app.connectors.private import digest, plainfile
from app.connectors.schema import connections
from app.connectors.store import Mailboxes
from app.monitoring.discovery import GMAIL_USER, history_id, provider_list
from app.monitoring.schema import hints, monitors, subscriptions
from app.monitoring.service import TRANSPORT, Monitoring, monitor_row, running, work_scope

logger = logging.getLogger(__name__)
PUBSUB = "https://pubsub.googleapis.com/v1"
GRAPH_SUBS = "https://graph.microsoft.com/v1.0/subscriptions"
GRAPH_RESOURCE = "me/mailFolders('inbox')/messages"


def request_json(method: str, url: str, token: str, fields: Secret | None = None) -> Secret:
    try:
        with (
            httpx.Client(timeout=httpx.Timeout(9, connect=4), trust_env=False) as client,
            client.stream(
                method,
                url,
                json=fields,
                follow_redirects=False,
                headers={
                    "Authorization": "Bearer " + valid_token(token),
                    "Accept-Encoding": "identity",
                },
            ) as response,
        ):
            if response.status_code == 429 or (
                response.status_code == 503 and "Retry-After" in response.headers
            ):
                raise Unavailable(
                    "notifications_throttled",
                    429,
                    retry_after(response.headers.get("Retry-After", "")),
                )
            if response.status_code in (404, 410):
                raise Unavailable("subscription_expired", 409)
            if response.status_code not in (200, 201, 202, 204):
                raise Unavailable("notifications_unavailable", 503)
            data = bounded_body(response, 65536, time.monotonic() + 12)
        value = json.loads(data) if data else {}
    except (httpx.HTTPError, ValueError, RecursionError):
        raise Unavailable("notifications_unavailable", 503) from None
    if not isinstance(value, dict):
        raise Unavailable("invalid_provider_response")
    return value


def record_hint(
    svc: Mailboxes,
    conn: Connection,
    cid: str,
    generation: int,
    event_id: str,
    payload: Secret,
) -> None:
    row = running(conn, cid, generation)
    key = digest(event_id)
    outcome = conn.execute(
        svc.insert_unique(conn, hints)
        .values(
            connection=cid,
            generation=generation,
            event_key=key,
            observed_at=time.time(),
            payload=svc.vault.seal("monitor_hint", f"{cid}:{generation}:{key}", payload),
        )
        .on_conflict_do_nothing(index_elements=["connection", "generation", "event_key"])
    )
    if outcome.rowcount and row["state"] not in {"throttled", "reconnecting"}:
        conn.execute(
            update(monitors)
            .where(monitors.c.connection == cid)
            .values(
                next_sync=min(row["next_sync"], time.time()),
            )
        )


def subscription(conn: Connection, cid: str) -> Any:
    return (
        conn.execute(select(subscriptions).where(subscriptions.c.connection == cid))
        .mappings()
        .first()
    )


def save_subscription(
    svc: Mailboxes,
    conn: Connection,
    cid: str,
    generation: int,
    provider: str,
    expiry: float,
    renewal: float,
    data: Secret,
) -> None:
    values = dict(
        generation=generation,
        provider=provider,
        expiry=expiry,
        renewal=renewal,
        key=digest(data["id"]) if data.get("id") else None,
        payload=svc.vault.seal("monitor_subscription", f"{cid}:{generation}", data),
    )
    conn.execute(delete(subscriptions).where(subscriptions.c.connection == cid))
    conn.execute(insert(subscriptions).values(connection=cid, **values))


class PubSub:
    def __init__(self, path: Path):
        info = json.loads(path.read_bytes())
        if (
            not isinstance(info, dict)
            or info.get("type") != "service_account"
            or info.get("token_uri") != "https://oauth2.googleapis.com/token"
        ):
            raise ValueError("Expected local Google service account credentials")
        self.credential = service_account.Credentials.from_service_account_info(  # type: ignore[no-untyped-call]
            info,
            scopes=["https://www.googleapis.com/auth/pubsub"],
        )

    def token(self) -> str:
        if not self.credential.valid:
            with requests.Session() as network:
                network.trust_env = False

                class BoundedRequest(Request):
                    def __call__(self, *args: Any, **kwargs: Any) -> Any:
                        kwargs.update(timeout=8, allow_redirects=False)
                        return super().__call__(*args, **kwargs)  # type: ignore[no-untyped-call]

                self.credential.refresh(BoundedRequest(session=network))
        return valid_token(self.credential.token)


def gmail_enroll(
    svc: Mailboxes,
    cid: str,
    generation: int,
    adapter: Gmail,
    token: str,
) -> str:
    config = svc.config.gmail_notifications
    if config is None:
        raise Unavailable("notifications_unavailable", 503)
    now = time.time()
    with svc.db.begin() as conn:
        work_scope(conn, cid, generation)
        running(conn, cid, generation)
        stored = subscription(conn, cid)
        if stored is None or stored["generation"] != generation or stored["renewal"] <= now:
            profile = adapter.http.json(
                f"{GMAIL_USER}/profile",
                token,
                params={"fields": "emailAddress"},
            )
            email = profile.get("emailAddress")
            if not isinstance(email, str) or not 1 <= len(email) <= 254 or "@" not in email:
                raise Unavailable("invalid_provider_response")
            response = request_json(
                "POST",
                f"{GMAIL_USER}/watch",
                token,
                {
                    "topicName": config.topic,
                    "labelIds": ["INBOX"],
                    "labelFilterBehavior": "include",
                },
            )
            expiry = str(response.get("expiration", ""))
            if not re.fullmatch(r"[0-9]{1,15}", expiry) or float(expiry) / 1000 <= now:
                raise Unavailable("invalid_provider_response")
            expires_at = float(expiry) / 1000
            save_subscription(
                svc,
                conn,
                cid,
                generation,
                "gmail",
                expires_at,
                min(now + 86400, expires_at - 600),
                {"email": digest(email.casefold())},
            )
            record_hint(
                svc,
                conn,
                cid,
                generation,
                "watch:" + expiry,
                {"history": history_id(response.get("historyId"))},
            )
            expected = digest(email.casefold())
        else:
            expected = svc.vault.open(
                "monitor_subscription",
                f"{cid}:{generation}",
                stored["payload"],
            )["email"]
    return str(expected)


def gmail_pull(
    svc: Mailboxes,
    recipients: dict[str, list[tuple[str, int]]],
    pubsub: PubSub,
) -> None:
    config = svc.config.gmail_notifications
    if config is None or not recipients:
        return
    url = f"{PUBSUB}/{config.subscription}"
    access = pubsub.token()
    data = request_json("POST", url + ":pull", access, {"maxMessages": 10})
    acknowledgements = []
    for item in provider_list(data.get("receivedMessages", []), 10):
        message, ack = item.get("message"), item.get("ackId")
        if not isinstance(message, dict) or not isinstance(ack, str) or not 1 <= len(ack) <= 4096:
            continue
        try:
            raw, key = message.get("data"), message.get("messageId")
            if not isinstance(raw, str) or len(raw) > 4096 or not isinstance(key, str):
                continue
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", key):
                continue
            hint = json.loads(base64.b64decode(raw, validate=True))
            email = hint.get("emailAddress") if isinstance(hint, dict) else None
            if not isinstance(email, str):
                continue
            observed = history_id(str(hint.get("historyId")))
        except (Unavailable, TypeError, ValueError, RecursionError):
            continue
        committed = False
        for cid, generation in recipients.get(digest(email.casefold()), ()):
            try:
                with svc.db.begin() as conn:
                    work_scope(conn, cid, generation)
                    record_hint(svc, conn, cid, generation, f"pubsub:{key}", {"history": observed})
                committed = True
            except Unavailable:
                continue
        if committed:
            acknowledgements.append(ack)
    for account in recipients.values():
        for cid, generation in account:
            with svc.db.begin() as conn:
                conn.execute(
                    update(monitors)
                    .where(
                        monitors.c.connection == cid,
                        monitors.c.generation == generation,
                        monitors.c.enabled,
                    )
                    .values(transport="gmail_pubsub")
                )
    if acknowledgements:
        request_json("POST", url + ":acknowledge", access, {"ackIds": acknowledgements})


def gmail_notifications(
    svc: Mailboxes,
    cid: str,
    generation: int,
    adapter: Gmail,
    token: str,
    pubsub: PubSub,
) -> None:
    mailbox = gmail_enroll(svc, cid, generation, adapter, token)
    gmail_pull(svc, {mailbox: [(cid, generation)]}, pubsub)


def graph_subscription(svc: Mailboxes, cid: str, generation: int, token: str) -> None:
    config = svc.config.graph_notifications
    if config is None:
        return
    now = time.time()
    with svc.db.begin() as conn:
        work_scope(conn, cid, generation)
        running(conn, cid, generation)
        stored = subscription(conn, cid)
        previous = None
        if stored and stored["generation"] == generation:
            previous = svc.vault.open(
                "monitor_subscription",
                f"{cid}:{generation}",
                stored["payload"],
            )
            if stored["renewal"] > now:
                return
        expires = (datetime.now(UTC) + timedelta(days=2)).isoformat()
        if previous:
            try:
                result = request_json(
                    "PATCH",
                    f"{GRAPH_SUBS}/{graph_id(previous['id'])}",
                    token,
                    {"expirationDateTime": expires},
                )
                selected = previous
            except Unavailable as error:
                if error.code != "subscription_expired":
                    raise
                previous = None
        if not previous:
            state = secrets.token_urlsafe(32)
            result = request_json(
                "POST",
                GRAPH_SUBS,
                token,
                {
                    "changeType": "created",
                    "notificationUrl": config.url,
                    "lifecycleNotificationUrl": config.url,
                    "resource": GRAPH_RESOURCE,
                    "expirationDateTime": expires,
                    "clientState": state,
                },
            )
            selected = {"id": graph_id(result.get("id")), "client_state": state}
        pu = iso(result.get("expirationDateTime"))
        expiry = datetime.fromisoformat(pu).timestamp() if pu else 0
        if expiry <= now:
            raise Unavailable("invalid_provider_response")
        save_subscription(
            svc, conn, cid, generation, "graph", expiry, min(now + 86400, expiry - 600), selected
        )
        conn.execute(
            update(monitors).where(monitors.c.connection == cid).values(transport="graph_webhook")
        )


def graph_deliver(svc: Mailboxes, batch: Secret) -> None:
    entries = provider_list(batch.get("value"), 50)
    with svc.db.begin() as conn:
        for entry in entries:
            sub_id = graph_id(entry.get("subscriptionId"))
            state, tenant, resource = (
                entry.get(k) for k in ("clientState", "tenantId", "resource")
            )
            if not isinstance(state, str) or not isinstance(tenant, str) or len(state) > 128:
                raise Unavailable("notification_denied", 403)
            stored = (
                conn.execute(
                    select(subscriptions).where(
                        subscriptions.c.key == digest(sub_id),
                        subscriptions.c.provider == "graph",
                        subscriptions.c.expiry > time.time(),
                    )
                )
                .mappings()
                .first()
            )
            if stored is None:
                raise Unavailable("notification_denied", 403)
            cid, generation = stored["connection"], stored["generation"]
            mailbox = work_scope(conn, cid, generation)
            saved = svc.vault.open("monitor_subscription", f"{cid}:{generation}", stored["payload"])
            if (
                mailbox["provider"] != "graph"
                or mailbox["tenant"] != digest(tenant.casefold())
                or not hmac.compare_digest(state.encode(), saved["client_state"].encode())
            ):
                raise Unavailable("notification_denied", 403)
            lifecycle = entry.get("lifecycleEvent")
            if lifecycle in {"missed", "subscriptionRemoved", "reauthorizationRequired"}:
                record_hint(
                    svc,
                    conn,
                    cid,
                    generation,
                    f"{sub_id}:{lifecycle}",
                    {
                        "lifecycle": lifecycle,
                    },
                )
                conn.execute(
                    update(subscriptions).where(subscriptions.c.connection == cid).values(renewal=0)
                )
                continue
            if not isinstance(resource, str) or len(resource) > 2048:
                raise Unavailable("notification_denied", 403)
            match = re.fullmatch(
                r"users/([0-9a-f-]{36})/(?:mailfolders/[^/]{1,1024}/)?messages/[^/]{1,1024}",
                resource.casefold(),
            )
            if (
                match is None
                or mailbox["account"] != digest(match[1])
                or (entry.get("changeType") != "created")
            ):
                raise Unavailable("notification_denied", 403)
            key = entry.get("id")
            if not isinstance(key, str) or not 1 <= len(key) <= 128:
                key = digest(resource)
            record_hint(svc, conn, cid, generation, f"{sub_id}:{key}", {"change": "created"})


def capture_cleanup(svc: Mailboxes, conn: Connection, row: Any) -> tuple[str, str, str] | None:
    stored = subscription(conn, row["id"])
    if stored is None or not row["secret"] or stored["generation"] != row["generation"]:
        return None
    try:
        token = svc.vault.open(
            "connection",
            svc.binding(row["owner"], row["id"], row["generation"]),
            row["secret"],
        )["access"]
        state = svc.vault.open(
            "monitor_subscription",
            f"{row['id']}:{row['generation']}",
            stored["payload"],
        )
        if stored["provider"] == "gmail":
            shared = conn.execute(
                select(connections.c.id)
                .where(
                    connections.c.provider == "gmail",
                    connections.c.account == row["account"],
                    connections.c.tenant == row["tenant"],
                    connections.c.id != row["id"],
                    connections.c.status == "connected",
                )
                .limit(1)
            ).scalar_one_or_none()
            if shared is not None:
                return None
            return "POST", f"{GMAIL_USER}/stop", token
        return "DELETE", f"{GRAPH_SUBS}/{graph_id(state['id'])}", token
    except (Unavailable, KeyError):
        return None


def watch_notifications(monitor: Monitoring, stop: Event, directory: Path) -> None:
    svc = monitor.svc
    pubsub = None
    pause = max(5, monitor.polling)
    config = svc.config.gmail_notifications
    if config is not None:
        try:
            pubsub = PubSub(plainfile(directory, config.service_account_file))
        except (OSError, ValueError):
            logger.warning("monitor_pubsub_configuration_unavailable")
    if pubsub is None and svc.config.graph_notifications is None:
        return
    retry: dict[str, float] = {}

    def renew(row: Any) -> tuple[str, str, int] | None:
        cid, generation = row["connection"], row["generation"]

        def guard(conn: Connection, mailbox: Any) -> None:
            svc.check(mailbox, generation)
            active = monitor_row(conn, cid)
            if not active or not active["enabled"] or active["generation"] != generation:
                raise Unavailable("monitor_inactive", 409)

        try:
            adapter, secret, _ = svc.credentials(row["owner"], cid, guard)
            with svc.db.connect() as gate:
                key = 2**62 + int(cid[:15], 16)
                got: bool = gate.execute(
                    text("SELECT pg_try_advisory_lock(:key)"),
                    {"key": key},
                ).scalar_one()
                gate.commit()
                if not got:
                    return None
                try:
                    if isinstance(adapter, Gmail) and pubsub is not None:
                        name = gmail_enroll(svc, cid, generation, adapter, secret["access"])
                        return name, cid, generation
                    if isinstance(adapter, Graph) and svc.config.graph_notifications is not None:
                        graph_subscription(svc, cid, generation, secret["access"])
                finally:
                    gate.execute(text("SELECT pg_advisory_unlock(:key)"), {"key": key})
                    gate.commit()
        except Exception as error:
            backoff = error.retry if isinstance(error, Unavailable) and error.retry else pause
            retry[cid] = time.time() + max(backoff, pause)
            logger.warning("monitor_notification_transport_retry")
            with suppress(SQLAlchemyError), svc.db.begin() as conn:
                conn.execute(
                    update(monitors)
                    .where(
                        monitors.c.connection == cid,
                        monitors.c.generation == generation,
                    )
                    .values(transport=TRANSPORT[row["provider"]])
                )
        return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        while not stop.is_set():
            try:
                with svc.db.connect() as conn:
                    rows = (
                        conn.execute(
                            select(
                                monitors.c.connection,
                                monitors.c.generation,
                                connections.c.owner,
                                connections.c.provider,
                            )
                            .join(connections, connections.c.id == monitors.c.connection)
                            .where(
                                monitors.c.enabled,
                                monitors.c.baseline.is_not(None),
                                connections.c.status == "connected",
                                connections.c.generation == monitors.c.generation,
                            )
                            .limit(svc.config.max_active_monitors)
                        )
                        .mappings()
                        .all()
                    )
                eligible = [
                    row
                    for row in rows
                    if retry.get(row["connection"], 0) <= time.time()
                    and (
                        (row["provider"] == "gmail" and pubsub is not None)
                        or (
                            row["provider"] == "graph"
                            and svc.config.graph_notifications is not None
                        )
                    )
                ]
                recipients: dict[str, list[tuple[str, int]]] = {}
                for renewal in pool.map(renew, eligible):
                    if renewal is not None:
                        name, cid, generation = renewal
                        recipients.setdefault(name, []).append((cid, generation))
                if pubsub is not None:
                    gmail_pull(svc, recipients, pubsub)
            except Exception:
                logger.warning("monitor_notification_poll_retry")
            stop.wait(pause)
