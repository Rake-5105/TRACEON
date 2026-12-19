"""Read-only, bounded Inbox discovery. Each call returns one committable page."""

import re
import time
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote, urlsplit

from app.connectors.contract import Adapter, MessageRef, Secret, Unavailable, iso
from app.connectors.gmail import GMAIL, Gmail, gmail_id
from app.connectors.graph import GRAPH, PREFER, Graph, graph_id
from app.connectors.imap import Imap, integer

GMAIL_USER = GMAIL.rsplit("/", 1)[0]
GRAPH_INBOX = f"{GRAPH}/mailFolders/inbox/messages/delta"
PAGE_LIMIT = 50
RECOVERY_PAGES = 40
UID_WINDOW = 500


@dataclass(frozen=True, slots=True)
class Page:
    messages: tuple[MessageRef, ...] = ()
    cursor: Secret | None = None
    more: Secret | None = None
    gap: str | None = None


def provider_list(value: object, cap: int) -> list[Secret]:
    if (
        not isinstance(value, list)
        or len(value) > cap
        or any(not isinstance(row, dict) for row in value)
    ):
        raise Unavailable("invalid_provider_response")
    return value


def history_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,32}", value):
        raise Unavailable("invalid_provider_response")
    return value


def gmail_token(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_+=/-]{1,4096}", value):
        raise Unavailable("invalid_provider_response")
    return value


def gmail_anchor(adapter: Gmail, secret: Secret) -> str:
    data = adapter.http.json(
        f"{GMAIL_USER}/profile", secret["access"], params={"fields": "historyId"}
    )
    return history_id(data.get("historyId"))


def gmail_recover(adapter: Gmail, secret: Secret, state: Secret) -> Page:
    if state["pages"] >= RECOVERY_PAGES:
        raise Unavailable("recovery_limit_reached", 409)
    params = {
        "labelIds": "INBOX",
        "q": f"after:{int(state['since']) - 1}",
        "maxResults": str(PAGE_LIMIT),
        "fields": "nextPageToken,messages(id)",
    }
    if state.get("token"):
        params["pageToken"] = gmail_token(state["token"])
    data = adapter.http.json(GMAIL, secret["access"], params=params)
    rows = provider_list(data.get("messages", []), PAGE_LIMIT)
    refs = tuple(MessageRef(gmail_id(row.get("id")), not_before=state["since"]) for row in rows)
    gap = "gmail_history_expired"
    if next_token := data.get("nextPageToken"):
        return Page(
            refs, more=dict(state, token=gmail_token(next_token), pages=state["pages"] + 1), gap=gap
        )
    return Page(refs, cursor={"history": history_id(state["anchor"])}, gap=gap)


def gmail_page(
    adapter: Gmail, secret: Secret, cursor: Secret | None, more: Secret, since: float
) -> Page:
    if more.get("recovery"):
        return gmail_recover(adapter, secret, more)
    if cursor is None:
        return Page(cursor={"history": gmail_anchor(adapter, secret)})
    params = {
        "startHistoryId": history_id(cursor["history"]),
        "labelId": "INBOX",
        "maxResults": str(PAGE_LIMIT),
        "fields": (
            "historyId,nextPageToken,history("
            "messagesAdded(message(id,labelIds)),labelsAdded(labelIds,message(id)))"
        ),
    }
    if more.get("token"):
        params["pageToken"] = gmail_token(more["token"])
    try:
        data = adapter.http.json(
            f"{GMAIL_USER}/history", secret["access"], cap=524288, params=params
        )
    except Unavailable as error:
        if error.code != "message_unavailable":
            raise
        return gmail_recover(
            adapter,
            secret,
            {"recovery": True, "anchor": gmail_anchor(adapter, secret), "since": since, "pages": 0},
        )
    refs = {}
    for entry in provider_list(data.get("history", []), PAGE_LIMIT):
        for field in ("messagesAdded", "labelsAdded"):
            for change in provider_list(entry.get(field, []), 500):
                message = change.get("message")
                if not isinstance(message, dict):
                    raise Unavailable("invalid_provider_response")
                labels = (
                    change.get("labelIds", [])
                    if field == "labelsAdded"
                    else message.get("labelIds", [])
                )
                if not isinstance(labels, list):
                    raise Unavailable("invalid_provider_response")
                # Gmail may omit labels on a messageAdded reference. RAW retrieval
                # verifies current Inbox membership before returning bytes to analysis.
                if "INBOX" in labels or (field == "messagesAdded" and not labels):
                    mid = gmail_id(message.get("id"))
                    refs[mid] = MessageRef(mid)
                if len(refs) > 2000:
                    raise Unavailable("discovery_page_too_large")
    if next_token := data.get("nextPageToken"):
        return Page(tuple(refs.values()), more={"token": gmail_token(next_token)})
    return Page(tuple(refs.values()), cursor={"history": history_id(data.get("historyId"))})


def delta_link(value: object, inbox_id: str | None = None) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 8192
        or not value.isascii()
        or any(ord(c) < 33 or ord(c) == 127 for c in value)
    ):
        raise Unavailable("invalid_provider_response")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise Unavailable("invalid_provider_response") from None
    match = re.fullmatch(
        r"/v1\.0/me/mailfolders(?:/(.+)|\('(.+)'\))/messages/delta",
        unquote(parts.path),
        flags=re.IGNORECASE,
    )
    folder = (match[1] or match[2]) if match else ""
    if (
        parts.scheme != "https"
        or parts.netloc != "graph.microsoft.com"
        or (folder.casefold() != "inbox" and folder != inbox_id)
        or not parts.query
        or parts.fragment
    ):
        raise Unavailable("invalid_provider_response")
    return value


def graph_page(
    adapter: Graph, secret: Secret, cursor: Secret | None, more: Secret, since: float
) -> Page:
    recovering = bool(more.get("recovery"))
    pages = int(more.get("pages", 0))
    if recovering and pages >= RECOVERY_PAGES:
        raise Unavailable("recovery_limit_reached", 409)
    inbox = more.get("inbox") or (cursor or {}).get("inbox")
    if not inbox or recovering and not more.get("url"):
        metadata = adapter.http.json(
            f"{GRAPH}/mailFolders/inbox",
            secret["access"],
            prefer=PREFER,
            params={"$select": "id"},
        )
        inbox = graph_id(metadata.get("id"))
    if more.get("url") or (cursor and not recovering):
        url = delta_link(more.get("url") or (cursor or {}).get("delta"), inbox)
        params = None
    else:
        url = GRAPH_INBOX
        params = {"changeType": "created", "$select": "id,receivedDateTime"}
    try:
        data = adapter.http.json(
            url,
            secret["access"],
            prefer=f"{PREFER}, odata.maxpagesize={PAGE_LIMIT}",
            cap=262144,
            params=params,
            cursor_request=bool(params is None),
        )
    except Unavailable as error:
        if error.code != "cursor_expired" or recovering:
            raise
        return graph_page(adapter, secret, cursor, {"recovery": True}, since)
    refs = []
    rows = provider_list(data.get("value"), 500)
    if cursor is not None or recovering:
        for row in rows:
            if "@removed" in row:
                continue
            received = iso(row.get("receivedDateTime"))
            if recovering and (
                not received or datetime.fromisoformat(received).timestamp() < since
            ):
                continue
            refs.append(MessageRef(graph_id(row.get("id")), received, inbox_only=True))
    gap = "graph_delta_expired" if recovering else None
    if page := data.get("@odata.nextLink"):
        return Page(
            tuple(refs),
            more={
                "url": delta_link(page, inbox),
                "inbox": inbox,
                "recovery": recovering,
                "pages": pages + 1,
            },
            gap=gap,
        )
    return Page(
        tuple(refs),
        cursor={"delta": delta_link(data.get("@odata.deltaLink"), inbox), "inbox": inbox},
        gap=gap,
    )


def imap_page(adapter: Imap, secret: Secret, cursor: Secret | None) -> Page:
    with adapter.open(secret["profile"], 32768) as (client, validity, upcoming):
        checkpoint = {"validity": validity, "next": upcoming}
        if cursor is None:
            return Page(cursor=checkpoint)
        if cursor["validity"] != validity:
            return Page(cursor=checkpoint, gap="imap_uidvalidity_reset")
        first = cursor["next"]
        if upcoming < first:
            raise Unavailable("invalid_provider_response")
        if first == upcoming:
            return Page(cursor=checkpoint)
        last = min(upcoming - 1, first + UID_WINDOW - 1)
        status, rows = client.uid("SEARCH", "UID", f"{first}:{last}")
        if status != "OK" or not rows or not isinstance(rows[0], bytes):
            raise Unavailable("invalid_provider_response")
        uids = sorted({uid for item in rows[0].split() if first <= (uid := integer(item)) <= last})
        refs = tuple(MessageRef(f"{validity}:{uid}") for uid in uids)
        return Page(
            refs, {"validity": validity, "next": last + 1}, {} if last + 1 < upcoming else None
        )


def discover(
    adapter: Adapter, secret: Secret, cursor: Secret | None, more: Secret | None, since: float
) -> Page:
    if isinstance(adapter, Gmail):
        return gmail_page(adapter, secret, cursor, more or {}, since)
    if isinstance(adapter, Graph):
        return graph_page(adapter, secret, cursor, more or {}, since)
    if isinstance(adapter, Imap):
        return imap_page(adapter, secret, cursor)
    raise Unavailable("provider_not_configured", 503)


def interval(base: int, now: float | None = None) -> float:
    # A small jitter prevents synchronized retries without needing external state.
    return base + (time.monotonic() if now is None else now) % 1.5
