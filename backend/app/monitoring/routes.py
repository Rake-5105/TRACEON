"""Cookie-, origin- and owner-bound committed monitoring event delivery."""

import asyncio
import hmac
import json
import re
import time
from contextlib import suppress
from typing import Annotated, Literal

from fastapi import APIRouter, Path, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse

from app.connectors.contract import Secret, Unavailable
from app.connectors.permissions import require
from app.connectors.routes import SID, ConnectionId, Input, acting, router

streams = APIRouter(prefix="/api/v1/mailboxes")
notifications = APIRouter(prefix="/api/v1/provider-notifications")


class StartMonitor(Input):
    test_account: Literal[True]
    experimental: bool = False


@router.get("/{cid}/monitor")
def snapshot(
    request: Request,
    cid: ConnectionId,
    after: Annotated[int | None, Query(ge=0, le=2**63 - 1)] = None,
) -> Secret:
    from app.monitoring.service import Monitoring

    svc, owner = acting(request)
    return Monitoring(svc).view(owner, cid, after)


@router.post("/{cid}/monitor/start")
def start(request: Request, cid: ConnectionId, body: StartMonitor) -> Secret:
    from app.monitoring.service import Monitoring

    svc, owner = acting(request, mutate=True)
    monitor = Monitoring(svc)
    monitor.control(owner, cid, "start", body.experimental)
    return monitor.view(owner, cid)


@router.post("/{cid}/monitor/{action}")
def control(
    request: Request,
    cid: ConnectionId,
    action: Literal["pause", "resume"],
    _body: Input,
) -> Secret:
    from app.monitoring.service import Monitoring

    svc, owner = acting(request, mutate=True)
    monitor = Monitoring(svc)
    monitor.control(owner, cid, action)
    return monitor.view(owner, cid)


@router.get("/overview")
def mailbox_overview(
    request: Request,
    mailbox: Annotated[str | None, Query(pattern=r"^[0-9a-f]{32}$")] = None,
    after: Annotated[int | None, Query(ge=0, le=2**63 - 1)] = None,
    before: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
) -> Secret:
    from app.connectors.routes import reject
    from app.monitoring.overview import overview

    if after is not None and before is not None:
        raise reject("ambiguous_event_cursor", 422)
    svc, owner = acting(request)
    return overview(svc, owner, mailbox, after, before) or {}


@streams.websocket("/overview/stream")
async def overview_stream(
    socket: WebSocket,
    mailbox: Annotated[str | None, Query(pattern=r"^[0-9a-f]{32}$")] = None,
    after: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> None:
    await stream_events(socket, mailbox, after, combined=True)


@streams.websocket("/{cid}/monitor/stream")
async def updates(
    socket: WebSocket,
    cid: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
    after: Annotated[int, Query(ge=0, le=2**63 - 1)] = 0,
) -> None:
    await stream_events(socket, cid, after, combined=False)


async def stream_events(socket: WebSocket, cid: str | None, after: int, *, combined: bool) -> None:
    from app.monitoring.overview import overview
    from app.monitoring.service import Monitoring

    svc = getattr(socket.app.state, "mailboxes", None)
    if (
        svc is None
        or socket.headers.get("origin") != svc.config.origin
        or not hmac.compare_digest(
            socket.headers.get("authorization", "").encode(),
            ("Bearer " + socket.app.state.settings.dev_api_token.get_secret_value()).encode(),
        )
        or len(socket.scope["query_string"]) > (90 if combined else 32)
    ):
        await socket.close(code=1008)
        return
    pairs = socket.query_params.multi_items()
    allowed = {"after": r"[0-9]{1,19}"}
    if combined:
        allowed["mailbox"] = r"[0-9a-f]{32}"
    if len({key for key, _ in pairs}) != len(pairs) or any(
        key not in allowed or not re.fullmatch(allowed[key], value) for key, value in pairs
    ):
        await socket.close(code=1008)
        return
    monitor = Monitoring(svc)
    cookie = socket.cookies.get(SID)

    def get_view(cursor: int, initial: bool = False) -> Secret | None:
        owner = svc.owner(cookie)
        require(svc.config.owner_roles.get(owner.name, "ADMIN"), "read")
        if combined:
            return overview(svc, owner, cid, cursor, force=initial)
        assert cid is not None
        return monitor.stream_view(owner, cid, cursor, initial)

    if socket.app.state.active_mailbox_streams >= svc.config.stream_limit:
        await socket.close(code=1013)
        return
    socket.app.state.active_mailbox_streams += 1
    try:
        view = await run_in_threadpool(get_view, after, True)
        await socket.accept()
        last_snapshot = asyncio.get_running_loop().time()
        while True:
            if view is not None:
                await asyncio.wait_for(socket.send_json(view), timeout=2)
                after = int(view["cursor"])
                last_snapshot = asyncio.get_running_loop().time()
                if view["more"]:
                    view = await run_in_threadpool(get_view, after)
                    continue
            try:
                incoming = await asyncio.wait_for(socket.receive(), timeout=0.65)
            except TimeoutError:
                force = asyncio.get_running_loop().time() - last_snapshot >= 15
                view = await run_in_threadpool(get_view, after, force)
                continue
            if incoming["type"] == "websocket.disconnect":
                return
            await socket.close(code=1008)
            return
    except (Unavailable, TimeoutError, WebSocketDisconnect):
        with suppress(RuntimeError):
            await socket.close(code=1008)
    except Exception:
        # Provider paths, database bindings, and cookie details do not leave this boundary.
        with suppress(RuntimeError):
            await socket.close(code=1011)
    finally:
        socket.app.state.active_mailbox_streams -= 1


@notifications.post("/graph")
async def graph_notification(request: Request) -> Response:
    svc = getattr(request.app.state, "mailboxes", None)
    if svc is None or svc.config.graph_notifications is None:
        return Response(status_code=404)
    attempts = request.app.state.graph_notification_attempts
    now = time.monotonic()
    while attempts and attempts[0] <= now - 60:
        attempts.popleft()
    if len(attempts) >= svc.config.graph_notification_requests_per_minute:
        retry = max(1, int(60 - (now - attempts[0])) + 1)
        return Response(status_code=429, headers={"Retry-After": str(retry)})
    attempts.append(now)
    validations = request.query_params.getlist("validationToken")
    if validations:
        if len(validations) == 1 and re.fullmatch(r"[\x20-\x7e]{1,1024}", validations[0]):
            return PlainTextResponse(
                validations[0],
                headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
            )
        return Response(status_code=400)
    size = request.headers.get("content-length", "")
    if (
        not size.isascii()
        or not size.isdecimal()
        or len(size) > 5
        or int(size) > 65536
        or "transfer-encoding" in request.headers
        or request.headers.get("content-type", "").split(";")[0] != "application/json"
    ):
        return Response(status_code=400)
    try:
        from app.monitoring.notifications import graph_deliver

        data = bytearray()
        async with asyncio.timeout(3):
            async for chunk in request.stream():
                if len(data) + len(chunk) > 65536:
                    return Response(status_code=413)
                data.extend(chunk)
        batch = json.loads(data)
        if not isinstance(batch, dict):
            return Response(status_code=400)
        await run_in_threadpool(graph_deliver, svc, batch)
        return Response(status_code=202)
    except (ValueError, RecursionError, TimeoutError):
        return Response(status_code=400)
    except Unavailable:
        return Response(status_code=403)
    except Exception:
        return Response(status_code=503)
