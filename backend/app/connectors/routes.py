"""Same-origin local mailbox endpoints. Provider callbacks use the browser session."""

import re
from dataclasses import asdict
from typing import TYPE_CHECKING, Annotated, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from sqlalchemy import select

from app import attachments
from app.core.auth import require_dev_api_token
from app.forensics.schema import settings as forensic_settings

from .contract import Secret
from .permissions import Permission, require

if TYPE_CHECKING:
    from .store import Mailboxes, Owner

router = APIRouter(prefix="/api/v1/mailboxes", dependencies=[Depends(require_dev_api_token)])
callbacks = APIRouter(prefix="/api/v1/mailboxes/oauth")
SID = "email_owner_session"
ConnectionId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]
NAMES = ("gmail", "graph", "imap")


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Input):
    username: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    password: SecretStr = Field(min_length=1, max_length=128)


class Start(Input):
    provider: Literal["gmail", "graph", "imap"]
    test_account: Literal[True]
    another: bool = False
    profile: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_-]{0,31}$")


class Reauthorize(Input):
    test_account: Literal[True]
    profile: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9_-]{0,31}$")


class Rename(Input):
    label: str = Field(min_length=1, max_length=80)


class Page(Input):
    limit: int = Field(default=5, ge=1, le=10)


class ForensicConsent(Input):
    test_account: Literal[True]
    enabled: bool


class AttachmentConsent(ForensicConsent):
    ocr: bool = False


class Fetch(Input):
    handle: str = Field(pattern=r"^[a-zA-Z0-9_-]{32}$")
    experimental: bool = False
    forensic: bool = False
    infrastructure: bool = False
    attachments: bool = False
    attachment_ocr: bool = False
    intelligence: bool = False
    evidence_collection: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


def reject(code: str, status: int) -> HTTPException:
    return HTTPException(
        status_code=status, detail={"code": code, "message": code.replace("_", " ")}
    )


def service(request: Request) -> "Mailboxes":
    svc = getattr(request.app.state, "mailboxes", None)
    if svc is None:
        raise reject("connectors_disabled", 503)
    return cast("Mailboxes", svc)


def acting(
    request: Request,
    *,
    mutate: bool = False,
    permission: Permission | None = None,
) -> tuple["Mailboxes", "Owner"]:
    from .store import csrf_matches

    svc = service(request)
    owner = svc.owner(request.cookies.get(SID))
    request.state.audit_actor = owner.name
    if mutate and not csrf_matches(owner, request.headers.get("x-mailbox-csrf")):
        raise reject("csrf_denied", 403)
    require(
        svc.config.owner_roles.get(owner.name, "ADMIN"),
        permission or ("write" if mutate else "read"),
    )
    return svc, owner


@router.get("/session")
def get_session(request: Request) -> Secret:
    svc = getattr(request.app.state, "mailboxes", None)
    if svc is None:
        return dict(enabled=False, authenticated=False, providers={name: False for name in NAMES})
    from .contract import Unavailable

    data = dict(
        enabled=True,
        providers={name: name in svc.adapters for name in NAMES},
        research=svc.analyse is not None,
    )
    try:
        owner = svc.owner(request.cookies.get(SID))
    except Unavailable as error:
        if error.code != "owner_login_required":
            raise
        return dict(data, authenticated=False)
    return dict(
        data,
        authenticated=True,
        csrf=owner.csrf,
        session_expires_at=owner.expires_at,
        connections=[asdict(item) for item in svc.list_connections(owner)],
        imap_profiles=[
            name for name, profile in svc.config.imap.items() if profile.owner == owner.name
        ],
    )


@router.post("/login")
def login(request: Request, response: Response, body: Login) -> Secret:
    svc = service(request)
    token, owner = svc.login(
        body.username, body.password.get_secret_value(), request.cookies.get(SID)
    )
    request.state.audit_actor = owner.name
    response.set_cookie(
        SID,
        token,
        max_age=svc.config.owner_session_seconds,
        secure=svc.config.origin.startswith("https:"),
        httponly=True,
        samesite="lax",
        path="/api/v1/mailboxes",
    )
    return dict(authenticated=True, csrf=owner.csrf, session_expires_at=owner.expires_at)


@router.post("/logout")
def logout(request: Request, response: Response) -> Secret:
    svc, _ = acting(request, mutate=True, permission="read")
    svc.logout(request.cookies.get(SID))
    response.delete_cookie(
        SID,
        path="/api/v1/mailboxes",
        httponly=True,
        samesite="lax",
        secure=svc.config.origin.startswith("https:"),
    )
    return {"authenticated": False}


@router.post("/connect")
def connect(request: Request, body: Start) -> Secret:
    svc, owner = acting(request, mutate=True)
    if body.provider != "imap":
        return {"authorization_url": svc.oauth_begin(owner, body.provider, another=body.another)}
    return connect_imap(svc, owner, body.profile)


def connect_imap(
    svc: "Mailboxes",
    owner: "Owner",
    name: str | None,
    expected: list[str | int] | None = None,
) -> Secret:
    from .imap import Imap

    profile = svc.config.imap.get(name or "")
    if name is None or profile is None or profile.owner != owner.name:
        raise reject("imap_profile_unavailable", 404)
    adapter = svc.adapter("imap")
    if not isinstance(adapter, Imap):
        raise reject("provider_not_configured", 503)
    identity, secret = adapter.connect(name)
    cid = svc.connected(
        owner, "imap", identity, secret, new_only=expected is None, expected=expected
    )
    return {"connected": True, "id": cid}


@router.post("/{cid}/reauthorize")
def reauthorize(request: Request, cid: ConnectionId, body: Reauthorize) -> Secret:
    from sqlalchemy import select

    from .accounts import profiles

    svc, owner = acting(request, mutate=True)
    with svc.db.connect() as conn:
        row = svc.connection(conn, owner, cid)
        provider = row["provider"]
        expected = svc.reauth_target(conn, owner, cid)
        configured = conn.execute(
            select(profiles.c.config_ref).where(profiles.c.connection == cid)
        ).scalar_one_or_none()
    if provider == "imap":
        return connect_imap(svc, owner, body.profile or configured, expected)
    return {"authorization_url": svc.oauth_begin(owner, provider, target=cid)}


@router.post("/{cid}/label")
def label(request: Request, cid: ConnectionId, body: Rename) -> Secret:
    svc, owner = acting(request, mutate=True)
    svc.rename(owner, cid, body.label)
    return {"status": "updated"}


@callbacks.get("/{provider}/callback")
def callback(request: Request, provider: Literal["gmail", "graph"]) -> RedirectResponse:
    from .contract import Unavailable

    svc = service(request)
    request.state.oauth_outcome = "unavailable"
    try:
        owner = svc.owner(request.cookies.get(SID))
        request.state.audit_actor = owner.name
        require(svc.config.owner_roles.get(owner.name, "ADMIN"), "write")
        values = {}
        for name, value in request.query_params.multi_items():
            if name not in ("code", "state", "error"):
                continue
            if name in values or not 1 <= len(value) <= 4096 or not value.isascii():
                raise Unavailable("invalid_oauth_state", 400)
            values[name] = value
        state = values.get("state", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", state):
            raise Unavailable("invalid_oauth_state", 400)
        svc.oauth_finish(owner, provider, values)
        outcome = "connected"
    except Unavailable as error:
        outcome = {
            "authorization_denied": "denied",
            "owner_login_required": "login-required",
            "invalid_oauth_state": "expired",
            "provider_throttled": "throttled",
            "provider_busy": "throttled",
            "mailbox_already_connected": "already-connected",
            "mailbox_identity_mismatch": "identity-mismatch",
        }.get(error.code, "unavailable")
    request.state.oauth_outcome = outcome
    return RedirectResponse(f"{svc.config.origin}/#mailbox-{outcome}", status_code=303)


@router.post("/{cid}/inbox")
def inbox(request: Request, cid: ConnectionId, body: Page) -> Secret:
    svc, owner = acting(request, mutate=True)
    return {"messages": svc.inbox(owner, cid, body.limit)}


@router.post("/{cid}/acquire")
def acquire(request: Request, cid: ConnectionId, body: Fetch) -> Secret:
    svc, owner = acting(request, mutate=True)
    return svc.acquire(
        owner,
        cid,
        body.handle,
        body.experimental,
        forensic=body.forensic,
        infrastructure=body.infrastructure,
        attachment_scan=body.attachments,
        attachment_ocr=body.attachment_ocr,
        intelligence=body.intelligence,
        evidence_collection=body.evidence_collection,
    )


@router.get("/{cid}/attachments")
def static_status(request: Request, cid: ConnectionId) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        row = svc.connection(conn, owner, cid)
        if row["status"] != "connected":
            return {"enabled": False, "ocr": False}
        return attachments.preferences(conn, cid, row["generation"])


@router.post("/{cid}/attachments")
def static_consent(request: Request, cid: ConnectionId, body: AttachmentConsent) -> Secret:
    svc, owner = acting(request, mutate=True)
    return attachments.configure(svc, owner, cid, body.enabled, body.ocr)


@router.get("/{cid}/attachments/{rid}")
def static_detail(request: Request, cid: ConnectionId, rid: ConnectionId) -> Secret:
    svc, owner = acting(request)
    return attachments.detail(svc, owner, cid, rid)


@router.get("/{cid}/infrastructure")
def infrastructure_status(request: Request, cid: ConnectionId) -> Secret:
    from app.infrastructure.store import enabled

    svc, owner = acting(request)
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        row = svc.connection(conn, owner, cid)
        permitted = row["status"] == "connected" and enabled(conn, cid, row["generation"])
    return {"enabled": permitted, "external": False}


@router.post("/{cid}/infrastructure")
def infrastructure_consent(request: Request, cid: ConnectionId, body: ForensicConsent) -> Secret:
    from app.infrastructure.store import configure

    svc, owner = acting(request, mutate=True)
    return configure(svc, owner, cid, body.enabled)


@router.get("/{cid}/infrastructure/{rid}")
def infrastructure_detail(request: Request, cid: ConnectionId, rid: ConnectionId) -> Secret:
    from app.infrastructure.store import detail

    svc, owner = acting(request)
    return detail(svc, owner, cid, rid)


@router.get("/{cid}/forensics")
def forensic_status(request: Request, cid: ConnectionId) -> Secret:
    svc, owner = acting(request)
    with svc.db.connect() as conn:
        svc.alive(conn, owner)
        row = svc.connection(conn, owner, cid)
        found = conn.execute(
            select(forensic_settings.c.enabled).where(
                forensic_settings.c.connection == cid,
                forensic_settings.c.generation == row["generation"],
            )
        ).scalar_one_or_none()
    return {"enabled": row["status"] == "connected" and bool(found)}


@router.post("/{cid}/forensics")
def forensic_consent(request: Request, cid: ConnectionId, body: ForensicConsent) -> Secret:
    from app.forensics.store import configure

    svc, owner = acting(request, mutate=True)
    return configure(svc, owner, cid, body.enabled)


@router.get("/{cid}/forensics/{aid}")
def forensic_detail(request: Request, cid: ConnectionId, aid: ConnectionId) -> Secret:
    from app.forensics.store import detail

    svc, owner = acting(request)
    return detail(svc, owner, cid, aid)


@router.post("/{cid}/disconnect")
def disconnect(request: Request, cid: ConnectionId) -> Secret:
    svc, owner = acting(request, mutate=True)
    cleanup = svc.disconnect(owner, cid)
    return {"status": "disconnected", "revocation": "local_only", "subscription": cleanup}
