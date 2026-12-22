import hmac
import secrets
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from threading import Lock

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import Engine, Table, delete, func, insert, select, text, update
from sqlalchemy.dialects.postgresql import Insert as PostgresInsert
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import Insert as SQLiteInsert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.engine import Connection, RowMapping

from app import attachments as static
from app.features import VERSION, Message, parse_message

from .accounts import profiles
from .contract import Acquired, Adapter, ConnectionState, Identity, MessageRef, Secret, Unavailable
from .private import PrivateSettings, Vault, digest
from .schema import acquisitions, connections, flows, selections, sessions

COOKIE = "email_owner_session"
FLOW_TTL = 300
SELECTION_TTL = 300


@dataclass(frozen=True)
class Owner:
    sid: str
    name: str
    csrf: str
    expires_at: int


def utc() -> str:
    return datetime.now(UTC).isoformat()


class Mailboxes:
    def __init__(
        self,
        engine: Engine,
        config: PrivateSettings,
        vault: Vault,
        adapters: dict[str, Adapter],
        analyse: Callable[[bytes], Secret] | None = None,
    ):
        self.db, self.config, self.vault = engine, config, vault
        self.adapters, self.analyse = adapters, analyse
        self.hasher = PasswordHasher()
        self.dummy = self.hasher.hash(secrets.token_urlsafe(32))
        self.attempts: deque[float] = deque()
        self.attempt_lock = Lock()
        self.local_refresh = [Lock() for _ in range(32)]

    def login(self, name: str, password: str, previous: str | None) -> tuple[str, Owner]:
        with self.attempt_lock:
            now = time.monotonic()
            while self.attempts and self.attempts[0] <= now - 60:
                self.attempts.popleft()
            if len(self.attempts) >= self.config.login_attempts_per_minute:
                raise Unavailable(
                    "login_throttled", 429, max(1, int(60 - (now - self.attempts[0])) + 1)
                )
            self.attempts.append(now)
        known = self.config.owners.get(name)
        try:
            self.hasher.verify(known.get_secret_value() if known else self.dummy, password)
        except (VerificationError, InvalidHashError):
            raise Unavailable("login_denied", 401) from None
        if known is None:
            raise Unavailable("login_denied", 401)
        token = secrets.token_urlsafe(32)
        expiry = int(time.time()) + self.config.owner_session_seconds
        owner = Owner(digest(token), name, secrets.token_urlsafe(32), expiry)
        with self.db.begin() as conn:
            self.clear_session(conn, previous)
            self.prune(conn)
            conn.execute(
                insert(sessions).values(
                    sid=owner.sid,
                    owner=name,
                    csrf=owner.csrf,
                    expiry=expiry,
                )
            )
        return token, owner

    @staticmethod
    def prune(conn: Connection) -> None:
        now = int(time.time())
        conn.execute(delete(flows).where(flows.c.expiry <= now))
        conn.execute(delete(selections).where(selections.c.expiry <= now))
        conn.execute(delete(sessions).where(sessions.c.expiry <= now))

    @staticmethod
    def clear_session(conn: Connection, token: str | None) -> None:
        if token:
            sid = digest(token)
            conn.execute(delete(flows).where(flows.c.sid == sid))
            conn.execute(delete(selections).where(selections.c.sid == sid))
            conn.execute(delete(sessions).where(sessions.c.sid == sid))

    def logout(self, token: str | None) -> None:
        with self.db.begin() as conn:
            self.clear_session(conn, token)

    def owner(self, token: str | None) -> Owner:
        if not token or len(token) != 43:
            raise Unavailable("owner_login_required", 401)
        with self.db.connect() as conn:
            row = (
                conn.execute(
                    select(sessions).where(
                        sessions.c.sid == digest(token), sessions.c.expiry > int(time.time())
                    )
                )
                .mappings()
                .first()
            )
        if row is None or row["owner"] not in self.config.owners:
            raise Unavailable("owner_login_required", 401)
        return Owner(row["sid"], row["owner"], row["csrf"], row["expiry"])

    @staticmethod
    def alive(conn: Connection, owner: Owner) -> None:
        if (
            conn.execute(
                select(sessions.c.sid).where(
                    sessions.c.sid == owner.sid,
                    sessions.c.owner == owner.name,
                    sessions.c.expiry > int(time.time()),
                )
            ).scalar_one_or_none()
            is None
        ):
            raise Unavailable("owner_login_required", 401)

    def adapter(self, provider: str) -> Adapter:
        if provider not in self.adapters:
            raise Unavailable("provider_not_configured", 503)
        return self.adapters[provider]

    @staticmethod
    def oauth_connected(conn: Connection, owner: Owner, provider: str) -> bool:
        return (
            conn.execute(
                select(connections.c.id)
                .where(
                    connections.c.owner == owner.name,
                    connections.c.provider == provider,
                    connections.c.status == "connected",
                )
                .limit(1)
            ).scalar_one_or_none()
            is not None
        )

    def oauth_begin(
        self,
        owner: Owner,
        provider: str,
        *,
        another: bool = False,
        target: str | None = None,
    ) -> str:
        adapter = self.adapter(provider)
        if adapter.auth_kind != "oauth":
            raise Unavailable("provider_not_configured", 503)
        with self.db.connect() as conn:
            expected = self.reauth_target(conn, owner, target, provider) if target else None
            if not another and target is None and self.oauth_connected(conn, owner, provider):
                raise Unavailable("mailbox_already_connected", 409)
            if not another and target is None:
                prior = (
                    conn.execute(
                        select(connections.c.id, connections.c.generation)
                        .where(
                            connections.c.owner == owner.name,
                            connections.c.provider == provider,
                        )
                        .limit(2)
                    )
                    .mappings()
                    .all()
                )
                if len(prior) == 1:
                    expected = [prior[0]["id"], prior[0]["generation"]]
                elif prior:
                    raise Unavailable("mailbox_selection_required", 409)
        state = secrets.token_urlsafe(32)
        url, flow = adapter.begin(state)
        key = digest(state)
        with self.db.begin() as conn:
            self.alive(conn, owner)
            self.prune(conn)
            if not another and target is None:
                if self.oauth_connected(conn, owner, provider):
                    raise Unavailable("mailbox_already_connected", 409)
                conn.execute(
                    delete(flows).where(flows.c.sid == owner.sid, flows.c.provider == provider)
                )
            count = conn.execute(
                select(func.count()).select_from(flows).where(flows.c.sid == owner.sid)
            ).scalar_one()
            if count >= 8:
                raise Unavailable("oauth_flows_full", 429, FLOW_TTL)
            payload = dict(flow, _account_flow={"another": another, "target": expected})
            conn.execute(
                insert(flows).values(
                    state=key,
                    sid=owner.sid,
                    provider=provider,
                    expiry=int(time.time()) + FLOW_TTL,
                    payload=self.vault.seal("oauth", key, payload),
                )
            )
        return url

    def oauth_finish(self, owner: Owner, provider: str, params: dict[str, str]) -> None:
        key = digest(params.get("state", ""))
        with self.db.begin() as conn:
            self.alive(conn, owner)
            row = conn.execute(
                delete(flows)
                .where(
                    flows.c.state == key,
                    flows.c.sid == owner.sid,
                    flows.c.provider == provider,
                    flows.c.expiry > int(time.time()),
                )
                .returning(flows.c.payload)
            ).scalar_one_or_none()
        if row is None:
            raise Unavailable("invalid_oauth_state", 400)
        if "error" in params or not params.get("code"):
            raise Unavailable("authorization_denied", 403)
        flow = self.vault.open("oauth", key, row)
        binding = flow.pop("_account_flow", {})
        expected = binding.get("target")
        another = binding.get("another", False)
        if not another and not expected:
            with self.db.connect() as conn:
                if self.oauth_connected(conn, owner, provider):
                    raise Unavailable("mailbox_already_connected", 409)
        identity, secret = self.adapter(provider).complete(flow, params)
        self.connected(
            owner,
            provider,
            identity,
            secret,
            oauth_callback=not another and not expected,
            new_only=expected is None,
            expected=expected,
        )

    def reauth_target(
        self,
        conn: Connection,
        owner: Owner,
        cid: str,
        provider: str | None = None,
    ) -> list[str | int]:
        row = self.connection(conn, owner, cid)
        if provider is not None and row["provider"] != provider:
            raise Unavailable("mailbox_identity_mismatch", 409)
        return [cid, int(row["generation"])]

    @staticmethod
    def account_label(provider: str) -> str:
        return {"gmail": "Gmail", "graph": "Outlook", "imap": "IMAP"}[provider]

    def connected(
        self,
        owner: Owner,
        provider: str,
        identity: Identity,
        secret: Secret,
        *,
        oauth_callback: bool = False,
        new_only: bool = False,
        expected: list[str | int] | None = None,
    ) -> str:
        from app.monitoring.service import event, reauthorize_monitor

        if not identity.account:
            raise Unavailable("identity_validation_failed", 403)
        scope = dict(
            owner=owner.name,
            provider=provider,
            account=digest(identity.account),
            tenant=digest(identity.tenant),
        )
        with self.db.begin() as conn:
            self.alive(conn, owner)
            if oauth_callback:
                if conn.dialect.name == "postgresql":
                    lock_key = -1 - int(digest(f"oauth:{owner.name}:{provider}")[:15], 16)
                    locked: bool = conn.execute(
                        text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": lock_key}
                    ).scalar_one()
                    if not locked:
                        raise Unavailable("provider_busy", 429, 2)
                if self.oauth_connected(conn, owner, provider):
                    raise Unavailable("mailbox_already_connected", 409)
            if expected is not None:
                row = self.connection(conn, owner, str(expected[0]), locked=True)
                if row["generation"] != expected[1] or any(row[k] != v for k, v in scope.items()):
                    raise Unavailable("mailbox_identity_mismatch", 409)
            else:
                stmt = self.insert_unique(conn, connections).values(
                    id=uuid.uuid4().hex,
                    **scope,
                    status="disconnected",
                    generation=0,
                    cooldown=0,
                )
                conn.execute(
                    stmt.on_conflict_do_nothing(
                        index_elements=["owner", "provider", "account", "tenant"],
                    )
                )
                row = (
                    conn.execute(select(connections).filter_by(**scope).with_for_update())
                    .mappings()
                    .one()
                )
                if new_only and row["generation"]:
                    raise Unavailable("mailbox_already_connected", 409)
            cid = str(row["id"])
            generation = row["generation"] + 1
            sealed = self.vault.seal(
                "connection", self.binding(owner.name, cid, generation), secret
            )
            conn.execute(
                update(connections)
                .where(connections.c.id == cid)
                .values(
                    status="connected",
                    generation=generation,
                    cooldown=0,
                    secret=sealed,
                )
            )
            now = time.time()
            profile = self.insert_unique(conn, profiles).values(
                connection=cid,
                created_at=now,
                consented_at=now,
                updated_at=now,
                config_ref=secret.get("profile") if provider == "imap" else provider + "-local",
            )
            conn.execute(
                profile.on_conflict_do_update(
                    index_elements=["connection"],
                    set_={
                        "consented_at": now,
                        "updated_at": now,
                        "config_ref": profile.excluded.config_ref,
                    },
                )
            )
            if row["generation"]:
                reauthorize_monitor(conn, self, owner.name, cid, generation)
            conn.execute(delete(selections).where(selections.c.connection == cid))
            event(conn, cid, "account", "reauthorized" if row["generation"] else "consented")
            return cid

    def rename(self, owner: Owner, cid: str, label: str) -> None:
        from app.monitoring.service import event

        label = label.strip()
        if not label or any(not char.isprintable() for char in label):
            raise Unavailable("invalid_mailbox_label", 422)
        with self.db.begin() as conn:
            self.alive(conn, owner)
            self.connection(conn, owner, cid, locked=True)
            stmt = self.insert_unique(conn, profiles).values(
                connection=cid,
                label=label,
                updated_at=time.time(),
            )
            conn.execute(
                stmt.on_conflict_do_update(
                    index_elements=["connection"],
                    set_={"label": label, "updated_at": stmt.excluded.updated_at},
                )
            )
            event(conn, cid, "account", "renamed")

    @staticmethod
    def insert_unique(conn: Connection, table: Table) -> PostgresInsert | SQLiteInsert:
        if conn.dialect.name == "postgresql":
            return pg_insert(table)
        if conn.dialect.name == "sqlite":
            return sqlite_insert(table)
        raise Unavailable("store_unavailable", 503)

    @staticmethod
    def binding(owner: str, cid: str, generation: int) -> str:
        return f"{owner}:{cid}:{generation}"

    @staticmethod
    def connection(conn: Connection, owner: Owner, cid: str, *, locked: bool = False) -> RowMapping:
        query = select(connections).where(
            connections.c.id == cid, connections.c.owner == owner.name
        )
        if locked:
            query = query.with_for_update()
        row = conn.execute(query).mappings().first()
        if row is None:
            raise Unavailable("mailbox_not_found", 404)
        return row

    @staticmethod
    def check(row: RowMapping, generation: int | None = None) -> None:
        if row["status"] == "reauthorization_required":
            raise Unavailable("reauthorization_required", 409)
        if row["status"] != "connected" or (
            generation is not None and row["generation"] != generation
        ):
            raise Unavailable("mailbox_disconnected", 409)

    def list_connections(self, owner: Owner) -> list[ConnectionState]:
        with self.db.connect() as conn:
            self.alive(conn, owner)
            rows = conn.execute(
                select(
                    connections.c.id,
                    connections.c.provider,
                    connections.c.status,
                    profiles.c.label,
                    profiles.c.consented_at,
                )
                .outerjoin(profiles, profiles.c.connection == connections.c.id)
                .where(connections.c.owner == owner.name)
                .order_by(connections.c.provider, connections.c.id)
            ).mappings()
            return [
                ConnectionState(
                    row["id"], row["provider"], row["status"], row["label"], row["consented_at"]
                )
                for row in rows
            ]

    def disconnect(self, owner: Owner, cid: str) -> str:
        from app.monitoring.notifications import capture_cleanup, request_json

        with self.db.begin() as conn:
            self.alive(conn, owner)
            row = self.connection(conn, owner, cid, locked=True)
            cleanup = capture_cleanup(self, conn, row)
            conn.execute(
                update(connections)
                .where(connections.c.id == cid)
                .values(
                    generation=row["generation"] + 1, secret=None, cooldown=0, status="disconnected"
                )
            )
            from app.monitoring.service import stop_connection

            stop_connection(conn, cid, "disconnected")
            conn.execute(delete(selections).where(selections.c.connection == cid))
            from app.monitoring.service import event

            event(conn, cid, "account", "disconnected")
        if cleanup:
            try:
                request_json(*cleanup)
            except Unavailable as error:
                return (
                    "subscription_expired"
                    if error.code == "subscription_expired"
                    else ("subscription_cleanup_unverified")
                )
            return "subscription_cancelled"
        return "not_configured"

    def invalidate(self, owner: Owner | str, cid: str, generation: int, error: Unavailable) -> None:
        name = owner.name if isinstance(owner, Owner) else owner
        with self.db.begin() as conn:
            predicate = (
                (connections.c.id == cid)
                & (connections.c.owner == name)
                & (connections.c.generation == generation)
                & (connections.c.status == "connected")
            )
            if error.code in {"reauthorization_required", "provider_permission_denied"}:
                result = conn.execute(
                    update(connections)
                    .where(predicate)
                    .values(
                        status="reauthorization_required", secret=None, generation=generation + 1
                    )
                )
                if result.rowcount:
                    from app.monitoring.service import event, stop_connection

                    stop_connection(conn, cid, "reauthorization_required")
                    event(conn, cid, "account", "reauthorization_required")
                    conn.execute(delete(selections).where(selections.c.connection == cid))
            if error.retry:
                conn.execute(
                    update(connections)
                    .where(predicate)
                    .values(cooldown=min(int(time.time()) + error.retry, 2**62))
                )

    def credentials(
        self,
        owner: Owner | str,
        cid: str,
        guard: Callable[[Connection, RowMapping], None] | None = None,
    ) -> tuple[Adapter, Secret, int]:
        name = owner.name if isinstance(owner, Owner) else owner
        if name not in self.config.owners or (isinstance(owner, str) and guard is None):
            raise Unavailable("owner_login_required", 401)
        busy = self.local_refresh[int(cid[:8], 16) % len(self.local_refresh)]
        if not busy.acquire(timeout=15):
            raise Unavailable("provider_busy", 429, 2)
        try:
            with self.db.begin() as conn:
                if conn.dialect.name == "postgresql":
                    key = int(cid[:15], 16)
                    got: bool = conn.execute(
                        text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": key}
                    ).scalar_one()
                    if not got:
                        raise Unavailable("provider_busy", 429, 2)
                if isinstance(owner, Owner):
                    self.alive(conn, owner)
                row = (
                    conn.execute(
                        select(connections).where(
                            connections.c.id == cid,
                            connections.c.owner == name,
                        )
                    )
                    .mappings()
                    .first()
                )
                if row is None:
                    raise Unavailable("mailbox_not_found", 404)
                self.check(row)
                if guard is not None:
                    guard(conn, row)
                generation = row["generation"]
                now = time.time()
                if row["cooldown"] > now:
                    raise Unavailable("provider_throttled", 429, int(row["cooldown"] - now) + 1)
                binding = self.binding(name, cid, generation)
                secret = self.vault.open("connection", binding, row["secret"])
                adapter = self.adapter(row["provider"])
                if row["provider"] == "imap":
                    profile = self.config.imap.get(secret.get("profile", ""))
                    if profile is None or profile.owner != name:
                        raise Unavailable("provider_permission_denied", 403)
                if secret.get("expiry", now + 3600) > now + 60:
                    return adapter, secret, generation
                try:
                    updated = adapter.renew(secret)
                except Unavailable as error:
                    self.invalidate(owner, cid, generation, error)
                    raise
                if isinstance(owner, Owner):
                    self.alive(conn, owner)
                result = conn.execute(
                    update(connections)
                    .where(
                        connections.c.id == cid,
                        connections.c.owner == name,
                        connections.c.generation == generation,
                        connections.c.status == "connected",
                    )
                    .values(secret=self.vault.seal("connection", binding, updated))
                )
                if result.rowcount != 1:
                    raise Unavailable("mailbox_disconnected", 409)
                return adapter, updated, generation
        finally:
            busy.release()

    def inbox(self, owner: Owner, cid: str, limit: int) -> list[Secret]:
        adapter, secret, generation = self.credentials(owner, cid)
        try:
            messages = adapter.inbox(secret, limit)
        except Unavailable as error:
            self.invalidate(owner, cid, generation, error)
            raise
        if len(messages) > limit:
            raise Unavailable("invalid_provider_response")
        results = []
        with self.db.begin() as conn:
            self.alive(conn, owner)
            self.check(self.connection(conn, owner, cid, locked=True), generation)
            self.prune(conn)
            conn.execute(
                delete(selections).where(
                    selections.c.sid == owner.sid, selections.c.connection == cid
                )
            )
            for message in messages:
                token = secrets.token_urlsafe(24)
                handle = digest(token)
                conn.execute(
                    insert(selections).values(
                        handle=handle,
                        sid=owner.sid,
                        connection=cid,
                        generation=generation,
                        expiry=int(time.time()) + SELECTION_TTL,
                        payload=self.vault.seal("selection", handle, asdict(message)),
                    )
                )
                results.append(dict(handle=token, received=message.received, unread=message.unread))
        return results

    def acquire(
        self,
        owner: Owner,
        cid: str,
        token: str,
        score: bool,
        *,
        forensic: bool = False,
        infrastructure: bool = False,
        attachment_scan: bool = False,
        attachment_ocr: bool = False,
        intelligence: bool = False,
        evidence_collection: str | None = None,
    ) -> Secret:
        key = digest(token)
        with self.db.connect() as conn:
            self.check(self.connection(conn, owner, cid))
            choice = (
                conn.execute(
                    select(selections).where(
                        selections.c.handle == key,
                        selections.c.sid == owner.sid,
                        selections.c.connection == cid,
                        selections.c.expiry > int(time.time()),
                    )
                )
                .mappings()
                .first()
            )
        if choice is None:
            raise Unavailable("selection_expired", 409)
        reference = MessageRef(**self.vault.open("selection", key, choice["payload"]))
        from app.response.schema import quarantine

        def check_local_quarantine(conn: Connection) -> None:
            if conn.scalar(
                select(quarantine.c.acquisition)
                .join(acquisitions, acquisitions.c.id == quarantine.c.acquisition)
                .where(quarantine.c.mailbox == cid, quarantine.c.active,
                       acquisitions.c.message_key == digest(reference.key)).limit(1)
            ):
                raise Unavailable("message_locally_quarantined", 409)

        with self.db.connect() as conn:
            self.alive(conn, owner)
            check_local_quarantine(conn)
        adapter, secret, generation = self.credentials(owner, cid)
        if generation != choice["generation"]:
            raise Unavailable("selection_expired", 409)
        fetched = time.perf_counter()
        try:
            message = adapter.fetch(secret, reference, self.config.max_mime)
        except Unavailable as error:
            self.invalidate(owner, cid, generation, error)
            if error.code == "selection_expired":
                with self.db.begin() as conn:
                    conn.execute(
                        delete(selections).where(
                            selections.c.connection == cid, selections.c.generation == generation
                        )
                    )
            raise
        acquired_at = utc()
        acquisition_ms = (time.perf_counter() - fetched) * 1000
        parsed, sha, parse_ms, links, analysis_input = self.inspect_message(message)
        scanned = static.scan(message.mime, attachment_ocr) if attachment_scan else None
        analysis: Secret = {"status": "disabled" if not score else "unavailable"}
        inference_ms = None
        with self.db.begin() as conn:
            self.alive(conn, owner)
            self.check(self.connection(conn, owner, cid, locked=True), generation)
            check_local_quarantine(conn)
            acquisition, created = self.save_acquisition(
                conn,
                cid,
                reference,
                message,
                sha,
                acquired_at,
            )
            verdict = "analysis_disabled"
            summary: Secret = {}
            new_result = False
            if score:
                from app.monitoring.processing import research
                from app.monitoring.service import RESEARCH_VERSION, VERDICTS

                verdict, summary, inference_ms, new_result = research(
                    conn,
                    self,
                    acquisition,
                    message.mime,
                    automatic=False,
                )
                if verdict in VERDICTS:
                    analysis = {
                        "status": "experimental",
                        "prediction": dict(
                            summary,
                            state=verdict,
                            run=RESEARCH_VERSION,
                            production_eligible=False,
                        ),
                    }
                else:
                    analysis = {"status": "unavailable", "reason": verdict}
            forensic_ref: Secret | None = None
            forensic_created = False
            if forensic:
                from app.forensics.store import save

                forensic_ref, forensic_created = save(
                    conn, self, cid, acquisition, message, acquired_at
                )
            geo_ref: Secret | None = None
            geo_created = False
            if infrastructure:
                from app.infrastructure.store import save as save_infrastructure

                geo_ref, geo_created = save_infrastructure(
                    conn,
                    self,
                    cid,
                    acquisition,
                    message,
                    acquired_at,
                    links,
                    generation=generation,
                    manual=True,
                )
            static_ref: Secret | None = None
            static_created = False
            if scanned is not None:
                static_ref, static_created = static.save(
                    conn,
                    self,
                    cid,
                    acquisition,
                    generation,
                    scanned,
                    attachment_ocr,
                    manual=True,
                )
            intelligence_ref = None
            if intelligence:
                from app.intelligence.store import capture

                intelligence_ref = capture(
                    conn, self, cid, generation, acquisition, links, scanned, manual=True,
                )
            from app.insights.store import capture as capture_insights

            capture_insights(
                conn, self, cid, generation, acquisition, message, analysis_input, links,
                scanned if static_ref and static_ref.get("id") else None,
                context=dict(
                    forensics=forensic_ref, infrastructure=geo_ref, attachments=static_ref,
                ),
            )
            evidence_ref = None
            if evidence_collection:
                from app.evidence.snapshots import analysis_outputs
                from app.evidence.store import preserve

                evidence_ref = preserve(
                    conn, self, cid, evidence_collection, owner.name, owner.name, message,
                    acquired_at, acquisition=acquisition, reference=reference.key,
                    snapshots=analysis_outputs(
                        conn, self, cid, acquisition, scanned, analysis,
                        forensic=forensic, geo_id=geo_ref.get("id") if geo_ref else None,
                        intelligence=intelligence,
                    ),
                )
            if created or new_result or forensic_created or geo_created or static_created:
                from app.monitoring.service import event

                event(
                    conn,
                    cid,
                    "processing",
                    verdict,
                    source="manual",
                    observations=summary,
                    **({"forensic": forensic_ref} if forensic_ref else {}),
                    **({"infrastructure": geo_ref} if geo_ref else {}),
                    **({"attachments": static_ref} if static_ref else {}),
                    retrieval_ms=round(acquisition_ms, 2),
                    parse_ms=round(parse_ms, 2),
                    inference_ms=inference_ms,
                )
        return dict(
            privacy_mode="evidence_vault" if evidence_ref else "transient_test",
            duplicate=not created,
            representation=message.representation,
            provider_time=message.received,
            acquired_at=acquired_at,
            byte_count=len(message.mime),
            parser_version=VERSION,
            parsing=parsed,
            analysis=analysis,
            forensic=forensic_ref,
            infrastructure=geo_ref,
            attachments=static_ref,
            intelligence=intelligence_ref,
            evidence=evidence_ref,
            timing_ms=dict(
                acquisition=round(acquisition_ms, 2),
                parsing=round(parse_ms, 2),
                inference=round(inference_ms, 2) if inference_ms is not None else None,
            ),
        )

    def inspect_message(
        self, message: Acquired,
    ) -> tuple[Secret, str, float, tuple[str, ...], Message]:
        if not message.mime or len(message.mime) > self.config.max_mime:
            raise Unavailable(
                "message_too_large" if message.mime else "invalid_mime",
                413 if message.mime else 422,
            )
        sha = digest(message.mime)
        parsed_at = time.perf_counter()
        try:
            parsed = parse_message(message.mime)
        except (ValueError, TypeError, IndexError, RecursionError):
            raise Unavailable("invalid_mime", 422) from None
        parse_ms = (time.perf_counter() - parsed_at) * 1000
        return (
            dict(
                has_subject=bool(parsed.subject),
                has_text=bool(parsed.body),
                link_count=len(parsed.links) if parsed.links is not None else None,
            ),
            sha,
            parse_ms,
            parsed.links or (),
            parsed,
        )

    def save_acquisition(
        self,
        conn: Connection,
        cid: str,
        reference: MessageRef,
        message: Acquired,
        sha: str,
        acquired_at: str,
    ) -> tuple[str, bool]:
        record = dict(
            connection=cid,
            message_key=digest(reference.key),
            digest=sha,
            acquired_at=acquired_at,
            provider_time=message.received,
            parser_version=VERSION,
            representation=message.representation,
            byte_count=len(message.mime),
        )
        stmt = self.insert_unique(conn, acquisitions).values(id=uuid.uuid4().hex, **record)
        keys = ["connection", "message_key", "digest"]
        created = conn.execute(
            stmt.on_conflict_do_nothing(index_elements=keys).returning(acquisitions.c.id)
        ).scalar_one_or_none()
        if created is not None:
            return str(created), True
        existing: str = conn.execute(
            select(acquisitions.c.id).where(*(acquisitions.c[key] == record[key] for key in keys))
        ).scalar_one()
        return str(existing), False


def csrf_matches(owner: Owner, value: str | None) -> bool:
    return isinstance(value, str) and value.isascii() and hmac.compare_digest(owner.csrf, value)
