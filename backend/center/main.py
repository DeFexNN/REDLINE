import asyncio
import fcntl
import hashlib
import json
import os
import secrets
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    Request,
    Response,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select, update
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .attachments import router as attachment_router
from .browser_auth import router as browser_auth_router
from .competition import router as competition_router
from .config import Settings, clock, save_settings, settings
from .db import (
    DATA,
    DB,
    Document,
    Event,
    Flag,
    Metric,
    Run,
    Session,
    User,
    Version,
    now,
    serialize,
)
from .discovery import router as discovery_router
from .extensions import router as extension_router
from .flags import ingest, submit_batch
from .fleet import router as fleet_router
from .grep_helper import router as grep_helper_router
from .maintenance import backup_database, git_snapshot
from .native_scanners import router as native_scanners_router
from .operations import event, health, scheduler_tick, workflows
from .operator import router as operator_router
from .preparation import router as preparation_router
from .runner import project_files, runner
from .security import (
    PERMISSIONS,
    bootstrap,
    current_user,
    encrypt,
    password_hash,
    password_ok,
    require,
    user_for_token,
)


async def background():
    from .flags import expire_new
    from .monitor import monitor_tick

    while True:
        try:
            from .fleet import tick as fleet_tick

            fleet_tick()
            from .housekeeping import tick as housekeeping_tick

            housekeeping_tick()
            await scheduler_tick()
            monitor_tick()
            expire_new()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            event("background", type(exc).__name__, level="error")
        await asyncio.sleep(1)


@asynccontextmanager
async def lifespan(app):
    lock = (DATA / "center.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        lock.close()
        raise RuntimeError("Another Command Center coordinator is using this data directory") from exc
    from .db import migrate

    migrate()
    bootstrap()
    with DB.begin() as db:
        for run in db.scalars(select(Run).where(Run.status.in_(["Queued", "Running"]))):
            # Clean up only names assigned to our own persisted runs.
            try:
                names = runner.names(run.id)
                await runner.docker("rm", "-f", names[0], names[1])
                await runner.docker("volume", "rm", "-f", names[2])
            except Exception:
                pass
            run.status, run.ended = "Interrupted", now()
        for flag in db.scalars(select(Flag).where(Flag.status.in_(["Pending", "Submitted"]))):
            flag.status, flag.response = "Error", "Backend restarted during dispatch; never auto-retried"
        for backup in db.scalars(select(Document).where(Document.kind == "automatic-backups")):
            if backup.body.get("status") == "Running":
                backup.body = {**backup.body, "status": "Interrupted"}
                backup.name = backup.name + f":interrupted:{backup.id}"
        for patch in db.scalars(select(Document).where(Document.kind == "patches")):
            if patch.body.get("status") == "Applying":
                patch.body = {
                    **patch.body,
                    "status": "NeedsReview" if patch.body.get("backup_id") else "Proposed",
                }
        for execution in db.scalars(select(Document).where(Document.kind == "executions")):
            if execution.body.get("status") in ("Running", "WaitingApproval"):
                execution.body = {**execution.body, "status": "Interrupted"}
        for discovery in db.scalars(select(Document).where(Document.kind == "discovery-jobs")):
            if discovery.body.get("status") == "Running":
                discovery.body = {**discovery.body, "status": "Interrupted"}
        for discovery in db.scalars(select(Document).where(Document.kind == "network-discovery")):
            if discovery.body.get("status") == "Running":
                discovery.body = {**discovery.body, "status": "Interrupted"}
    from .bridge import bridge
    from .flags import automatic_dispatcher

    await bridge.start()
    dispatch = asyncio.create_task(automatic_dispatcher())
    task = asyncio.create_task(background())
    try:
        yield
    finally:
        task.cancel()
        dispatch.cancel()
        await asyncio.gather(task, dispatch, return_exceptions=True)
        from .network import gate

        await gate.cancel_all()
        await workflows.stop_all()
        await runner.stop_all()
        await bridge.close()
        from .housekeeping import finish as finish_backups

        await finish_backups()
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


app = FastAPI(title="Attack–Defense Command Center", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=os.getenv("CENTER_ALLOWED_HOSTS", "127.0.0.1,localhost,testserver").split(","),
)
login_attempts = defaultdict(deque)
login_ip_attempts = defaultdict(deque)
presence = {}


@app.middleware("http")
async def protection(request, call_next):
    try:
        length = int(request.headers.get("content-length", "0") or 0)
    except ValueError:
        return Response("Invalid content length", status_code=400)
    if length < 0 or length > 12 * 1024 * 1024:
        return Response("Request too large", status_code=413)
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            return Response("Cross-origin mutation denied", status_code=403)
        if request.headers.get("x-center-request") != "1":
            return Response("X-Center-Request header required", status_code=403)
        collected = bytearray()
        async for chunk in request.stream():
            collected.extend(chunk)
            if len(collected) > 12 * 1024 * 1024:
                return Response("Request too large", status_code=413)
        request._body = bytes(collected)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(ValueError)
async def value_error(request, exc):
    return Response(json.dumps({"detail": str(exc)[:300]}), status_code=400, media_type="application/json")


class Login(BaseModel):
    name: str = Field(max_length=80)
    password: str = Field(max_length=1024)


@app.get("/api/health")
def readiness():
    return {"status": "ok", "version": "0.1.0"}


@app.post("/api/login")
def login(body: Login, request: Request, response: Response):
    key = (request.client.host, body.name)
    attempts = login_attempts[key]
    ip_attempts = login_ip_attempts[request.client.host]
    while ip_attempts and ip_attempts[0] < now() - 60:
        ip_attempts.popleft()
    if len(ip_attempts) >= 30:
        raise HTTPException(429, "Login rate limit for this client address")
    ip_attempts.append(now())
    while attempts and attempts[0] < now() - 60:
        attempts.popleft()
    if len(attempts) >= 5:
        raise HTTPException(429, "Login rate limit")
    attempts.append(now())
    with DB.begin() as db:
        user = db.scalar(select(User).where(User.name == body.name))
        if not user or not password_ok(body.password, user.password):
            raise HTTPException(401, "Invalid credentials")
        token = secrets.token_urlsafe(32)
        db.add(
            Session(token=hashlib.sha256(token.encode()).hexdigest(), user_id=user.id, expires=now() + 28800)
        )
        response.set_cookie(
            "center_session",
            token,
            httponly=True,
            samesite="strict",
            secure=os.getenv("CENTER_SECURE_COOKIE") == "1",
            max_age=28800,
        )
    event("login", "Session created", user.name)
    return {"name": user.name, "role": user.role}


@app.post("/api/logout")
def logout(request: Request, response: Response, user=Depends(current_user)):
    with DB.begin() as db:
        session = db.get(Session, hashlib.sha256(request.cookies["center_session"].encode()).hexdigest())
        if session:
            db.delete(session)
    response.delete_cookie("center_session")
    return {"ok": True}


@app.get("/api/me")
def me(user=Depends(current_user)):
    return {"name": user.name, "role": user.role, "permissions": permissions_for(user)}


def permissions_for(user):
    with DB() as db:
        role = db.scalar(select(Document).where(Document.kind == "roles", Document.name == user.role))
    return role.body.get("permissions", []) if role else PERMISSIONS.get(user.role, [])


@app.get("/api/settings")
def get_settings(user=Depends(require("read"))):
    return settings().model_dump()


@app.put("/api/settings")
async def put_settings(body: Settings, user=Depends(require("settings"))):
    from .network import gate

    if runner.tasks or workflows.tasks or gate.active:
        raise HTTPException(409, "Stop active executions before changing configuration")
    save_settings(body)
    event("settings", "Configuration updated", user.name)
    return body.model_dump()


@app.post("/api/emergency")
async def emergency(user=Depends(require("read"))):
    cfg = settings()
    cfg.emergency = True
    save_settings(cfg)
    from .network import gate

    await gate.cancel_all()
    await workflows.stop_all()
    await runner.stop_all()
    with DB.begin() as db:
        for flag in db.scalars(select(Flag).where(Flag.status.in_(["Pending", "Submitted"]))):
            flag.status, flag.response = "Error", "Stopped during dispatch; never auto-retried"
    event("emergency", "All executions stopped; scheduler and network gate paused", user.name, "error")
    return {"emergency": True}


@app.post("/api/resume")
def resume(user=Depends(require("settings"))):
    cfg = settings()
    cfg.emergency = False
    save_settings(cfg)
    event("resume", "Emergency Stop cleared", user.name)
    return {"ok": True}


KIND_PERMISSIONS = {
    "scripts": "scripts",
    "workflows": "workflows",
    "services": "services",
    "schedules": "scripts",
    "notes": "notes",
    "tasks": "tasks",
    "roles": "settings",
    "patches": "patches",
}


class DocInput(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    body: dict = Field(default_factory=dict)
    revision: int = Field(default=1, ge=1)

    @field_validator("body")
    @classmethod
    def size(cls, value):
        if len(json.dumps(value, allow_nan=False)) > 262144:
            raise ValueError("Document exceeds 256 KiB")
        return value


def validate_doc(kind, body):
    if kind == "scripts":
        project_files(body)
    elif kind == "workflows":
        workflows.validate(body)
    elif kind == "services":
        if body.get("simulation"):
            raise ValueError("Synthetic services are not supported")
        if body.get("url"):
            from .network import validate_url

            cfg = settings()
            cfg.mode, cfg.emergency = "live", False
            validate_url(body["url"], cfg)
    elif kind == "schedules":
        if body.get("trigger") not in (
            "manual",
            "interval",
            "round",
            "round_end",
            "event",
            "sla_change",
            "service_down",
            "patch_applied",
            "task_complete",
            "webhook",
        ):
            raise ValueError("Unsupported schedule trigger")
        if not isinstance(body.get("target_id"), int):
            raise ValueError("Schedule requires target_id")
        if not 10 <= body.get("interval", 60) <= 86400:
            raise ValueError("Interval must be 10–86400 seconds")
    elif kind == "patches":
        from .recipes import env_bindings

        env_bindings(body.get("test_secrets", {}))
        from .services import relative_path

        relative_path(body.get("path", "service.py"))
        if body.get("language") not in ("python", "bash", "javascript", "go"):
            raise ValueError("Patch language required")
        if not isinstance(body.get("service_id"), int):
            raise ValueError("Patch service_id required")
        for key in ("original", "modified", "test_code"):
            if not isinstance(body.get(key), str):
                raise ValueError(f"Patch requires {key}")
    elif kind == "roles":
        if not isinstance(body.get("permissions"), list) or not all(
            p
            in {
                "read",
                "scripts",
                "flags",
                "services",
                "workflows",
                "traffic",
                "patches",
                "notes",
                "tasks",
                "settings",
                "network",
            }
            for p in body["permissions"]
        ):
            raise ValueError("Invalid custom role permissions")


def check_kind(kind, user, write=False):
    from .security import allowed

    if kind not in KIND_PERMISSIONS:
        raise HTTPException(404, "Unknown collection")
    if not allowed(user, KIND_PERMISSIONS[kind] if write else "read"):
        raise HTTPException(403, "Permission denied")


@app.get("/api/documents/{kind}")
def list_documents(kind: str, user=Depends(current_user)):
    check_kind(kind, user)
    with DB() as db:
        return [
            serialize(d)
            for d in db.scalars(
                select(Document).where(Document.kind == kind).order_by(Document.updated.desc()).limit(500)
            )
        ]


@app.post("/api/documents/{kind}")
def create_document(kind: str, body: DocInput, user=Depends(current_user)):
    check_kind(kind, user, True)
    validate_doc(kind, body.body)
    if kind == "schedules":
        body.body["owner_id"] = user.id
        body.body["mode"] = settings().mode
        with DB() as db:
            body.body["last_event"] = db.scalar(select(func.max(Event.id))) or 0
    if kind == "roles" and body.name in PERMISSIONS:
        raise ValueError("Built-in roles cannot be overridden")
    with DB.begin() as db:
        if kind == "patches":
            test_secrets = body.body.get("test_secrets", {})
            body.body = {
                k: body.body[k]
                for k in ("service_id", "path", "language", "original", "modified", "test_code")
            }
            body.body["test_secrets"] = test_secrets
            body.body["status"] = "Proposed"
        doc = Document(kind=kind, name=body.name, body=body.body)
        db.add(doc)
        db.flush()
        db.add(Version(document_id=doc.id, revision=1, body=doc.body, author=user.name))
    event("create", f"{kind} #{doc.id} created", user.name)
    return serialize(doc)


@app.put("/api/documents/{kind}/{did}")
def update_document(kind: str, did: int, body: DocInput, user=Depends(current_user)):
    check_kind(kind, user, True)
    validate_doc(kind, body.body)
    if kind == "schedules":
        body.body["owner_id"] = user.id
        body.body["mode"] = settings().mode
        with DB() as db:
            body.body["last_event"] = db.scalar(select(func.max(Event.id))) or 0
    if kind == "roles" and body.name in PERMISSIONS:
        raise ValueError("Built-in roles cannot be overridden")
    with DB.begin() as db:
        doc = db.get(Document, did)
        if not doc or doc.kind != kind:
            raise HTTPException(404, "Document missing")
        if doc.revision != body.revision:
            raise HTTPException(409, "Version conflict; reload before saving")
        if kind == "patches":
            if doc.body.get("status") in ("Applied", "Applying", "NeedsReview"):
                raise HTTPException(409, "Applied patches are immutable; rollback or create a new proposal")
            fields = ("service_id", "path", "language", "original", "modified", "test_code")
            body.body = {
                **doc.body,
                **{k: body.body[k] for k in fields},
                "test_secrets": body.body.get("test_secrets", doc.body.get("test_secrets", {})),
            }
        changed = db.execute(
            update(Document)
            .where(Document.id == did, Document.revision == body.revision)
            .values(name=body.name, body=body.body, updated=now(), revision=body.revision + 1),
            execution_options={"synchronize_session": False},
        )
        if changed.rowcount != 1:
            raise HTTPException(409, "Concurrent edit; reload before saving")
        db.refresh(doc)
        db.add(Version(document_id=did, revision=doc.revision, body=doc.body, author=user.name))
    event("update", f"{kind} #{did} revision {doc.revision}", user.name)
    return serialize(doc)


@app.delete("/api/documents/{kind}/{did}")
def delete_document(kind: str, did: int, user=Depends(current_user)):
    check_kind(kind, user, True)
    with DB.begin() as db:
        doc = db.get(Document, did)
        if not doc or doc.kind != kind:
            raise HTTPException(404, "Document missing")
        if kind == "patches" and doc.body.get("status") in ("Applied", "Applying", "NeedsReview"):
            raise HTTPException(409, "Recover or roll back the patch before deleting its history")
        db.delete(doc)
    event("delete", f"{kind} #{did} deleted", user.name)
    return {"ok": True}


@app.get("/api/versions/{did}")
def versions(did: int, user=Depends(require("read"))):
    with DB() as db:
        return [
            serialize(v)
            for v in db.scalars(
                select(Version).where(Version.document_id == did).order_by(Version.revision.desc())
            )
        ]


@app.post("/api/git/{did}")
def commit(did: int, user=Depends(require("scripts"))):
    with DB() as db:
        doc = db.get(Document, did)
        if not doc or doc.kind not in ("scripts", "notes", "workflows"):
            raise HTTPException(404, "Document missing")
    sha = git_snapshot(doc, user.name)
    event("git", f"Document #{did} committed {sha[:12]}", user.name)
    return {"commit": sha}


class RunOptions(BaseModel):
    timeout: int = Field(default=30, ge=1, le=120)
    dry_run: bool = False
    args: list[str] = Field(default_factory=list, max_length=50)
    env: dict[str, str] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)
    memory_mb: int = Field(default=256, ge=64, le=512)
    cpus: float = Field(default=0.5, ge=0.1, le=1)
    network_enabled: bool = False

    @field_validator("env", "secrets")
    @classmethod
    def valid_env(cls, value):
        import re

        for key, v in value.items():
            if not re.fullmatch("[A-Z_][A-Z0-9_]{0,63}", key) or key in {
                "PATH",
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
                "NODE_OPTIONS",
                "PYTHONPATH",
                "BASH_ENV",
                "ENV",
                "LD_AUDIT",
                "PYTHONSTARTUP",
                "GODEBUG",
            }:
                raise ValueError("Unsafe environment variable")
            if len(v) > 2048 or "\n" in v or "\r" in v or "\x00" in v:
                raise ValueError("Environment values must be short single lines")
        return value


@app.post("/api/scripts/{did}/run")
async def run_script(did: int, body: RunOptions, user=Depends(require("scripts"))):
    with DB() as db:
        doc = db.get(Document, did)
        if not doc or doc.kind != "scripts":
            raise HTTPException(404, "Script missing")
    from .security import allowed

    options = body.model_dump()
    prepared = doc.body.get("prepared_target_id")
    if (body.network_enabled or prepared) and not body.dry_run and not allowed(user, "network"):
        raise HTTPException(403, "Scoped network permission required")
    if prepared and not body.dry_run:
        from .preparation import scoped_target, target_url

        target = scoped_target(int(prepared)).body
        pinned = {**target, "url": target_url(target) if target["protocol"] in ("http", "https") else None}
        options.update(network_enabled=True, preparation=True, target=pinned)
    rid = runner.launch(doc, options)
    event("run", f"Script #{did}, execution #{rid}", user.name)
    return {"id": rid}


def run_summary(run):
    result = serialize(run)
    result["output"] = result["output"][-8192:]
    result["error"] = result["error"][-4096:]
    return result


@app.get("/api/runs/{rid}")
def run_detail(rid: int, user=Depends(require("read"))):
    with DB() as db:
        run = db.get(Run, rid)
        if not run:
            raise HTTPException(404, "Run missing")
        return serialize(run)


@app.get("/api/runs")
def runs(user=Depends(require("read"))):
    with DB() as db:
        return [run_summary(r) for r in db.scalars(select(Run).order_by(Run.id.desc()).limit(100))]


@app.post("/api/runs/{rid}/stop")
async def stop_run(rid: int, user=Depends(require("scripts"))):
    return {"stopped": await runner.stop(rid)}


class FlagInput(BaseModel):
    values: list[str] = Field(max_length=1000)
    source: str = Field(default="manual", max_length=100)
    round: int | None = Field(default=None, ge=0)


@app.post("/api/flags")
def add_flags(body: FlagInput, user=Depends(require("flags"))):
    result = ingest(body.values, body.source, body.round)
    event("flags", json.dumps(result), user.name)
    return result


@app.get("/api/flags")
def list_flags(user=Depends(require("flags"))):
    with DB() as db:
        return [
            {k: v for k, v in serialize(f).items() if k != "value"}
            for f in db.scalars(
                select(Flag).where(Flag.mode == settings().mode).order_by(Flag.id.desc()).limit(500)
            )
        ]


@app.post("/api/flags/submit")
async def send_flags(user=Depends(require("flags"))):
    result = await submit_batch()
    event("submit", f"{len(result)} flags processed", user.name)
    return result


@app.post("/api/services/{did}/check")
async def check_service(did: int, user=Depends(require("services"))):
    with DB() as db:
        service = db.get(Document, did)
        if not service or service.kind != "services":
            raise HTTPException(404, "Service missing")
    return await health(service)


@app.get("/api/metrics")
def metrics(user=Depends(require("read"))):
    with DB() as db:
        return [
            serialize(m)
            for m in db.scalars(
                select(Metric).where(Metric.mode == settings().mode).order_by(Metric.id.desc()).limit(1000)
            )
        ][::-1]


@app.post("/api/api/test")
async def test_connection(user=Depends(require("settings"))):
    from .network import official_request

    try:
        result = await official_request("connection" if "connection" in settings().endpoints else "round")
        with DB.begin() as db:
            db.add(Document(kind="api-state", name="connection", body={"connected": True, "checked": now()}))
        return {"connected": True, "response_type": type(result).__name__}
    except Exception as exc:
        with DB.begin() as db:
            db.add(Document(kind="api-state", name="connection", body={"connected": False, "checked": now()}))
        raise HTTPException(
            400, f"Connection failed: {type(exc).__name__}; check scope, endpoint and authentication"
        )


@app.post("/api/api/sync")
async def sync_api(user=Depends(require("settings"))):
    from .adapter import sync_official

    return await sync_official(user.name)


class SecretInput(BaseModel):
    name: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    value: str = Field(min_length=1, max_length=2048)


@app.get("/api/secrets")
def secrets_list(user=Depends(require("settings"))):
    with DB() as db:
        return [
            {"name": d.name, "updated": d.updated, "type": d.body.get("type", "token")}
            for d in db.scalars(select(Document).where(Document.kind == "secrets"))
        ]


@app.post("/api/secrets")
def set_secret(body: SecretInput, user=Depends(require("settings"))):
    if "PRIVATE KEY" in body.value or "\n" in body.value or "\r" in body.value:
        raise ValueError("Private keys and multiline secrets are not accepted")
    with DB.begin() as db:
        doc = db.scalar(select(Document).where(Document.kind == "secrets", Document.name == body.name))
        if doc:
            doc.body, doc.updated = {"ciphertext": encrypt(body.value)}, now()
        else:
            db.add(Document(kind="secrets", name=body.name, body={"ciphertext": encrypt(body.value)}))
    event("secret", f"Secret {body.name} stored", user.name)
    return {"name": body.name}


@app.get("/api/users")
def users(user=Depends(require("read"))):
    with DB() as db:
        return [{"id": u.id, "name": u.name, "role": u.role} for u in db.scalars(select(User))]


class NewUser(Login):
    role: str = Field(default="Observer", max_length=80)


@app.post("/api/users")
def create_user(body: NewUser, user=Depends(require("settings"))):
    if len(body.password) < 12:
        raise ValueError("Password requires 12 characters")
    with DB.begin() as db:
        custom = db.scalar(select(Document).where(Document.kind == "roles", Document.name == body.role))
        if body.role not in PERMISSIONS and not custom:
            raise ValueError("Unknown role")
        if db.scalar(select(User).where(User.name == body.name)):
            raise HTTPException(409, "User already exists")
        db.add(User(name=body.name, password=password_hash(body.password), role=body.role))
    event("user", f"Created account {body.name} ({body.role})", user.name)
    return {"name": body.name, "role": body.role}


@app.post("/api/workflows/{did}/run")
async def run_workflow(did: int, user=Depends(require("workflows"))):
    with DB() as db:
        doc = db.get(Document, did)
        if not doc or doc.kind != "workflows":
            raise HTTPException(404, "Workflow missing")
    workflows.authorize(doc, user)
    eid = workflows.launch(doc)
    event("workflow", f"Workflow #{did}, execution #{eid}", user.name)
    return {"id": eid}


@app.get("/api/executions")
def executions(user=Depends(require("read"))):
    with DB() as db:
        return [
            serialize(e)
            for e in db.scalars(
                select(Document).where(Document.kind == "executions").order_by(Document.id.desc()).limit(50)
            )
        ]


class Decision(BaseModel):
    decision: str = Field(pattern="^(approve|reject|cancel)$")


@app.post("/api/executions/{eid}/decision")
async def execution_decision(eid: int, body: Decision, user=Depends(require("workflows"))):
    if body.decision == "cancel":
        task = workflows.tasks.get(eid)
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    else:
        with DB.begin() as db:
            doc = db.get(Document, eid)
            if not doc or doc.kind != "executions" or doc.body.get("status") != "WaitingApproval":
                raise HTTPException(409, "Execution is not awaiting approval")
            doc.body = {**doc.body, "approval": body.decision}
    event("workflow-decision", f"Execution #{eid}: {body.decision}", user.name)
    return {"ok": True}


@app.post("/api/backup")
def backup(user=Depends(require("settings"))):
    name = backup_database()
    event("backup", name, user.name)
    return {"filename": name}


@app.get("/api/backup/{name}")
def download_backup(name: str, user=Depends(require("settings"))):
    import re

    if not re.fullmatch(r"center-\d+\.db", name) or not (DATA / "backups" / name).exists():
        raise HTTPException(404)
    return FileResponse(DATA / "backups" / name, filename=name)


@app.post("/api/traffic/import")
async def traffic_import(file: UploadFile = File(...), user=Depends(require("traffic"))):
    from .traffic import analyze_pcap

    data = await file.read(10 * 1024 * 1024 + 1)
    records = await analyze_pcap(data)
    # Captures remain local and are never sent to any AI service.
    with DB.begin() as db:
        doc = Document(
            kind="traffic", name=Path(file.filename or "capture").name[:200], body={"records": records}
        )
        db.add(doc)
        db.flush()
    event("traffic", f"Imported {len(records)} offline records", user.name)
    return serialize(doc)


@app.get("/api/traffic")
def traffic(user=Depends(require("traffic"))):
    with DB() as db:
        return [
            serialize(d)
            for d in db.scalars(
                select(Document).where(Document.kind == "traffic").order_by(Document.id.desc()).limit(20)
            )
        ]


@app.get("/api/events")
def events(user=Depends(require("read"))):
    with DB() as db:
        return [serialize(e) for e in db.scalars(select(Event).order_by(Event.id.desc()).limit(200))]


@app.get("/api/export/{kind}")
def export_documents(kind: str, user=Depends(current_user)):
    check_kind(kind, user)
    return {"format": "adcc/v1", "kind": kind, "documents": list_documents(kind, user)}


@app.post("/api/import/{kind}")
def import_documents(kind: str, body: dict, user=Depends(current_user)):
    check_kind(kind, user, True)
    if body.get("format") != "adcc/v1" or body.get("kind") != kind or len(body.get("documents", [])) > 100:
        raise ValueError("Invalid project format")
    docs = [DocInput.model_validate(d) for d in body.get("documents", [])]
    for doc in docs:
        if kind == "roles" and doc.name in PERMISSIONS:
            raise ValueError("Built-in roles cannot be overridden")
        validate_doc(kind, doc.body)
    # All imported documents are validated before any mutation; schedules disabled.
    with DB.begin() as db:
        for doc in docs:
            if kind == "schedules":
                doc.body["enabled"] = False
                doc.body["owner_id"] = user.id
                doc.body["mode"] = settings().mode
            if kind == "patches":
                doc.body = {
                    k: doc.body[k]
                    for k in ("service_id", "path", "language", "original", "modified", "test_code")
                }
                doc.body["status"] = "Proposed"
            db.add(Document(kind=kind, name=doc.name, body=doc.body))
    event("import", f"{len(docs)} {kind}", user.name)
    return {"imported": len(docs)}


def snapshot():
    cfg = settings()
    with DB() as db:
        services = [serialize(s) for s in db.scalars(select(Document).where(Document.kind == "services"))]
        history = list(
            db.scalars(select(Metric).where(Metric.mode == cfg.mode).order_by(Metric.id.desc()).limit(500))
        )
        for service in services:
            official = next(
                (m for m in history if m.service_id == service["id"] and m.source == "official-checker"),
                None,
            )
            local = next(
                (m for m in history if m.service_id == service["id"] and m.source == "local-health"), None
            )
            service["official"] = serialize(official) if official else None
            service["local"] = serialize(local) if local else None
        counts = dict(
            db.execute(
                select(Flag.status, func.count()).where(Flag.mode == cfg.mode).group_by(Flag.status)
            ).all()
        )
        board = db.scalar(
            select(Document).where(Document.kind == "scoreboard").order_by(Document.id.desc()).limit(1)
        )
        api_state = db.scalar(
            select(Document).where(Document.kind == "api-state").order_by(Document.id.desc()).limit(1)
        )
        recent = [serialize(e) for e in db.scalars(select(Event).order_by(Event.id.desc()).limit(20))]
        runs = [run_summary(r) for r in db.scalars(select(Run).order_by(Run.id.desc()).limit(20))]
        scoreboard = board.body if board else None
    return {
        "mode": cfg.mode,
        "clock": clock(cfg),
        "emergency": cfg.emergency,
        "services": services,
        "flags": counts,
        "scoreboard": scoreboard,
        "api": api_state.body if api_state else {"connected": False},
        "events": recent,
        "runs": runs,
        "active_runs": len(runner.tasks),
        "active_workflows": len(workflows.tasks),
        "presence": {k: v for k, v in presence.items() if v["time"] > now() - 15},
    }


@app.get("/api/dashboard")
def dashboard(user=Depends(require("read"))):
    return snapshot()


@app.websocket("/ws")
async def websocket(ws: WebSocket):
    origin = ws.headers.get("origin")
    if origin and urlsplit(origin).netloc != ws.headers.get("host"):
        await ws.close(code=1008)
        return
    try:
        user = user_for_token(ws.cookies.get("center_session", ""))
    except HTTPException:
        await ws.close(code=1008)
        return
    await ws.accept()

    async def sender():
        while True:
            current = user_for_token(ws.cookies.get("center_session", ""))
            from .security import allowed

            if not allowed(current, "read"):
                await ws.close(code=1008)
                return
            await ws.send_json(snapshot())
            await asyncio.sleep(1)

    task = asyncio.create_task(sender())
    try:
        while True:
            message = await ws.receive_json()
            if isinstance(message, dict) and isinstance(message.get("editing"), int):
                presence[user.name] = {"document_id": message["editing"], "time": now()}
    except (WebSocketDisconnect, HTTPException, RuntimeError):
        pass
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        presence.pop(user.name, None)


app.include_router(extension_router)
app.include_router(attachment_router)
app.include_router(competition_router)
app.include_router(fleet_router)
app.include_router(preparation_router)
app.include_router(discovery_router)
app.include_router(grep_helper_router)
app.include_router(operator_router)
app.include_router(native_scanners_router)
app.include_router(browser_auth_router)


@app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
def unknown_api(path: str):
    raise HTTPException(404, "API endpoint not found")


frontend = Path(os.getenv("CENTER_FRONTEND", "../frontend/dist")).resolve()
if frontend.exists():
    app.mount("/", StaticFiles(directory=frontend, html=True), name="frontend")
