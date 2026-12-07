"""Own-service administration, patch lifecycle, collaboration and optional AI routes."""

import asyncio
import hashlib
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select, update

from .config import clock, settings
from .db import DB, Document, Run, now, serialize
from .operations import event, health
from .runner import runner
from .security import decrypt, encrypt, require
from .services import admin_operation, integrity_check, read_source, relative_path, write_source

router = APIRouter(prefix="/api")
patch_lock = asyncio.Lock()


def patch_digest(body):
    fields = ("service_id", "path", "language", "original", "modified", "test_code", "test_secrets")
    return hashlib.sha256(json.dumps({k: body.get(k) for k in fields}, sort_keys=True).encode()).hexdigest()


def document(did, kind):
    with DB() as db:
        doc = db.get(Document, did)
        if not doc or doc.kind != kind:
            raise HTTPException(404, f"{kind} document missing")
        return doc


class AdminOperation(BaseModel):
    operation: str = Field(pattern=r"^(telemetry|containers|logs|service-logs|restart)$")
    confirmed: bool = False


@router.post("/services/{did}/admin")
async def service_admin(did: int, body: AdminOperation, user=Depends(require("services"))):
    service = document(did, "services")
    if body.operation == "restart" and not body.confirmed:
        raise HTTPException(409, "Manual restart confirmation required")
    result = await admin_operation(service, body.operation)
    with DB.begin() as db:
        db.add(
            Document(
                kind="telemetry",
                name=f"{did}:{body.operation}",
                body={**result, "service_id": did, "round": clock()["round"], "operation": body.operation},
            )
        )
    event("service-admin", f"Service #{did}: {body.operation}, exit {result['exit_code']}", user.name)
    return result


@router.get("/services/{did}/telemetry")
def telemetry(did: int, user=Depends(require("services"))):
    with DB() as db:
        return [
            serialize(d)
            for d in db.scalars(
                select(Document).where(Document.kind == "telemetry").order_by(Document.id.desc()).limit(100)
            )
            if d.body.get("service_id") == did
        ][:20]


class SourceRequest(BaseModel):
    path: str = Field(min_length=1, max_length=180)


@router.post("/services/{did}/source")
async def service_source(did: int, body: SourceRequest, user=Depends(require("services"))):
    service = document(did, "services")
    content = await read_source(service, body.path)
    event("source-read", f"Service #{did}: {relative_path(body.path)}", user.name)
    return {"content": content, "sha256": hashlib.sha256(content.encode()).hexdigest()}


@router.post("/services/{did}/integrity")
async def service_integrity(did: int, user=Depends(require("services"))):
    changes = await integrity_check(document(did, "services"))
    for change in changes:
        if change["changed"]:
            event("integrity-change", f"Service #{did}: {change['path']}", user.name, "warning")
    return changes


class SSHKey(BaseModel):
    name: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,80}$")
    private_key: str = Field(max_length=16384)


@router.post("/ssh-keys")
def ssh_key(body: SSHKey, user=Depends(require("settings"))):
    import asyncssh

    try:
        asyncssh.import_private_key(body.private_key)
    except (ValueError, asyncssh.KeyImportError) as exc:
        raise ValueError("Invalid unencrypted SSH private key") from exc
    with DB.begin() as db:
        doc = db.scalar(select(Document).where(Document.kind == "secrets", Document.name == body.name))
        payload = {"ciphertext": encrypt(body.private_key), "type": "ssh-key"}
        if doc:
            doc.body, doc.updated = payload, now()
        else:
            db.add(Document(kind="secrets", name=body.name, body=payload))
    event("ssh-key", f"SSH credential {body.name} stored for own-machine authentication only", user.name)
    return {"name": body.name, "type": "ssh-key"}


class PatchTest(BaseModel):
    timeout: int = Field(default=60, ge=1, le=120)


@router.post("/patches/{did}/test")
async def test_patch(did: int, body: PatchTest, user=Depends(require("patches"))):
    patch = document(did, "patches")
    b = patch.body
    if not b.get("test_code") or not b.get("modified") or not b.get("service_id"):
        raise ValueError("Patch requires service_id, modified source and regression test_code")
    path = relative_path(b.get("path", "service.py"))
    if path == "test_patch.py":
        raise ValueError("Service filename conflicts with test entrypoint")
    language = b.get("language", "python")
    extension = {"python": "py", "bash": "sh", "javascript": "js", "go": "go"}[language]
    entry = "test_patch." + extension
    if path == entry:
        raise ValueError("Service filename conflicts with test entrypoint")
    # Regression tests execute alongside the proposed source; no game system is written.
    with DB.begin() as db:
        script = Document(
            kind="scripts",
            name=f"patch-{did}-tests",
            body={
                "language": language,
                "files": {path: b["modified"], entry: b["test_code"]},
                "entrypoint": entry,
                "secret_bindings": b.get("test_secrets", {}),
                "collect_flags": False,
            },
        )
        db.add(script)
        db.flush()
    rid = runner.launch(script, {"timeout": body.timeout, "memory_mb": 512 if language == "go" else 256})
    with DB.begin() as db:
        p = db.get(Document, did)
        p.body = {
            **p.body,
            "test_run_id": rid,
            "tested_digest": hashlib.sha256(b["modified"].encode()).hexdigest(),
            "tested_test_digest": hashlib.sha256(b["test_code"].encode()).hexdigest(),
            "tested_patch_digest": patch_digest(b),
        }
    event("patch-test", f"Patch #{did}, isolated regression run #{rid}", user.name)
    return {"run_id": rid}


class Confirmation(BaseModel):
    confirmed: bool = False


@router.post("/patches/{did}/apply")
async def apply_patch(did: int, body: Confirmation, user=Depends(require("patches"))):
    async with patch_lock:
        try:
            return await _apply_patch(did, body, user)
        finally:
            with DB.begin() as db:
                patch = db.get(Document, did)
                if patch and patch.kind == "patches" and patch.body.get("status") == "Applying":
                    patch.body = {
                        **patch.body,
                        "status": "NeedsReview" if patch.body.get("backup_id") else "Proposed",
                    }


async def _apply_patch(did, body, user):
    if not body.confirmed:
        raise HTTPException(409, "Explicit deployment confirmation required")
    if settings().emergency:
        raise ValueError("Emergency Stop is active")
    patch = document(did, "patches")
    b = patch.body
    if b.get("status") not in ("Proposed", "RolledBack"):
        raise HTTPException(409, "Patch is already applied or needs recovery review")
    digest = hashlib.sha256(b.get("modified", "").encode()).hexdigest()
    test_digest = hashlib.sha256(b.get("test_code", "").encode()).hexdigest()
    with DB() as db:
        run = db.get(Run, b.get("test_run_id", -1))
    if (
        not run
        or run.status != "Succeeded"
        or b.get("tested_digest") != digest
        or b.get("tested_test_digest") != test_digest
        or b.get("tested_patch_digest") != patch_digest(b)
    ):
        raise HTTPException(409, "Successful regression tests for this exact patch are required")
    with DB.begin() as db:
        changed = db.execute(
            update(Document)
            .where(Document.id == did, Document.revision == patch.revision)
            .values(body={**b, "status": "Applying"}, revision=patch.revision + 1)
        )
        if changed.rowcount != 1:
            raise HTTPException(409, "Patch changed during approval; reload before deploying")
    service = document(int(b["service_id"]), "services")
    current = await read_source(service, b["path"])
    if current != b.get("original"):
        raise HTTPException(409, "Service source differs from reviewed original")
    with DB.begin() as db:
        backup = Document(
            kind="patch-backups",
            name=f"patch-{did}",
            body={"ciphertext": encrypt(current), "service_id": service.id, "path": b["path"]},
        )
        db.add(backup)
        db.flush()
        backup_id = backup.id
        active = db.get(Document, did)
        active.body = {**active.body, "backup_id": backup_id}
    # Backup is committed before any remote write.
    await write_source(service, b["path"], current, b["modified"])
    from .db import Metric

    with DB.begin() as db:
        previous = db.scalar(
            select(Metric).where(Metric.service_id == service.id).order_by(Metric.id.desc()).limit(1)
        )
        p = db.get(Document, did)
        p.body = {
            **p.body,
            "status": "Applied",
            "backup_id": backup_id,
            "applied": now(),
            "round": clock()["round"],
            "sla_before": previous.sla if previous else None,
        }
    event("patch-applied", f"Patch #{did} to service #{service.id}; backup #{backup_id}", user.name)
    state = await post_patch_check(service)
    with DB.begin() as db:
        p = db.get(Document, did)
        p.body = {**p.body, "health_after": state}
    if state.get("state") in ("DOWN", "DEGRADED"):
        event(
            "rollback-recommended",
            f"Service #{service.id} failed after patch #{did}; manual rollback available",
            level="error",
        )
    return {"status": "Applied", "backup_id": backup_id, "health": state}


async def post_patch_check(service):
    return await health(service)


@router.post("/patches/{did}/rollback")
async def rollback_patch(did: int, body: Confirmation, user=Depends(require("patches"))):
    async with patch_lock:
        return await _rollback_patch(did, body, user)


async def _rollback_patch(did, body, user):
    if not body.confirmed or settings().emergency:
        raise HTTPException(409, "Manual confirmation required and Emergency Stop must be cleared")
    patch = document(did, "patches")
    if patch.body.get("status") not in ("Applied", "NeedsReview"):
        raise HTTPException(409, "Patch is not applied")
    backup = document(patch.body.get("backup_id", -1), "patch-backups")
    service = document(backup.body["service_id"], "services")
    await write_source(
        service, backup.body["path"], patch.body["modified"], decrypt(backup.body["ciphertext"])
    )
    with DB.begin() as db:
        p = db.get(Document, did)
        p.body = {**p.body, "status": "RolledBack", "rolled_back": now()}
    state = await post_patch_check(service)
    event("patch-rollback", f"Patch #{did}: backup restored to service #{service.id}", user.name)
    return {"status": "RolledBack", "health": state}


class CommentInput(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


@router.post("/comments/{kind}/{did}")
def comment(kind: str, did: int, body: CommentInput, user=Depends(require("read"))):
    from .security import allowed

    permission = {"patches": "patches", "tasks": "tasks", "notes": "notes"}.get(kind)
    if not permission or not allowed(user, permission):
        raise HTTPException(403, "Comment permission denied")
    document(did, kind)
    with DB.begin() as db:
        item = Document(
            kind="comments",
            name=f"{kind}:{did}",
            body={"author": user.name, "text": body.text, "created": now()},
        )
        db.add(item)
        db.flush()
    event("comment", f"{kind} #{did}: comment added", user.name)
    return serialize(item)


@router.get("/comments/{kind}/{did}")
def comments(kind: str, did: int, user=Depends(require("read"))):
    document(did, kind)
    with DB() as db:
        return [
            serialize(d)
            for d in db.scalars(
                select(Document).where(Document.kind == "comments", Document.name == f"{kind}:{did}")
            )
        ]


class AIRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=32000)
    context: str = Field(default="", max_length=64000)
    external_consent: bool = False


@router.post("/assistant")
async def assistant(body: AIRequest, user=Depends(require("scripts"))):
    from .network import gate
    from .policy import ai_allowed
    from .redaction import redact

    if not ai_allowed():
        raise HTTPException(403, "LLM requests are disabled by competition deployment policy")
    cfg = settings()
    if not cfg.ai_enabled or not cfg.ai_endpoint or not cfg.ai_model:
        raise ValueError("AI assistant is disabled or unconfigured")
    if cfg.ai_external and not body.external_consent:
        raise HTTPException(409, "Explicit consent required before sending redacted context externally")
    import ipaddress
    from urllib.parse import urlsplit

    if not cfg.ai_external and not ipaddress.ip_address(urlsplit(cfg.ai_endpoint).hostname).is_loopback:
        raise ValueError("Local AI endpoints must use a loopback IP")
    prompt = redact(body.prompt)
    context = redact(body.context)
    payload = {
        "model": cfg.ai_model,
        "messages": [
            {
                "role": "system",
                "content": "You assist a team in an authorized CTF. Analyze supplied code, logs and tests. Output suggestions only. You have no tools, network access or execution ability. Never request keys, tokens or flags.",
            },
            {"role": "user", "content": prompt + "\n\nLOCAL CONTEXT:\n" + context},
        ],
        "stream": False,
        "max_tokens": 1500,
    }
    status, data = await gate.request("POST", cfg.ai_endpoint, payload, auth_secret=cfg.ai_token_secret)
    if status >= 400:
        raise ValueError(f"AI provider returned HTTP {status}")
    try:
        content = json.loads(data)["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("Expected an OpenAI-compatible chat completion response") from exc
    event("ai-assistant", "Redacted request completed; no actions executed", user.name)
    return {"content": redact(str(content)), "redacted": True, "external": cfg.ai_external}


@router.post("/schedules/{did}/run")
async def dispatch_schedule(did: int, user=Depends(require("scripts"))):
    from .operations import workflows

    schedule = document(did, "schedules")
    if schedule.body.get("mode", "live") != settings().mode:
        raise ValueError("Schedule belongs to a different environment")
    target = (
        document(
            schedule.body["target_id"],
            "scripts" if schedule.body.get("target_kind") == "scripts" else "workflows",
        )
        if schedule.body.get("target_kind")
        else None
    )
    if target is None:
        with DB() as db:
            target = db.get(Document, schedule.body["target_id"])
    if not target or target.kind not in ("scripts", "workflows"):
        raise ValueError("Schedule target missing")
    if target.kind == "scripts":
        result = {"run_id": runner.launch(target, {"timeout": min(120, schedule.body.get("timeout", 30))})}
    else:
        workflows.authorize(target, user)
        result = {"execution_id": workflows.launch(target)}
    event("schedule-manual", f"Schedule #{did} dispatched", user.name)
    return result


@router.post("/hooks/{did}")
async def webhook(did: int, request: Request):
    import hmac

    from .db import User
    from .operations import workflows

    schedule = document(did, "schedules")
    b = schedule.body
    if b.get("trigger") != "webhook" or not b.get("enabled") or b.get("mode", "live") != settings().mode:
        raise HTTPException(404, "Webhook not enabled")
    with DB() as db:
        secret = db.scalar(
            select(Document).where(Document.kind == "secrets", Document.name == b.get("webhook_secret"))
        )
        owner = db.get(User, b.get("owner_id", -1))
        target = db.get(Document, b.get("target_id", -1))
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    if (
        not secret
        or secret.body.get("type", "token") != "token"
        or not hmac.compare_digest(token, decrypt(secret.body["ciphertext"]))
    ):
        raise HTTPException(401, "Invalid webhook token")
    if not owner or not target or target.kind != "workflows":
        raise ValueError("Webhook requires an existing workflow and owner")
    if now() - b.get("last_run", 0) < 10:
        raise HTTPException(429, "Webhook dispatch rate limit: one per 10 seconds")
    payload = await request.json()
    if len(json.dumps(payload)) > 32000:
        raise ValueError("Webhook payload exceeds 32 KiB")
    workflows.authorize(target, owner)
    eid = workflows.launch(target, payload)
    with DB.begin() as db:
        db.get(Document, did).body = {**b, "last_run": now()}
    event("webhook", f"Schedule #{did}, execution #{eid}")
    return {"execution_id": eid}


class TerminalInput(BaseModel):
    data: str = Field(max_length=1024)
    secret: bool = False


@router.post("/runs/{rid}/input")
async def terminal_input(rid: int, body: TerminalInput, user=Depends(require("scripts"))):
    await runner.write_input(rid, body.data, body.secret)
    return {"ok": True}


@router.get("/report")
def export_report(user=Depends(require("read"))):
    from .db import Event, Flag, Metric

    cfg = settings()
    with DB() as db:
        events = [serialize(e) for e in db.scalars(select(Event).order_by(Event.id.desc()).limit(1000))]
        metrics = [
            serialize(m)
            for m in db.scalars(
                select(Metric).where(Metric.mode == cfg.mode).order_by(Metric.id.desc()).limit(5000)
            )
        ]
        flags = [
            {k: v for k, v in serialize(f).items() if k not in ("value",)}
            for f in db.scalars(
                select(Flag).where(Flag.mode == cfg.mode).order_by(Flag.id.desc()).limit(10000)
            )
        ]
    return {
        "format": "adcc-report/v1",
        "generated": now(),
        "mode": cfg.mode,
        "clock": clock(cfg),
        "metrics": metrics,
        "flags": flags,
        "events": events,
    }


@router.get("/search")
def search(q: str = "", user=Depends(require("read"))):
    from sqlalchemy import Text, cast, or_

    from .redaction import redact

    if len(q) < 2 or len(q) > 200:
        return []
    kinds = ["scripts", "notes", "workflows", "services", "tasks", "patches"]
    with DB() as db:
        matches = list(
            db.scalars(
                select(Document)
                .where(
                    Document.kind.in_(kinds),
                    or_(
                        Document.name.contains(q, autoescape=True),
                        cast(Document.body, Text).contains(q, autoescape=True),
                    ),
                )
                .order_by(Document.updated.desc())
                .limit(30)
            )
        )
    from .handbook import search_articles

    return [
        {
            "id": d.id,
            "kind": d.kind,
            "name": d.name,
            "snippet": redact(json.dumps(d.body, ensure_ascii=False))[:180],
        }
        for d in matches
    ] + [
        {"id": "handbook:" + a["id"], "kind": "handbook", "name": a["title"], "snippet": a["text"][:180]}
        for a in search_articles(q)[:8]
    ]
