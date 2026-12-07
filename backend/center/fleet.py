"""Deterministic campaign dispatch, persisted jobs, per-target leases and code approvals."""

import asyncio
import hashlib
import hmac
import json
import random

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from .config import clock, settings
from .db import DB, Document, Run, now, serialize
from .network import validate_ip
from .operations import event
from .runner import runner
from .security import key_path, require

router = APIRouter(prefix="/api/automation")


def digest(body):
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def scope_digest(cfg):
    return digest(
        {
            key: cfg.model_dump()[key]
            for key in (
                "allowed_cidrs",
                "allowed_origins",
                "allowed_tcp",
                "game_services",
                "protected_cidrs",
                "official_origins",
                "official_cidrs",
                "base_url",
            )
        }
    )


def get_document(did, kind):
    with DB() as db:
        value = db.get(Document, did)
    if not value or value.kind != kind:
        raise HTTPException(404, f"{kind} not found")
    return value


class TargetInput(BaseModel):
    team: str = Field(min_length=1, max_length=60)
    host: str = Field(min_length=1, max_length=60)
    service: str = Field(min_length=1, max_length=80)
    rank: int | None = Field(default=None, ge=1)


class TargetsInput(BaseModel):
    targets: list[TargetInput] = Field(max_length=256)


@router.post("/targets")
def import_targets(body: TargetsInput, user=Depends(require("network"))):
    cfg = settings()
    names = {s.name: s for s in cfg.game_services}
    prepared = []
    for target in body.targets:
        validate_ip(target.host, cfg)
        service = names.get(target.service)
        if not service:
            raise ValueError("Target service must be declared in game_services first")
        prepared.append((target, service))
    with DB.begin() as db:
        for target, service in prepared:
            key = f"live:{target.host}:{service.port}"
            old = db.scalar(select(Document).where(Document.kind == "targets", Document.name == key))
            record = {
                **target.model_dump(),
                "protocol": service.protocol,
                "port": service.port,
                "mode": "live",
                "enabled": True,
            }
            if old:
                old.body = record
            else:
                db.add(Document(kind="targets", name=key, body=record))
    event("targets-import", f"{len(prepared)} declared game targets imported; no probes executed", user.name)
    return {"imported": len(prepared), "network_requests": 0}


@router.get("/targets")
def targets(user=Depends(require("read"))):
    with DB() as db:
        return [
            serialize(t)
            for t in db.scalars(select(Document).where(Document.kind == "targets"))
            if t.body.get("mode") == settings().mode
        ]


class CampaignInput(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    script_id: int = Field(ge=1)
    service: str = Field(min_length=1, max_length=80)
    prioritize_rank: bool = False
    timeout: int = Field(default=60, ge=1, le=120)


@router.post("/campaigns")
def create_campaign(body: CampaignInput, user=Depends(require("network"))):
    get_document(body.script_id, "scripts")
    cfg = settings()
    if body.service not in {s.name for s in cfg.game_services}:
        raise ValueError("Select a declared game service")
    with DB.begin() as db:
        value = Document(
            kind="campaigns",
            name=body.name,
            body={
                **body.model_dump(),
                "mode": cfg.mode,
                "enabled": False,
                "owner_id": user.id,
                "approved_digest": None,
            },
        )
        db.add(value)
        db.flush()
    event("campaign-created", f"Campaign #{value.id}; disabled until code approval", user.name)
    return serialize(value)


@router.get("/campaigns")
def campaigns(user=Depends(require("read"))):
    with DB() as db:
        values = list(db.scalars(select(Document).where(Document.kind == "campaigns")))
        result = []
        for c in values:
            if c.body.get("mode") != settings().mode:
                continue
            script = db.get(Document, c.body.get("script_id"))
            result.append(
                {
                    **serialize(c),
                    "current_digest": digest(script.body) if script and script.kind == "scripts" else None,
                }
            )
        return result


class Approval(BaseModel):
    confirmed: bool = False


@router.post("/campaigns/{did}/approve")
def approve(did: int, body: Approval, user=Depends(require("settings"))):
    campaign = get_document(did, "campaigns")
    if not body.confirmed:
        raise HTTPException(409, "Review the exact script before enabling its campaign")
    if campaign.body.get("mode") != settings().mode:
        raise ValueError("Campaign belongs to another environment")
    script = get_document(campaign.body["script_id"], "scripts")
    fingerprint = digest(script.body)
    with DB.begin() as db:
        c = db.get(Document, did)
        changed = c.body.get("approved_digest") != fingerprint or c.body.get(
            "approved_scope_digest"
        ) != scope_digest(settings())
        generation = c.body.get("approval_generation", 0) + (1 if changed else 0)
        if changed:
            for queued in db.scalars(select(Document).where(Document.kind == "fleet-jobs")):
                if queued.body.get("campaign_id") == did and queued.body.get("status") == "Queued":
                    queued.body = {**queued.body, "status": "Superseded"}
        c.body = {
            **c.body,
            "approval_generation": generation,
            "enabled": True,
            "approved_digest": fingerprint,
            "approved_by": user.name,
            "approved_at": now(),
            "approved_scope_digest": scope_digest(settings()),
        }
    event("campaign-approved", f"Campaign #{did}, script digest {fingerprint[:12]}", user.name)
    return {"enabled": True, "digest": fingerprint}


@router.post("/campaigns/{did}/pause")
async def pause(did: int, user=Depends(require("network"))):
    get_document(did, "campaigns")
    with DB.begin() as db:
        c = db.get(Document, did)
        c.body = {**c.body, "enabled": False}
        jobs = [
            j
            for j in db.scalars(select(Document).where(Document.kind == "fleet-jobs"))
            if j.body.get("campaign_id") == did and j.body.get("status") in ("Queued", "Running")
        ]
        ids = [j.body["run_id"] for j in jobs if j.body.get("run_id")]
        for job in jobs:
            if job.body.get("status") == "Queued":
                job.body = {**job.body, "status": "Cancelled"}
    await asyncio.gather(*(runner.stop(rid) for rid in ids))
    event("campaign-paused", f"Campaign #{did}: queued jobs cancelled, runs stopped", user.name)
    return {"paused": True}


@router.get("/jobs")
def jobs(user=Depends(require("read"))):
    with DB() as db:
        return [
            serialize(j)
            for j in db.scalars(
                select(Document).where(Document.kind == "fleet-jobs").order_by(Document.id.desc()).limit(300)
            )
            if j.body.get("mode") == settings().mode
        ]


def tick():
    cfg, current = settings(), clock()
    session = cfg.start
    with DB.begin() as db:
        all_jobs = list(
            db.scalars(
                select(Document).where(
                    Document.kind == "fleet-jobs",
                    Document.body["status"].as_string().in_(["Queued", "Running"]),
                )
            )
        )
        for job in all_jobs:
            b = job.body
            if b.get("status") == "Running":
                run = db.get(Run, b.get("run_id"))
                if not run or run.ended:
                    job.body = {**b, "status": run.status if run else "Interrupted", "ended": now()}
            if job.body.get("status") == "Queued" and (
                job.body.get("mode") != cfg.mode
                or (
                    not current.get("stale")
                    and (job.body.get("round") != current["round"] or job.body.get("session") != session)
                )
            ):
                job.body = {**job.body, "status": "Expired"}
    if cfg.emergency or not current["running"] or current.get("stale"):
        return
    with DB() as db:
        active = [
            c
            for c in db.scalars(select(Document).where(Document.kind == "campaigns"))
            if c.body.get("enabled") and c.body.get("mode") == cfg.mode
        ]
        targets = [
            t
            for t in db.scalars(select(Document).where(Document.kind == "targets"))
            if t.body.get("enabled") and t.body.get("mode") == cfg.mode
        ]
        seen = {
            j.name
            for j in db.scalars(
                select(Document).where(
                    Document.kind == "fleet-jobs",
                    Document.body["mode"].as_string() == cfg.mode,
                    Document.body["round"].as_integer() == current["round"],
                    Document.body["session"].as_string() == session,
                )
            )
        }
    for campaign in active:
        try:
            script = get_document(campaign.body["script_id"], "scripts")
        except HTTPException:
            with DB.begin() as db:
                c = db.get(Document, campaign.id)
                c.body = {**c.body, "enabled": False, "blocked": "Script missing"}
            event("campaign-script-missing", f"Campaign #{campaign.id} paused", level="error")
            continue
        if digest(script.body) != campaign.body.get("approved_digest") or campaign.body.get(
            "approved_scope_digest"
        ) != scope_digest(cfg):
            with DB.begin() as db:
                c = db.get(Document, campaign.id)
                c.body = {
                    **c.body,
                    "enabled": False,
                    "blocked": "Script or scope changed; new review required",
                }
            event(
                "campaign-code-changed",
                f"Campaign #{campaign.id} paused until the new source is reviewed",
                level="error",
            )
            continue
        chosen = [t for t in targets if t.body["service"] == campaign.body["service"]]
        seed = hmac.new(
            key_path.read_bytes(), f"{cfg.mode}:{current['round']}:{campaign.id}".encode(), "sha256"
        ).digest()
        rng = random.Random(int.from_bytes(seed, "big"))
        rng.shuffle(chosen)
        if campaign.body.get("prioritize_rank"):
            chosen.sort(key=lambda t: t.body.get("rank") or 10**9)
        with DB.begin() as db:
            for target in chosen:
                key = f"{cfg.mode}:{session}:{current['round']}:{campaign.id}:{campaign.body.get('approval_generation', 0)}:{target.id}"
                if key in seen:
                    continue
                if cfg.mode == "live":
                    try:
                        validate_ip(target.body["host"], cfg)
                    except ValueError:
                        current_target = db.get(Document, target.id)
                        current_target.body = {
                            **current_target.body,
                            "enabled": False,
                            "blocked": "Target no longer belongs to game scope",
                        }
                        continue
                db.add(
                    Document(
                        kind="fleet-jobs",
                        name=key,
                        body={
                            "mode": cfg.mode,
                            "session": session,
                            "round": current["round"],
                            "campaign_id": campaign.id,
                            "target_id": target.id,
                            "target_key": f"{target.body['host']}:{target.body['port']}",
                            "status": "Queued",
                            "created": now(),
                            "script_id": script.id,
                            "script_digest": campaign.body["approved_digest"],
                        },
                    )
                )
                seen.add(key)
    with DB() as db:
        work = list(
            db.scalars(
                select(Document)
                .where(
                    Document.kind == "fleet-jobs",
                    Document.body["status"].as_string().in_(["Queued", "Running"]),
                )
                .order_by(Document.id)
            )
        )
    leased = {j.body["target_key"] for j in work if j.body.get("status") == "Running"}
    from .bridge import bridge

    leased.update(f"{host}:{port}" for host, port in bridge.leases)
    for job in work:
        b = job.body
        if len(runner.tasks) >= 3:
            break
        if (
            b.get("mode") != cfg.mode
            or b.get("round") != current["round"]
            or b.get("status") != "Queued"
            or b["target_key"] in leased
        ):
            continue
        campaign = get_document(b["campaign_id"], "campaigns")
        if not campaign.body.get("enabled"):
            continue
        script = get_document(b["script_id"], "scripts")
        if digest(script.body) != b["script_digest"]:
            continue
        target = get_document(b["target_id"], "targets").body
        if cfg.mode == "live":
            validate_ip(target["host"], cfg)
        address = f"[{target['host']}]" if ":" in target["host"] else target["host"]
        target = {
            **target,
            "url": f"{target['protocol']}://{address}:{target['port']}"
            if target["protocol"] in ("http", "https")
            else None,
        }
        profile = {}
        if campaign.body.get("run_profile"):
            from .security import decrypt

            profile = json.loads(decrypt(campaign.body["run_profile"]))
        run_id = runner.launch(
            script,
            {
                **profile,
                "timeout": campaign.body["timeout"],
                "network_enabled": cfg.mode == "live",
                "target": target,
                "env": {
                    **profile.get("env", {}),
                    "ADCC_TARGET_JSON": json.dumps(target, ensure_ascii=False, separators=(",", ":")),
                    "ADCC_INPUT_JSON": json.dumps(
                        {"target": target, "round": current["round"]},
                        ensure_ascii=False,
                        separators=(",", ":"),
                    ),
                },
            },
        )
        with DB.begin() as db:
            db.get(Document, job.id).body = {**b, "status": "Running", "run_id": run_id, "started": now()}
        leased.add(b["target_key"])
