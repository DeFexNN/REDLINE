"""Human-operated game-day setup. No LLM, guessed endpoint, or synthetic live traffic."""

import ipaddress
import json
from datetime import datetime
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from .config import Address, Endpoint, GameService, Settings, clock, save_settings, settings
from .db import DB, Document, now
from .network import endpoint_url, gate, official_origins, origin_of
from .operations import event
from .policy import public_policy
from .security import decrypt, encrypt, require

router = APIRouter(prefix="/api/competition")


@router.get("/policy")
def policy(user=Depends(require("read"))):
    return public_policy()


def timestamp(value, unit):
    if unit == "iso8601":
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("Official timestamps require a timezone")
        return parsed.timestamp()
    number = float(value)
    return number / 1000 if unit == "milliseconds" else number


def record_round(data, cfg):
    if not isinstance(data, dict):
        raise ValueError("Map the round response to an object")
    required = {"round", "server_time"}
    if not required.issubset(data):
        raise ValueError("Map round and server_time explicitly from the actual response")
    rid = int(data["round"])
    server = timestamp(data["server_time"], cfg.api_timestamp_unit)
    if {"starts_at", "ends_at"}.issubset(data):
        starts = timestamp(data["starts_at"], cfg.api_timestamp_unit)
        ends = timestamp(data["ends_at"], cfg.api_timestamp_unit)
    elif "remaining_seconds" in data:
        remaining = float(data["remaining_seconds"])
        if not 0 <= remaining <= cfg.round_seconds:
            raise ValueError("Round remaining_seconds is outside the configured duration")
        ends = server + remaining
        starts = ends - cfg.round_seconds
    else:
        raise ValueError(
            "Map starts_at and ends_at, or remaining_seconds; round numbers alone are insufficient"
        )
    import math

    if (
        rid < 0
        or not all(math.isfinite(x) for x in (server, starts, ends))
        or not starts <= server < ends
        or not 1 <= ends - starts <= 3600
    ):
        raise ValueError("Invalid or inactive official round timing")
    import time

    from .config import CLOCK_EPOCH

    value = {
        "clock_epoch": CLOCK_EPOCH,
        "monotonic": time.monotonic(),
        "round": rid,
        "starts_at": starts,
        "ends_at": ends,
        "server_time": server,
        "received": now(),
        "competition_start": timestamp(data["competition_start"], cfg.api_timestamp_unit)
        if "competition_start" in data
        else datetime.fromisoformat(cfg.start).timestamp(),
        "competition_end": timestamp(data["competition_end"], cfg.api_timestamp_unit)
        if "competition_end" in data
        else datetime.fromisoformat(cfg.end).timestamp(),
        "running": True,
    }
    with DB.begin() as db:
        last = db.scalar(
            select(Document).where(Document.kind == "official-round").order_by(Document.id.desc()).limit(1)
        )
        if last and rid < last.body["round"]:
            raise ValueError("Official round went backwards; operator review required")
        db.add(Document(kind="official-round", name=f"round-{rid}", body=value))
    return value


class OrganizerToken(BaseModel):
    name: str = Field(default="organizer-api", pattern=r"^[A-Za-z0-9_-]{1,80}$")
    value: str = Field(min_length=64, max_length=64)

    @field_validator("value")
    @classmethod
    def safe_token(cls, value):
        if any(ord(c) < 33 or ord(c) > 126 for c in value):
            raise ValueError(
                "Token contains whitespace/control characters. Literal PEM prefixes cannot be used as Bearer tokens; clarify the organizer rule. No normalization is performed."
            )
        return value


@router.post("/token")
def store_organizer_token(body: OrganizerToken, user=Depends(require("settings"))):
    with DB.begin() as db:
        record = db.scalar(select(Document).where(Document.kind == "secrets", Document.name == body.name))
        value = {"ciphertext": encrypt(body.value), "type": "official-token"}
        if record:
            record.body, record.updated = value, now()
        else:
            db.add(Document(kind="secrets", name=body.name, body=value))
    event("organizer-token", "API token stored; full private SSH key was not accepted", user.name)
    return {"name": body.name, "length": 64, "stored": True}


class DaySetup(BaseModel):
    round_url: str = Field(max_length=2048)
    submit_url: str = Field(max_length=2048)
    official_cidrs: list[str] = []
    game_cidrs: list[str] = []
    game_origins: list[str] = []
    game_tcp: list[Address] = []
    game_services: list[GameService] = []
    protected_cidrs: list[str] = []
    token_secret: str = "organizer-api"
    flag_pattern: str = Field(default="", max_length=500)
    round_result_path: str = ""
    round_fields: dict[str, str] = {}
    submission_result_path: str = ""
    accepted: list[str] = []
    rejected: list[str] = []
    timestamp_unit: str = Field(default="seconds", pattern="^(seconds|milliseconds|iso8601)$")


def prepare_config(body, cfg):
    origins = []
    api_cidrs = list(body.official_cidrs)
    for url in (body.round_url, body.submit_url):
        origin = origin_of(url)
        p = urlsplit(url)
        if "%" in p.path or ".." in p.path:
            raise ValueError("Enter exact documented endpoint URLs with plain paths")
        if origin not in origins:
            origins.append(origin)
        try:
            address = ipaddress.ip_address(p.hostname)
            prefix = f"{address}/{address.max_prefixlen}"
            if prefix not in api_cidrs:
                api_cidrs.append(prefix)
        except ValueError:
            if not body.official_cidrs:
                raise ValueError(
                    "API hostnames require pinned official_cidrs from the organizer or operator DNS review"
                )
    # Keep paths supplied by the operator, never manufacture organizer paths.
    endpoints = {
        "round": Endpoint(
            origin=origin_of(body.round_url),
            path=urlsplit(body.round_url).path or "/",
            query=urlsplit(body.round_url).query,
            method="GET",
            result_path=body.round_result_path,
            field_map=body.round_fields,
        ),
        "submit": Endpoint(
            origin=origin_of(body.submit_url),
            path=urlsplit(body.submit_url).path or "/",
            query=urlsplit(body.submit_url).query,
            method="POST",
            flag_field="flag",
            result_path=body.submission_result_path,
            accepted=body.accepted,
            rejected=body.rejected,
        ),
    }
    value = cfg.model_dump()
    value.update(
        base_url=origins[0],
        official_origins=origins,
        official_cidrs=api_cidrs,
        allowed_cidrs=body.game_cidrs,
        allowed_origins=body.game_origins,
        allowed_tcp=[a.model_dump() for a in body.game_tcp],
        game_services=[s.model_dump() for s in body.game_services],
        protected_cidrs=body.protected_cidrs,
        token_secret=body.token_secret,
        auth="bearer",
        auth_header="Authorization",
        docs_url="operator-configured: game-day API URLs",
        api_verified=True,
        flag_pattern=body.flag_pattern,
        flag_ttl_rounds=1,
        endpoints={k: v.model_dump() for k, v in endpoints.items()},
        clock_source="official",
        api_timestamp_unit=body.timestamp_unit,
        auto_submit=False,
        auto_sync_seconds=0,
        ai_enabled=False,
    )
    return Settings.model_validate(value)


@router.post("/configure")
async def configure(body: DaySetup, user=Depends(require("settings"))):
    from .operations import workflows
    from .runner import runner

    if runner.tasks or workflows.tasks or gate.active:
        raise HTTPException(409, "Stop active operations before changing game-day boundaries")
    cfg = prepare_config(body, settings())
    save_settings(cfg)
    with DB.begin() as db:
        for previous in db.scalars(select(Document).where(Document.kind == "official-round")):
            previous.kind = "archived-round"
    event("game-day-setup", "Live boundaries saved; automation remains paused until activation", user.name)
    return {
        "saved": True,
        "automation_enabled": False,
        "endpoint_names": list(cfg.endpoints),
        "official_origins": list(official_origins(cfg)),
    }


@router.post("/probe-round")
async def probe_round(user=Depends(require("settings"))):
    from .network import mapped
    from .redaction import redact

    cfg = settings()
    ep = cfg.endpoints.get("round")
    if not ep or ep.method != "GET":
        raise ValueError("Configure the published GET round endpoint")
    response = await gate.details("GET", endpoint_url(cfg, ep), official=True)
    if response.status >= 400:
        return {
            "http_status": response.status,
            "clock_valid": False,
            "preview": "",
            "error": "Round API rejected the request; check credentials and the exact published URL",
        }
    raw = json.loads(response.data)
    preview = redact(json.dumps(raw, ensure_ascii=False, indent=2))[:24000]
    value = mapped(raw, ep.result_path)
    if ep.field_map:
        value = {key: mapped(value, path) for key, path in ep.field_map.items()}
    try:
        record_round(value, cfg)
        valid, error = True, ""
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        valid, error = False, str(exc)[:200]
    return {
        "http_status": response.status,
        "preview": preview,
        "clock_valid": valid,
        "error": error,
        "clock": clock(cfg),
    }


def readiness_report():
    cfg = settings()
    from .bridge import bridge
    from .policy import public_policy

    with DB() as db:
        secret = db.scalar(
            select(Document).where(Document.kind == "secrets", Document.name == cfg.token_secret)
        )
        services = [s for s in db.scalars(select(Document).where(Document.kind == "services"))]
    token_ok = False
    if secret and secret.body.get("type", "token") in ("token", "official-token"):
        value = decrypt(secret.body["ciphertext"])
        token_ok = len(value) == 64 and all(32 < ord(c) < 127 for c in value)
    current = clock(cfg)
    submit = cfg.endpoints.get("submit")
    checks = [
        {"id": "live_mode", "ok": cfg.mode == "live", "label": "Live mode selected"},
        {"id": "scope", "ok": bool(cfg.allowed_cidrs), "label": "Game scope declared"},
        {
            "id": "api",
            "ok": cfg.api_verified
            and bool(cfg.docs_url)
            and "round" in cfg.endpoints
            and submit is not None
            and bool(submit.path)
            and submit.method == "POST",
            "label": "Published API URLs configured",
        },
        {"id": "token", "ok": token_ok, "label": "64-character header-safe organizer token"},
        {"id": "format", "ok": bool(cfg.flag_pattern), "label": "Real flag regex configured"},
        {
            "id": "mapping",
            "ok": bool(submit and submit.accepted and submit.rejected),
            "label": "Accepted/rejected response mapping configured",
        },
        {
            "id": "clock",
            "ok": cfg.clock_source == "official" and not current.get("stale") and current["running"],
            "label": "Fresh authoritative round timing",
        },
        {
            "id": "policy",
            "ok": not public_policy()["ai_allowed"] and not cfg.ai_enabled and cfg.flag_ttl_rounds == 1,
            "label": "No LLM; flags expire in their round",
        },
        {"id": "emergency", "ok": not cfg.emergency, "label": "Emergency Stop cleared"},
    ]
    return {
        "queue_ready": all(c["ok"] for c in checks),
        "checks": checks,
        "clock": current,
        "policy": public_policy(),
        "own_live_services": len(services),
        "bridge_ready": bridge.server is not None,
        "active_network_capabilities": len(bridge.capabilities),
        "auto_submit": cfg.auto_submit,
        "auto_sync_seconds": cfg.auto_sync_seconds,
    }


@router.get("/readiness")
def readiness(user=Depends(require("read"))):
    return readiness_report()


@router.post("/activate")
def activate(user=Depends(require("settings"))):
    report = readiness_report()
    failed = [c["id"] for c in report["checks"] if not c["ok"]]
    if failed:
        raise HTTPException(409, "Resolve readiness blockers: " + ", ".join(failed))
    cfg = settings()
    cfg.auto_submit = True
    cfg.auto_sync_seconds = 10
    if cfg.backup_interval_rounds == 0:
        cfg.backup_interval_rounds = 6
    with DB.begin() as db:
        for service in db.scalars(select(Document).where(Document.kind == "services")):
            if (service.body.get("url") or service.body.get("tcp")) and not service.body.get(
                "health_interval_seconds"
            ):
                service.body = {**service.body, "health_interval_seconds": 15}
    save_settings(cfg)
    from .flags import wake_dispatcher

    wake_dispatcher()
    event(
        "automation-activated",
        "Automatic flag dispatch and official round synchronization enabled; patch deployments still require manual approval",
        user.name,
    )
    return {"activated": True, "auto_submit": True, "auto_sync_seconds": 10}


@router.get("/sdk/{language}")
def sdk_files(language: str, user=Depends(require("read"))):
    import os
    from pathlib import Path

    root = Path(os.getenv("CENTER_SDK_DIR", str(Path(__file__).resolve().parents[2] / "sdk")))
    files = {
        "python": ["adcc.py"],
        "javascript": ["adcc.mjs"],
        "bash": ["adcc.py", "adcc_cli.py"],
        "go": ["adcc.go"],
    }.get(language)
    if not files:
        raise ValueError("Unsupported SDK language")
    return {"files": {name: (root / name).read_text() for name in files}}


class APILookup(BaseModel):
    urls: list[str] = Field(max_length=2)


@router.post("/resolve-api")
async def resolve_api(body: APILookup, user=Depends(require("settings"))):
    import asyncio
    import socket

    from .network import safe_ip

    result = []
    for url in body.urls:
        origin = origin_of(url)
        host = urlsplit(origin).hostname
        try:
            addresses = [str(safe_ip(host))]
        except ValueError:
            async with asyncio.timeout(5):
                answers = await asyncio.get_running_loop().getaddrinfo(
                    host,
                    urlsplit(origin).port or (443 if origin.startswith("https:") else 80),
                    type=socket.SOCK_STREAM,
                )
            addresses = sorted({str(safe_ip(entry[4][0])) for entry in answers})[:32]
        result.extend(f"{value}/{ipaddress.ip_address(value).max_prefixlen}" for value in addresses)
    event("api-address-review", "Resolved configured API host addresses", user.name)
    return {
        "cidrs": list(dict.fromkeys(result)),
        "requests_to_api": 0,
        "note": "API host addresses resolved; no HTTP requests sent",
    }


def explicit_verdict(value):
    """Recognize only explicit canonical verdicts; HTTP 200 is never acceptance."""
    found = []

    def visit(node, depth=0):
        if depth > 3:
            return
        if isinstance(node, str) and node.lower() in {"accepted", "rejected"}:
            found.append(node.lower())
        elif isinstance(node, dict):
            for key in ("status", "verdict", "result", "data"):
                if key in node:
                    visit(node[key], depth + 1)

    visit(value)
    return found[0] if len(found) == 1 else None


def round_layout(value):
    """Infer only an unambiguous object containing the required canonical fields."""
    found = []

    def visit(node, path="", depth=0):
        if not isinstance(node, dict) or depth > 3:
            return
        if {"round", "server_time"}.issubset(node) and (
            {"starts_at", "ends_at"}.issubset(node) or "remaining_seconds" in node
        ):
            found.append((path, node))
        for key in ("data", "result", "round_info"):
            if key in node:
                visit(node[key], f"{path}.{key}".strip("."), depth + 1)

    visit(value)
    if len(found) != 1:
        raise ValueError("Не вдалося прочитати час раунду. Відкрий додаткові налаштування API.")
    path, node = found[0]
    stamp = node["server_time"]
    unit = "iso8601" if isinstance(stamp, str) and "T" in stamp else "seconds"
    if unit == "seconds" and float(stamp) > 100_000_000_000:
        unit = "milliseconds"
    return path, unit, node


class SimpleSetup(BaseModel):
    round_url: str = Field(default="", max_length=2048)
    submit_url: str = Field(default="", max_length=2048)
    token: str = Field(default="", max_length=64)
    flag_pattern: str = Field(default="", max_length=500)
    use_practice: bool = False


def practice_profile():
    import os
    from pathlib import Path

    path = os.getenv("CENTER_PRACTICE_PROFILE")
    if not path:
        return None
    source = Path(path)
    if source.stat().st_size > 16384:
        raise ValueError("Навчальні дані завеликі")
    return SimpleSetup.model_validate_json(source.read_text())


@router.get("/simple-setup")
def simple_setup_info(user=Depends(require("settings"))):
    # Never return the training token through a readable settings endpoint.
    return {"practice_available": practice_profile() is not None}


@router.post("/connect")
async def simple_connect(body: SimpleSetup, user=Depends(require("settings"))):
    from .operations import workflows
    from .runner import runner

    if runner.tasks or workflows.tasks or gate.active:
        raise HTTPException(409, "Зачекай, поки завершиться поточна перевірка")
    if body.use_practice:
        body = practice_profile()
        if body is None:
            raise HTTPException(404, "Навчальні дані доступні лише на полігоні")
    token = OrganizerToken(value=body.token) if body.token else None
    old = settings()
    addresses = await resolve_api(APILookup(urls=[body.round_url, body.submit_url]), user)
    setup = DaySetup(
        round_url=body.round_url,
        submit_url=body.submit_url,
        official_cidrs=addresses["cidrs"],
        game_cidrs=old.allowed_cidrs,
        game_origins=old.allowed_origins,
        game_tcp=old.allowed_tcp,
        game_services=old.game_services,
        protected_cidrs=old.protected_cidrs,
        flag_pattern=body.flag_pattern or old.flag_pattern,
        accepted=["accepted"],
        rejected=["rejected"],
    )
    # Validate everything before saving credentials or changing boundaries.
    cfg = prepare_config(setup, old)
    cfg.endpoints["submit"].detect_verdict = True
    if token:
        store_organizer_token(token, user)
    await configure(setup, user)
    save_settings(cfg)
    fields = {"round_url": body.round_url, "submit_url": body.submit_url, "flag_pattern": cfg.flag_pattern}
    try:
        response = await gate.details("GET", body.round_url, official=True)
        if response.status >= 400:
            raise ValueError("Організатор не прийняв запит. Перевір адреси й токен.")
        path, unit, data = round_layout(json.loads(response.data))
        cfg.endpoints["round"].result_path = path
        cfg.api_timestamp_unit = unit
        record_round(data, cfg)
        cfg.auto_sync_seconds = 10
        save_settings(cfg)
    except (ValueError, TypeError, KeyError, OverflowError) as exc:
        return {**fields, "saved": True, "activated": False, "message": str(exc)[:240]}
    report = readiness_report()
    if report["queue_ready"]:
        activate(user)
        message = "Готово. Знайдені флаги здаватимуться автоматично."
    else:
        missing = [c["id"] for c in report["checks"] if not c["ok"]]
        labels = {
            "format": "формат флага (коли його оголосять)",
            "scope": "IP суперника — введи його у «Перевірити IP»",
            "token": "токен команди",
        }
        message = "Дані збережено. Ще потрібно: " + ", ".join(labels.get(k, k) for k in missing)
        message += ". Потім знову натисни «Підключити здачу флагів»."
    return {**fields, "saved": True, "activated": report["queue_ready"], "message": message}
