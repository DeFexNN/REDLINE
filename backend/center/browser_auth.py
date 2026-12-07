"""User-driven browser sign-in and encrypted cookie import for native tools."""

import asyncio
import json
import os
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from .db import DB, Document, Run
from .native_scanners import ScanInput, launch_scan, recent_urls
from .preparation import scoped_target, target_url
from .runner import runner
from .scanner_auth import load, parse_header, remove, save
from .security import require

router = APIRouter(
    prefix="/api/scanners/auth", dependencies=[Depends(require("network")), Depends(require("scripts"))]
)


class Address(BaseModel):
    host: str = Field(max_length=253)
    port: int = Field(ge=1, le=65535)


class CookieInput(Address):
    cookie: str = Field(max_length=32768)


def service(host, port):
    with DB() as db:
        target = next(
            (
                d
                for d in db.scalars(select(Document).where(Document.kind == "targets"))
                if d.body.get("host") == host and d.body.get("port") == port and d.body.get("enabled")
            ),
            None,
        )
    if not target:
        raise HTTPException(422, "Спочатку знайди цей сервіс скануванням IP")
    target = scoped_target(target.id)
    if target.body["protocol"] not in ("http", "https"):
        raise HTTPException(422, "Кукі працюють лише для вебсервісів")
    return target, target_url(target.body).rstrip("/")


@router.get("")
async def status(host: str, port: int, user=Depends(require("read"))):
    _, origin = service(host, port)
    cookies, meta = load(origin)
    code, _, _ = await runner.docker("image", "inspect", "adcc-worker-browser:local")
    with DB() as db:
        rows = db.execute(
            select(Document, Run)
            .join(Run, Run.document_id == Document.id)
            .where(Document.kind == "scanner-browsers")
            .order_by(Run.id.desc())
            .limit(20)
        ).all()
        active = next(
            (
                {"run_id": r.id, "status": r.status}
                for d, r in rows
                if d.body.get("host") == host
                and d.body.get("port") == port
                and d.body.get("owner_id") == user.id
                and r.status in ("Queued", "Running")
            ),
            None,
        )
    return {
        "configured": bool(cookies),
        "count": len(cookies),
        **meta,
        "browser_ready": code == 0 and bool(os.getenv("CENTER_BROWSER_WAYLAND_SOCKET")),
        "browser": active,
        "nuclei_total_seconds": 105,
        "nuclei_request_seconds": 5,
    }


@router.post("")
def store(body: CookieInput):
    _, origin = service(body.host, body.port)
    return save(origin, parse_header(origin, body.cookie))


@router.delete("")
def clear(host: str, port: int):
    _, origin = service(host, port)
    remove(origin)
    return {"configured": False, "count": 0}


@router.post("/browser")
async def start_browser(body: Address, user=Depends(require("scripts"))):
    from .bridge import bridge
    from .config import settings

    if settings().emergency:
        raise HTTPException(409, "Перевірки зупинено")
    _, origin = service(body.host, body.port)
    if (body.host, body.port) in bridge.leases:
        raise HTTPException(409, "Спочатку зупини перевірку цього сервісу")
    if not os.getenv("CENTER_BROWSER_WAYLAND_SOCKET"):
        raise HTTPException(409, "Окремий браузер не налаштовано. Можна вставити кукі вручну.")
    code, _, _ = await runner.docker("image", "inspect", "adcc-worker-browser:local")
    if code:
        raise HTTPException(409, "Спочатку встанови браузер: scripts/build-browser.sh")
    sdk = Path(os.getenv("CENTER_SDK_DIR", str(Path(__file__).resolve().parents[2] / "sdk")))
    script = Document(
        kind="scanner-browsers",
        name=f"Вхід · {body.host}:{body.port}",
        body={
            "language": "python",
            "entrypoint": "main.py",
            "collect_flags": False,
            "files": {
                "main.py": (Path(__file__).parent / "scanner_worker/browser.py").read_text(),
                "adcc.py": (sdk / "adcc.py").read_text(),
            },
            "host": body.host,
            "port": body.port,
            "owner_id": user.id,
        },
    )
    with DB.begin() as db:
        db.add(script)
        db.flush()
        did = script.id
    with DB() as db:
        rid = runner.launch(
            db.get(Document, did),
            {
                "native_browser": True,
                "network_enabled": True,
                "preparation": True,
                "target": {"host": body.host, "port": body.port},
                "browser_origin": origin,
                "timeout": 1200,
                "memory_mb": 1024,
                "cpus": 1,
                "args": [json.dumps({"url": origin + "/"})],
            },
        )
    return {"run_id": rid}


@router.post("/browser/{rid}/save")
async def capture(rid: int, user=Depends(require("scripts"))):
    with DB() as db:
        run = db.get(Run, rid)
        doc = db.get(Document, run.document_id) if run else None
        if not doc or doc.kind != "scanner-browsers" or doc.body.get("owner_id") != user.id:
            raise HTTPException(404, "Це вікно браузера не знайдено")
        host, port = doc.body["host"], doc.body["port"]
    _, origin = service(host, port)
    try:
        await runner.write_input(rid, "save\n")
        task = runner.tasks.get(rid)
        if task:
            await asyncio.wait_for(asyncio.shield(task), 25)
    except (ValueError, TimeoutError):
        raise HTTPException(409, "Не вдалося зберегти. Відкрий браузер, увійди й повтори.") from None
    cookies, meta = load(origin)
    if not cookies or meta.get("source_run_id") != rid:
        raise HTTPException(409, "Кукі не отримано. Відкрий браузер і спочатку увійди на сайт.")
    job = await launch_scan(
        ScanInput(engine="sqlmap", host=host, port=port), seeds=recent_urls(Address(host=host, port=port))
    )
    return {"saved": True, "count": len(cookies), **job}
