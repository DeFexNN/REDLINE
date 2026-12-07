"""Launch genuine scanner binaries in the existing scoped worker sandbox."""

import asyncio
import json
import os
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select

from .config import settings
from .db import DB, Document
from .network import validate_url
from .preparation import scoped_target, target_url
from .runner import runner
from .security import require

router = APIRouter(prefix="/api/scanners")


class ScanInput(BaseModel):
    engine: Literal["httpx", "katana", "sqlmap", "nuclei"]
    host: str = Field(max_length=253)
    port: int = Field(ge=1, le=65535)


@router.get("/status")
async def status(user=Depends(require("read"))):
    code, _, _ = await runner.docker("image", "inspect", "adcc-worker-scanners:local")
    return {
        "ready": code == 0,
        "engines": ["httpx", "katana", "sqlmap", "nuclei"],
        "burp": "Community має ручні інструменти; автоматичний сканер потребує Professional або DAST.",
        "protocols": ["http", "https"],
        "duration_seconds": 120,
    }


@router.post("/run")
async def launch(body: ScanInput, user=Depends(require("scripts")), network=Depends(require("network"))):
    return await launch_scan(body, seeds=recent_urls(body))


async def launch_scan(body: ScanInput, seeds=None):
    if settings().emergency:
        raise HTTPException(409, "Увімкнено зупинку перевірок")
    with DB() as db:
        candidates = db.scalars(select(Document).where(Document.kind == "targets")).all()
        target_id = next(
            (
                t.id
                for t in candidates
                if t.body.get("host") == body.host
                and t.body.get("port") == body.port
                and t.body.get("enabled")
            ),
            None,
        )
    if target_id is None:
        raise HTTPException(422, "Спочатку знайди цей сервіс скануванням IP")
    target = scoped_target(target_id)
    if target.body.get("protocol") not in ("http", "https"):
        raise HTTPException(422, "Готові інструменти перевіряють вебсервіси HTTP та HTTPS.")
    from .bridge import bridge

    if (body.host, body.port) in bridge.leases:
        raise HTTPException(409, "Спочатку заверши вхід або зупини перевірку цього сервісу")
    url = target_url(target.body)
    validate_url(url, settings())
    code, _, _ = await runner.docker("image", "inspect", "adcc-worker-scanners:local")
    if code:
        raise HTTPException(409, "Інструменти ще не встановлено: потрібен scripts/build-scanners.sh")
    worker = (Path(__file__).parent / "scanner_worker" / "main.py").read_text()
    sdk_root = Path(os.getenv("CENTER_SDK_DIR", str(Path(__file__).resolve().parents[2] / "sdk")))
    script = Document(
        kind="scanner-jobs",
        name=f"{body.engine} · {body.host}:{body.port}",
        body={
            "language": "python",
            "entrypoint": "main.py",
            "collect_flags": False,
            "files": {
                "main.py": worker,
                "adcc.py": (sdk_root / "adcc.py").read_text(),
                "seed-urls.json": json.dumps(seeds or []),
                "report_parser.py": (Path(__file__).parent / "scanner_worker/report_parser.py").read_text(),
            },
            "engine": body.engine,
            "url": url,
            "seed_count": len(seeds or []),
            "target_id": target_id,
            "host": body.host,
            "port": body.port,
        },
    )
    with DB.begin() as db:
        db.add(script)
        db.flush()
        script_id = script.id
    # scanner-jobs are immutable through the public scripts API. The privileged
    # worker image can only be selected here, never by public RunOptions.
    with DB() as db:
        script = db.get(Document, script_id)
        rid = runner.launch(
            script,
            {
                "native_scanner": True,
                "auth_origin": url.rstrip("/"),
                "network_enabled": True,
                "preparation": True,
                "target": {"host": body.host, "port": body.port},
                "timeout": 120,
                "memory_mb": 512,
                "cpus": 1,
                "args": [json.dumps({"engine": body.engine, "url": url})],
            },
        )
    runner.tasks[rid].add_done_callback(lambda _: finalize_run(rid))
    return {"run_id": rid, "engine": body.engine}


async def assess_native(item, publish):
    """Native tools replace handwritten vulnerability checks in the main scan."""
    from .db import Run, now

    state = {"status": "Running", "native_runs": [], "flags_new": 0, "checks": []}
    item["assessment"] = state
    publish()
    if item.get("protocol") not in ("http", "https"):
        state.update(status="Skipped", detail="Це не вебсервіс HTTP/HTTPS — вебінструменти пропущено.")
        publish()
        return
    try:
        seeds = []
        for engine in ("httpx", "katana", "sqlmap", "nuclei"):
            job = await launch_scan(
                ScanInput(engine=engine, host=item["host"], port=item["port"]), seeds=seeds
            )
            rid = job["run_id"]
            entry = {**job, "status": "Running"}
            state["native_runs"].append(entry)
            state["detail"] = f"Працює {engine}. Відповідь можна відкрити вже зараз."
            publish()
            task = runner.tasks.get(rid)
            if task:
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    await runner.stop(rid)
                    raise
            with DB() as db:
                entry["status"] = db.get(Run, rid).status
            if engine == "httpx":
                item["native_fingerprint"] = fingerprint(rid)
            combined = list(dict.fromkeys([*seeds, *discovered_urls(rid, item)]))
            state["handoff_truncated"] = max(state.get("handoff_truncated", 0), max(0, len(combined) - 200))
            seeds = combined[:200]
            state["discovered_urls"] = seeds
            publish()
        state.update(
            status="Complete", detail="Інструменти завершили роботу. Результати — у відповідях.", ended=now()
        )
    except asyncio.CancelledError:
        for entry in state["native_runs"]:
            if entry["status"] == "Running":
                entry["status"] = "Cancelled"
        state.update(status="Cancelled", detail="Перевірку зупинено.")
        raise
    except Exception as exc:
        from .redaction import redact

        state.update(status="Failed", detail=redact(str(exc))[:250])
    finally:
        if (
            state.get("handoff_truncated")
            or any(r["status"] not in ("Succeeded",) for r in state["native_runs"])
        ) and state["status"] == "Complete":
            state.update(
                status="Partial", detail="Частина перевірок не завершилась. Подивись відповіді інструментів."
            )
        publish()


@router.get("/jobs")
def jobs(user=Depends(require("read"))):
    from .db import Run

    with DB() as db:
        rows = db.execute(
            select(Document, Run)
            .join(Run, Run.document_id == Document.id)
            .where(Document.kind == "scanner-jobs")
            .order_by(Run.id.desc())
            .limit(200)
        ).all()
        return [
            {
                "engine": d.body["engine"],
                "host": d.body.get("host"),
                "port": d.body.get("port"),
                "run_id": r.id,
                "status": r.status,
                "detail": d.body.get("summary", {}).get("detail", ""),
                "requests": d.body.get("summary", {}).get("requests"),
            }
            for d, r in rows
        ]


def discovered_urls(rid, item):
    """Read structured tool output; never infer paths or execute a homegrown probe."""
    from urllib.parse import urlsplit

    from .security import decrypt

    with DB() as db:
        doc = db.scalar(select(Document).where(Document.kind == "run-stdout", Document.name == str(rid)))
        output = decrypt(doc.body["ciphertext"]) if doc else ""
    urls = []
    for line in output.splitlines():
        try:
            row = json.loads(line)
            if not isinstance(row, dict) or row.get("redline_artifact") != "url":
                continue
            url = row["url"]
            p = urlsplit(url)
            if (
                len(url) > 1024
                or p.hostname != item["host"]
                or (p.port or (443 if p.scheme == "https" else 80)) != item["port"]
            ):
                continue
            validate_url(url, settings())
            urls.append(url)
        except (ValueError, KeyError, TypeError):
            continue
    return list(dict.fromkeys(urls))


def recent_urls(body):
    from .db import Run

    with DB() as db:
        records = db.execute(
            select(Document, Run.id)
            .join(Run, Run.document_id == Document.id)
            .where(
                Document.kind == "scanner-jobs",
                Document.body["host"].as_string() == body.host,
                Document.body["port"].as_integer() == body.port,
            )
            .order_by(Run.id.desc())
            .limit(20)
        ).all()
    urls = []
    for doc, rid in records:
        if doc.body.get("host") == body.host and doc.body.get("port") == body.port:
            urls.extend(discovered_urls(rid, {"host": body.host, "port": body.port}))
    return list(dict.fromkeys(urls))[:200]


def fingerprint(rid):
    from .redaction import redact
    from .security import decrypt

    with DB() as db:
        doc = db.scalar(select(Document).where(Document.kind == "run-stdout", Document.name == str(rid)))
        output = decrypt(doc.body["ciphertext"]) if doc else ""
    for line in output.splitlines():
        try:
            row = json.loads(line)
            if isinstance(row, dict) and "status_code" in row and row.get("url"):
                return {
                    "server": redact(str(row.get("webserver", "")))[:200],
                    "title": redact(str(row.get("title", "")))[:200],
                    "status": row["status_code"],
                    "technologies": [redact(str(t))[:100] for t in row.get("tech", [])[:30]],
                }
        except (ValueError, TypeError):
            continue
    return {}


def finalize_run(rid):
    """Keep an interrupted scanner distinct from a completed negative result."""
    from .db import Run
    from .security import decrypt

    with DB.begin() as db:
        run = db.get(Run, rid)
        if not run:
            return
        doc = db.get(Document, run.document_id)
        if not doc or doc.kind != "scanner-jobs":
            return
        captured = db.scalar(select(Document).where(Document.kind == "run-stdout", Document.name == str(rid)))
        output = decrypt(captured.body["ciphertext"]) if captured else ""
        counters = {}
        for line in output.splitlines():
            try:
                row = json.loads(line)
                if isinstance(row, dict) and row.get("engine") == doc.body["engine"] and "requests" in row:
                    counters = {
                        key: row[key] for key in ("requests", "proxy_errors", "exit_code") if key in row
                    }
            except (ValueError, TypeError):
                continue
        partial = run.status != "Cancelled" and (
            run.status == "TimedOut" or (run.exit_code == 2 and "PARTIAL:" in output)
        )
        auth_blocked = (
            doc.body["engine"] == "sqlmap"
            and run.status == "Succeeded"
            and ("not authorized" in output.lower() or "403 (Forbidden)" in output)
        )
        if partial:
            run.status = "Partial"
            detail = "Час перевірки вийшов. Результат частковий."
        elif auth_blocked:
            run.status = "Partial"
            detail = "Частина адрес потребує входу (HTTP 401/403). sqlmap пропустив ці перевірки."
        elif run.status == "Succeeded":
            detail = "Інструмент завершив роботу. Знайдене дивись у відповіді."
        elif run.status == "Cancelled":
            detail = "Перевірку зупинено."
        else:
            detail = "Інструмент не завершив перевірку. Причина — у відповіді."
        if "requests" in counters:
            detail += f" Виконано запитів: {counters['requests']}."
        doc.body = {**doc.body, "summary": {**counters, "detail": detail, "status": run.status}}


@router.get("/jobs/{rid}/report")
def report(rid: int, user=Depends(require("read"))):
    from .db import Run
    from .redaction import redact
    from .scanner_worker.report_parser import parse_report
    from .security import decrypt

    with DB() as db:
        run = db.get(Run, rid)
        doc = db.get(Document, run.document_id) if run else None
        if not doc or doc.kind != "scanner-jobs":
            raise HTTPException(404, "Звіт не знайдено")
        captured = db.scalar(select(Document).where(Document.kind == "run-stdout", Document.name == str(rid)))
        output = decrypt(captured.body["ciphertext"]) if captured else run.output
        summary = doc.body.get("summary", {})
        result = parse_report(
            doc.body["engine"], output + "\n" + run.error, run.status, summary.get("detail", ""), summary
        )
        try:
            seeds = json.loads(doc.body.get("files", {}).get("seed-urls.json", "[]"))
        except (ValueError, TypeError):
            seeds = []
        result["input_urls"] = list(
            dict.fromkeys(
                [
                    *(u for u in seeds if isinstance(u, str)),
                    *([doc.body["url"]] if doc.body.get("url") else []),
                ]
            )
        )[:200]
        result.update(
            run_id=rid,
            host=doc.body.get("host"),
            port=doc.body.get("port"),
            started=run.started,
            ended=run.ended,
        )

    def scrub(value):
        if isinstance(value, str):
            return redact(value)
        if isinstance(value, list):
            return [scrub(v) for v in value]
        if isinstance(value, dict):
            return {k: scrub(v) for k, v in value.items()}
        return value

    return scrub(result)
