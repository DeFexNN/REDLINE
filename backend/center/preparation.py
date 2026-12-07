"""Bounded service discovery, offline tool imports and deterministic script matching."""

import asyncio
import ipaddress
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from defusedxml import ElementTree
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select

from .config import clock, settings
from .db import DB, Document, Version, now, serialize
from .fleet import get_document
from .handbook import search_articles
from .network import BudgetExhausted, gate, validate_address, validate_ip, validate_url
from .operations import event
from .redaction import redact
from .security import require

router = APIRouter(prefix="/api/preparation")
scan_tasks = {}
TEMPLATES = [
    {
        "id": "http-response",
        "name": "HTTP response → flag parser",
        "protocols": ["http", "https"],
        "description": "Один GET відомого шляху. Вивід проходить regex Flag Manager; жодної генерації payload.",
    },
    {
        "id": "json-field",
        "name": "JSON field → flag parser",
        "protocols": ["http", "https"],
        "description": "Один GET та читання вказаного JSON-поля. Шлях задається за реальною відповіддю.",
    },
    {
        "id": "tcp-banner",
        "name": "TCP banner / protocol observation",
        "protocols": ["tcp"],
        "description": "З'єднання і читання банера без відправлення payload, не експлуатація.",
    },
]


def scoped_target(did, cfg=None):
    cfg = cfg or settings()
    target = get_document(did, "targets")
    b = target.body
    validate_ip(b["host"], cfg)
    rule = next(
        (
            r
            for r in cfg.game_services
            if r.name == b["service"] and r.port == b["port"] and r.protocol == b["protocol"]
        ),
        None,
    )
    if not b.get("enabled") or not rule:
        raise ValueError("Target is disabled or no longer matches the declared game service")
    return target


def target_url(body, path="/"):
    host = f"[{body['host']}]" if ":" in body["host"] else body["host"]
    return f"{body['protocol']}://{host}:{body['port']}" + path


def relative_http_path(value):
    parsed = urlsplit(value)
    if (
        not value.startswith("/")
        or value.startswith("//")
        or parsed.scheme
        or parsed.netloc
        or parsed.fragment
        or "\\" in value
        or any(ord(c) < 32 for c in value)
    ):
        raise ValueError("Enter a relative service path beginning with /, optionally with query")
    return value


def observe_header(value):
    match = re.search(r"([A-Za-z][A-Za-z0-9_. -]{0,50})[/ ]([0-9][A-Za-z0-9._+-]{0,50})", value)
    return (match.group(1).strip(), match.group(2)) if match else (value[:80], "")


def persist_observation(target_id, data):
    with DB.begin() as db:
        doc = db.get(Document, target_id)
        doc.body = {**doc.body, "observation": {**data, "checked": now()}}
        doc.updated = now()


class ScanInput(BaseModel):
    target_ids: list[int] = Field(min_length=1, max_length=32)
    path: str = Field(default="/", max_length=2048)


@router.post("/scan")
async def start_scan(body: ScanInput, user=Depends(require("network"))):
    cfg, current = settings(), clock()
    if cfg.emergency or not current["running"] or current.get("stale"):
        raise HTTPException(409, "A fresh active round and cleared Emergency Stop are required")
    if scan_tasks:
        raise HTTPException(409, "A discovery batch is already running")
    path = relative_http_path(body.path)
    targets = [scoped_target(did, cfg) for did in dict.fromkeys(body.target_ids)]
    for target in targets:
        if now() - target.body.get("observation", {}).get("checked", 0) < 60:
            raise HTTPException(
                429, "Target was checked less than 60 seconds ago; use its current observation"
            )
    with DB.begin() as db:
        doc = Document(
            kind="discovery-jobs",
            name="Service discovery",
            body={
                "status": "Running",
                "targets": [d.id for d in targets],
                "completed": 0,
                "round": current["round"],
                "started": now(),
                "results": [],
            },
        )
        db.add(doc)
        db.flush()
        jid = doc.id

    async def perform():
        task = asyncio.current_task()
        results = []
        gate.active.add(task)
        final = "Succeeded"
        try:
            for target in targets:
                latest = clock()
                if (
                    settings().emergency
                    or latest.get("stale")
                    or not latest["running"]
                    or latest["round"] != current["round"]
                ):
                    final = "Paused"
                    break
                scoped_target(target.id)
                b = target.body
                from .bridge import bridge

                key = (b["host"], b["port"])
                if key in bridge.leases:
                    results.append(
                        {
                            "target_id": target.id,
                            "state": "Busy",
                            "detail": "An active script owns this target",
                        }
                    )
                    continue
                lease = f"discovery:{jid}"
                bridge.leases[key] = lease
                try:
                    if b["protocol"] in ("http", "https"):
                        response = await gate.details("GET", target_url(b, path))
                        banner = response.headers.get("server", "")
                        product, version = observe_header(banner)
                        text = response.data[:65536].decode("utf-8", errors="replace")
                        title = re.search(r"<title[^>]*>(.{0,200}?)</title>", text, re.I | re.S)
                        observation = {
                            "source": "http-headers",
                            "state": "Observed",
                            "status": response.status,
                            "product": product,
                            "version": version,
                            "banner": redact(banner)[:200],
                            "title": redact(title.group(1)) if title else "",
                            "path": path,
                            "requests": 1,
                        }
                    else:
                        banner = (await gate.tcp_exchange(b["host"], b["port"], b"", 4096)).decode(
                            "utf-8", errors="replace"
                        )
                        product, version = observe_header(banner.removeprefix("SSH-2.0-").strip())
                        observation = {
                            "source": "tcp-banner",
                            "state": "Observed",
                            "product": product,
                            "version": version,
                            "banner": redact(banner)[:200],
                            "requests": 1,
                        }
                    persist_observation(target.id, observation)
                    results.append({"target_id": target.id, **observation})
                except BudgetExhausted as exc:
                    final = "BudgetLimited"
                    results.append(
                        {"target_id": target.id, "state": "NotDispatched", "retry_after": exc.retry_after}
                    )
                    break
                except Exception as exc:
                    results.append({"target_id": target.id, "state": "Failed", "detail": type(exc).__name__})
                finally:
                    if bridge.leases.get(key) == lease:
                        bridge.leases.pop(key, None)
                    # A nested request removes itself from gate.active on exit.
                    gate.active.add(task)
                with DB.begin() as db:
                    job = db.get(Document, jid)
                    job.body = {**job.body, "completed": len(results), "results": results}
        except asyncio.CancelledError:
            final = "Cancelled"
        except Exception as exc:
            final = "Failed"
            results.append({"detail": type(exc).__name__})
        finally:
            gate.active.discard(task)
            with DB.begin() as db:
                job = db.get(Document, jid)
                job.body = {
                    **job.body,
                    "status": final,
                    "completed": len(results),
                    "results": results,
                    "ended": now(),
                }
            event("discovery", f"Batch #{jid}: {final}, {len(results)} target results", user.name)
            scan_tasks.pop(jid, None)

    scan_tasks[jid] = asyncio.create_task(perform())
    return {"job_id": jid, "targets": len(targets)}


@router.get("/scans")
def scans(user=Depends(require("read"))):
    with DB() as db:
        return [
            serialize(d)
            for d in db.scalars(
                select(Document)
                .where(Document.kind == "discovery-jobs")
                .order_by(Document.id.desc())
                .limit(20)
            )
        ]


@router.post("/scans/{jid}/cancel")
async def cancel_scan(jid: int, user=Depends(require("network"))):
    task = scan_tasks.get(jid)
    if task:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    return {"cancelled": bool(task)}


def parse_nmap(data):
    try:
        root = ElementTree.fromstring(data, forbid_entities=True, forbid_external=True)
    except Exception as exc:
        raise ValueError("Invalid or unsafe Nmap XML") from exc
    if root.tag != "nmaprun":
        raise ValueError("Expected nmaprun XML")
    results = []
    hosts = root.findall("host")
    if len(hosts) > 256:
        raise ValueError("At most 256 hosts per import")
    for host in hosts:
        address = next(
            (a.get("addr") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")), None
        )
        if not address:
            continue
        ipaddress.ip_address(address)
        for port in host.findall("ports/port"):
            state, service = port.find("state"), port.find("service")
            if state is None or state.get("state") != "open" or port.get("protocol") != "tcp":
                continue
            results.append(
                {
                    "host": address,
                    "port": int(port.get("portid", "0")),
                    "source": "nmap-xml",
                    "state": "Imported",
                    "product": service.get("product", "")[:120] if service is not None else "",
                    "version": service.get("version", "")[:120] if service is not None else "",
                    "service_name": service.get("name", "")[:80] if service is not None else "",
                    "cpe": [str(c.text or "")[:200] for c in service.findall("cpe")][:8]
                    if service is not None
                    else [],
                }
            )
            if len(results) > 512:
                raise ValueError("At most 512 open ports per import")
    return results


def parse_sqlmap(data):
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", data.decode("utf-8", errors="replace"))
    result = {"source": "sqlmap-log", "state": "Imported", "findings": [], "path": "/"}
    for field, pattern in (
        ("parameter", r"(?m)^\s*Parameter:\s*(.{1,120})$"),
        ("dbms", r"(?im)^.*?back-end DBMS:\s*(.{1,120})$"),
        ("web_technology", r"(?im)^.*?web application technology:\s*(.{1,120})$"),
    ):
        match = re.search(pattern, text)
        if match:
            result[field] = redact(match.group(1).strip())
    for match in re.finditer(r"(?m)^\s*(Type|Title):\s*(.{1,240})$", text):
        result["findings"].append({"field": match.group(1), "value": redact(match.group(2).strip())})
        if len(result["findings"]) >= 30:
            break
    # URL is never fetched; the caller must match it against the selected target.
    match = re.search(
        r"(?im)^\s*(?:\[.{0,30}?\]\s*)?(?:testing URL|target URL|URL)\s*[:=]\s*(https?://[^\s'\"]+)", text
    )
    if match:
        result["reported_url"] = match.group(1)[:2048]
    if not result["findings"] and not result.get("dbms") and not result.get("parameter"):
        raise ValueError("No recognizable sqlmap Parameter/Type/Title/DBMS fields")
    return result


@router.post("/import")
async def import_scan(
    format: str, target_id: int | None = None, file: UploadFile = File(...), user=Depends(require("network"))
):
    data = await file.read(1048577)
    if len(data) > 1048576 or not data:
        raise ValueError("Import must be a non-empty file up to 1 MiB")
    cfg = settings()
    with DB() as db:
        targets = list(db.scalars(select(Document).where(Document.kind == "targets")))
    by_address = {(d.body["host"], d.body["port"]): d for d in targets if d.body.get("enabled")}
    prepared = []
    if format == "nmap":
        records = parse_nmap(data)
        for record in records:
            validate_ip(record["host"], cfg)
            target = by_address.get((record["host"], record["port"]))
            if not target:
                raise ValueError("Every imported open port must match an existing declared game target")
            scoped_target(target.id, cfg)
            prepared.append((target.id, record))
    elif format == "sqlmap":
        if target_id is None:
            raise ValueError("Select the game target to which this sqlmap log belongs")
        target = scoped_target(target_id, cfg)
        record = parse_sqlmap(data)
        if record.get("reported_url"):
            p = urlsplit(record.pop("reported_url"))
            if (
                p.hostname != target.body["host"]
                or (p.port or (443 if p.scheme == "https" else 80)) != target.body["port"]
                or p.scheme != target.body["protocol"]
            ):
                raise ValueError("The log URL does not match the selected target")
            record["path"] = relative_http_path(p.path or "/") + ("?" + p.query if p.query else "")
        old = target.body.get("observation", {})
        record = {**old, **record}
        prepared.append((target.id, record))
    else:
        raise ValueError("Supported formats: nmap XML, sqlmap text log")
    # No partial import: all scope checks and parsing precede database writes.
    with DB.begin() as db:
        for did, record in prepared:
            doc = db.get(Document, did)
            doc.body = {**doc.body, "observation": {**record, "checked": now()}}
    event(
        "scan-import", f"{format}: {len(prepared)} observations imported without network requests", user.name
    )
    return {"imported": len(prepared), "network_requests": 0}


class BindingInput(BaseModel):
    script_id: int
    product: str = Field(min_length=1, max_length=120)
    version: str = Field(min_length=1, max_length=120)
    protocol: str = Field(pattern="^(http|https|tcp)$")
    auto_run: bool = True
    success_pattern: str = Field(default="", max_length=500)


@router.post("/bindings")
def bind_script(body: BindingInput, user=Depends(require("scripts"))):
    from .fleet import digest
    from .grep_helper import validate_extractor

    validate_extractor(body.success_pattern)
    script = get_document(body.script_id, "scripts")
    with DB.begin() as db:
        doc = db.scalar(
            select(Document).where(
                Document.kind == "script-bindings",
                Document.name == f"{body.script_id}:{body.protocol}:{body.product.casefold()}:{body.version}",
            )
        )
        value = {**body.model_dump(), "script_digest": digest(script.body)}
        if doc:
            doc.body, doc.updated = value, now()
        else:
            doc = Document(
                kind="script-bindings",
                name=f"{body.script_id}:{body.protocol}:{body.product.casefold()}:{body.version}",
                body=value,
            )
            db.add(doc)
        db.flush()
    event(
        "script-binding",
        f"Script #{body.script_id} bound to product/version; automatic PoC checks: {body.auto_run}",
        user.name,
    )
    return serialize(doc)


def matched_scripts(target):
    b, observation = target.body, target.body.get("observation", {})
    with DB() as db:
        bindings = list(db.scalars(select(Document).where(Document.kind == "script-bindings")))
        scripts = {s.id: s for s in db.scalars(select(Document).where(Document.kind == "scripts"))}
    matches = []
    for binding in bindings:
        rule = binding.body
        if (
            rule["script_id"] in scripts
            and rule["product"].casefold() == observation.get("product", "").casefold()
            and rule["version"] == observation.get("version")
            and rule["protocol"] == b["protocol"]
        ):
            matches.append(
                {
                    "binding_id": binding.id,
                    "script_id": rule["script_id"],
                    "name": scripts[rule["script_id"]].name,
                    "basis": "exact product + observed version + protocol",
                    "rule": rule,
                }
            )
    return matches


@router.get("/recommendations/{target_id}")
def recommendations(target_id: int, user=Depends(require("read"))):
    target = get_document(target_id, "targets")
    b, observation = target.body, target.body.get("observation", {})
    generic = [t for t in TEMPLATES if b["protocol"] in t["protocols"]]
    return {
        "target": serialize(target),
        "observation": observation,
        "templates": generic,
        "matched_scripts": [
            {k: v for k, v in match.items() if k != "rule"} for match in matched_scripts(target)
        ],
        "warning": "A reported version does not prove a vulnerability; scripts require source review before a campaign is enabled",
    }


class TemplateInput(BaseModel):
    target_id: int
    template_id: str
    path: str = Field(default="/", max_length=2048)
    json_field: str = Field(default="", max_length=200)
    name: str = Field(default="", max_length=150)


@router.post("/instantiate")
def instantiate(body: TemplateInput, user=Depends(require("scripts"))):
    cfg = settings()
    # Offline preparation remains possible while Emergency Stop is on.
    cfg.emergency = False
    target = scoped_target(body.target_id, cfg)
    b = target.body
    template = next(
        (t for t in TEMPLATES if t["id"] == body.template_id and b["protocol"] in t["protocols"]), None
    )
    if not template:
        raise ValueError("Template does not support the selected protocol")
    path = relative_http_path(body.path)
    if b["protocol"] in ("http", "https"):
        validate_url(target_url(b, path), cfg)
    else:
        validate_address(b["host"], b["port"], "automation", cfg)
    if body.template_id == "json-field" and not body.json_field:
        raise ValueError("Enter the actual JSON field path")
    settings_literal = repr(
        json.dumps(
            {
                "target": {**b, "url": target_url(b) if b["protocol"] != "tcp" else None},
                "path": path,
                "field": body.json_field,
            },
            ensure_ascii=True,
        )
    )
    code = (
        "import json\nfrom adcc import http, tcp_exchange, input_data, dry_run, emit\n\nCONFIG = json.loads("
        + settings_literal
        + ")\ntarget = input_data().get('target', CONFIG['target'])\nif dry_run():\n    emit({'dry_run': True, 'target': target, 'path': CONFIG['path']})\n    raise SystemExit(0)\n"
    )
    if body.template_id == "tcp-banner":
        code += "data = tcp_exchange(target['host'], target['port'], b'', 4096)\nprint(data.decode('utf-8', errors='replace'), flush=True)\n"
    else:
        code += "response = http('GET', target['url'].rstrip('/') + CONFIG['path'])\nif response['status'] >= 400:\n    raise RuntimeError('HTTP ' + str(response['status']))\ntext = response['body'][:65536].decode('utf-8', errors='replace')\n"
        if body.template_id == "json-field":
            code += "value = json.loads(text)\nfor key in CONFIG['field'].split('.'):\n    value = value[int(key)] if isinstance(value, list) else value[key]\nprint(json.dumps(value, ensure_ascii=False) if isinstance(value, (list, dict)) else value, flush=True)\n"
        else:
            code += "print(text, flush=True)\n"
    sdk_root = Path(os.getenv("CENTER_SDK_DIR", str(Path(__file__).resolve().parents[2] / "sdk")))
    sdk = (sdk_root / "adcc.py").read_text()
    document = Document(
        kind="scripts",
        name=body.name or f"{template['name']} · {b['service']}",
        body={
            "language": "python",
            "code": code,
            "files": {"main.py": code, "adcc.py": sdk},
            "entrypoint": "main.py",
            "template": body.template_id,
            "prepared_target_id": target.id,
        },
    )
    from .runner import project_files

    project_files(document.body)
    with DB.begin() as db:
        db.add(document)
        db.flush()
        db.add(Version(document_id=document.id, revision=1, body=document.body, author=user.name))
    event(
        "template-created",
        f"Script #{document.id} created with local SDK; no execution or automatic approval",
        user.name,
    )
    return serialize(document)


@router.get("/knowledge")
def knowledge(q: str = "", user=Depends(require("read"))):
    return {"source": "prepared-local-documents", "ai": False, "articles": search_articles(q[:200])}


class VerifyInput(BaseModel):
    target_id: int
    paths: list[str] = Field(default_factory=list, max_length=8)


@router.post("/verify")
async def verify(body: VerifyInput, user=Depends(require("network"))):
    """One bounded pass: services -> read-only checks -> local PoC candidates."""
    from . import checks

    current = clock()
    if settings().emergency or not current["running"] or current.get("stale"):
        raise HTTPException(409, "A fresh active round and cleared Emergency Stop are required")
    target = scoped_target(body.target_id)
    b = target.body
    from .bridge import bridge

    key = (b["host"], b["port"])
    if key in bridge.leases:
        raise HTTPException(409, "An active script owns this target")
    lease = f"verify:{body.target_id}"
    bridge.leases[key] = lease
    try:
        if b["protocol"] == "tcp":
            report = await checks.tcp(body.target_id)
        else:
            report = await checks.run(body.target_id, body.paths)
    finally:
        if bridge.leases.get(key) == lease:
            bridge.leases.pop(key, None)
    report["round"] = current["round"]
    with DB.begin() as db:
        doc = db.get(Document, body.target_id)
        doc.body = {**doc.body, "verification": {**report, "checked": now()}}
    event(
        "verification",
        f"Target #{body.target_id}: {len(report.get('checks', []))} checks, {len(report.get('pocs', []))} PoC",
        user.name,
    )
    return report


@router.get("/verification/{target_id}")
def verification(target_id: int, user=Depends(require("read"))):
    target = get_document(target_id, "targets")
    return {
        "target": serialize(target),
        "verification": target.body.get("verification", {}),
        "observation": target.body.get("observation", {}),
    }


@router.get("/pocs")
def poc_index(product: str, version: str = "", user=Depends(require("read"))):
    from . import pocs

    return {
        "source": "local-exploitdb",
        "available": pocs.available(),
        "items": pocs.lookup(product, version),
    }


@router.get("/pocs/{poc_id}")
def poc_text(poc_id: str, user=Depends(require("read"))):
    from . import pocs

    return pocs.read(poc_id)


@router.get("/library/stats")
def library_stats(user=Depends(require("read"))):
    from . import library

    return library.stats()


@router.get("/library/text")
def library_text(entry_id: str, user=Depends(require("read"))):
    from . import library

    return library.read(entry_id[:500])


@router.get("/library")
def library_search(q: str = "", source: str = "", offset: int = 0, user=Depends(require("read"))):
    from . import library

    return library.search(q, source, offset)


@router.post("/methods/{rid}/script")
def method_script(rid: int, user=Depends(require("scripts"))):
    """Prepare the observed method for editing. Never executes it."""
    from .security import decrypt

    with DB() as db:
        evidence = db.scalar(
            select(Document).where(Document.kind == "method-replay", Document.name == str(rid))
        )
    if not evidence:
        raise HTTPException(404, "Для старого результату немає окремого запису. Повтори перевірку IP.")
    target = scoped_target(evidence.body["target_id"])
    requests = json.loads(decrypt(evidence.body["ciphertext"]))
    config = {"host": target.body["host"], "port": target.body["port"], "requests": requests}
    if target.body["protocol"] in ("http", "https"):
        config["url"] = target_url(target.body)
    import pprint

    code = "from adcc import http, tcp_exchange, dry_run\n\n"
    code += "# Зміни path (HTTP) або payload (TCP) нижче. Потім натисни Run.\n"
    code += "CONFIG = " + pprint.pformat(config, width=85, sort_dicts=False) + "\n"
    code += "if dry_run():\n    print('Перевірка коду без запитів')\n    raise SystemExit(0)\n\n"
    code += "for request in CONFIG['requests']:\n"
    code += "    if 'path' in request:\n        print('GET', request['path'], flush=True)\n        reply = http('GET', CONFIG['url'].rstrip('/') + request['path'])\n        print('HTTP', reply['status'], flush=True)\n        print(reply['body'].decode('utf-8', errors='replace'), flush=True)\n"
    code += "    else:\n        print('TCP', repr(request['payload']), flush=True)\n        reply = tcp_exchange(CONFIG['host'], CONFIG['port'], request['payload'].encode(), 8192)\n        print(reply.decode('utf-8', errors='replace'), flush=True)\n"
    sdk = Path(os.getenv("CENTER_SDK_DIR", str(Path(__file__).resolve().parents[2] / "sdk"))) / "adcc.py"
    document = Document(
        kind="scripts",
        name=f"Моя перевірка · {target.body['host']}:{target.body['port']} · {rid}",
        body={
            "language": "python",
            "entrypoint": "main.py",
            "code": code,
            "files": {"main.py": code, "adcc.py": sdk.read_text()},
            "prepared_target_id": target.id,
        },
    )
    with DB.begin() as db:
        db.add(document)
        db.flush()
        db.add(Version(document_id=document.id, revision=1, body=document.body, author=user.name))
    return serialize(document)
