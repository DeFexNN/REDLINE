"""Bounded, evidence-based service checks and locally bound PoCs. No remote code lookup."""

import asyncio
import hashlib
import json
import os
import re
import secrets
from html.parser import HTMLParser
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import regex
from sqlalchemy import select

from .bridge import bridge
from .config import settings
from .db import DB, Document, Flag, Run, now
from .flags import extract
from .network import BudgetExhausted, gate
from .preparation import matched_scripts, relative_http_path, scoped_target, target_url
from .redaction import redact
from .runner import runner
from .security import decrypt, encrypt

MAX_REQUESTS = 64
MAX_CUSTOM_POCS = 3
TARGET_SECONDS = 40
ASSESS_SECONDS = 60
UNSAFE_INPUT = re.compile(r"password|passwd|secret|token|csrf|session|auth|^_?method$|^action$", re.I)
UNSAFE_PATH = re.compile(r"(?:^|/)(?:delete|remove|logout|reset|shutdown|reboot)(?:/|$)", re.I)


class Forms(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms, self.current = [], None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.current = (attrs.get("action", "/"), [], attrs.get("method", "get").lower())
        if tag == "input" and self.current and len(self.current[1]) < 12:
            name, value = attrs.get("name", ""), attrs.get("value", "")
            if (
                name
                and len(name) <= 80
                and len(value) <= 200
                and attrs.get("type", "text").lower() in ("text", "search", "number", "hidden")
                and not UNSAFE_INPUT.search(name)
            ):
                self.current[1].append((name, value))

    def handle_endtag(self, tag):
        if tag == "form" and self.current:
            if len(self.forms) < 8:
                self.forms.append(self.current)
            self.current = None


def get_inputs(text, origin):
    parser = Forms()
    parser.feed(text[:65536])
    inputs = []
    for action, fields, method in parser.forms:
        destination = urlsplit(urljoin(origin + "/", action))
        if (
            method != "get"
            or destination.scheme != urlsplit(origin).scheme
            or destination.netloc != urlsplit(origin).netloc
            or destination.fragment
            or UNSAFE_PATH.search(destination.path)
            or len(destination.query) > 1024
        ):
            continue
        path = relative_http_path(destination.path or "/")
        query = parse_qsl(destination.query, keep_blank_values=True) + fields
        if len(query) > 12 or any(UNSAFE_INPUT.search(key) for key, _ in query):
            continue
        for index, (name, value) in enumerate(query):
            if not value or len(value) > 200:
                continue
            key = (path, name)
            if key not in {(p, n) for p, n, _, _ in inputs}:
                inputs.append((path, name, query, index))
    return inputs[:2]


def rows(response):
    if response.status != 200:
        return None
    try:
        value = json.loads(response.data)
    except (ValueError, UnicodeError):
        return None
    if isinstance(value, dict):
        value = next(
            (value[k] for k in ("results", "items", "rows", "data") if isinstance(value.get(k), list)), None
        )
    return value if isinstance(value, list) and len(value) <= 1000 else None


def check(cid, name, state, detail, **extra):
    extra = {k: redact(v) if isinstance(v, str) else v for k, v in extra.items()}
    return {"id": cid, "name": redact(name), "state": state, "detail": redact(detail)[:600], **extra}


class Probe:
    def __init__(self, target_id, collect_flags=False):
        self.target_id, self.requests = target_id, 0
        self.collect_flags = collect_flags
        self.flags_new = 0
        self.observations = {}
        self.captured = ""
        self.exchanges = []
        self.reported = 0

    def capture(self, heading, data):
        # Keep a bounded receipt even when no template or flag matches.
        room = 131072 - len(self.captured)
        if room > 0:
            self.captured += redact(
                heading + "\n" + data[:32768].decode(errors="replace") + "\n\n", flags=False
            )[:room]

    def collect(self, data):
        if self.collect_flags and settings().flag_pattern:
            stats = extract(data.decode(errors="replace"), f"assessment:{self.target_id}")
            self.flags_new += stats.get("new", 0)

    def target(self):
        if self.requests >= MAX_REQUESTS:
            raise ValueError("Ліміт запитів цієї перевірки вичерпано")
        return scoped_target(self.target_id).body

    async def http(self, path):
        target = self.target()
        self.requests += 1
        response = await gate.details("GET", target_url(target, relative_http_path(path)))
        self.observations[path] = response
        self.exchanges.append(
            (
                {"path": path},
                redact(
                    f"GET {target_url(target, path)} — HTTP {response.status}\n"
                    + response.data[:32768].decode(errors="replace"),
                    flags=False,
                ),
            )
        )
        self.capture(f"GET {path} — HTTP {response.status}", response.data)
        self.collect(response.data)
        return response

    async def cached_http(self, path):
        return self.observations[path] if path in self.observations else await self.http(path)

    async def tcp(self, payload):
        target = self.target()
        self.requests += 1
        data = await gate.tcp_exchange(target["host"], target["port"], payload, 8192)
        self.exchanges.append(
            (
                {"payload": payload.decode("utf-8", errors="replace")},
                redact("TCP → " + repr(payload) + "\n" + data.decode(errors="replace"), flags=False),
            )
        )
        self.capture("TCP — відповідь сервісу", data)
        self.collect(data)
        return data


async def http_checks(probe, report):
    root = await probe.http("/")
    text = root.data[:65536].decode(errors="replace")
    listing = (
        root.status == 200
        and bool(re.search(r"<title>\s*Index of /", text, re.I))
        and bool(re.search(r"href=[\"'](?:\?C=|\.\./)", text, re.I))
    )
    report(
        check(
            "directory-listing",
            "Видно список файлів",
            "Confirmed" if listing else "NotConfirmed",
            "Сервіс показує список файлів" if listing else "Список файлів не видно",
            path="/",
        )
    )
    for path in ("/flag.txt", "/flag"):
        response = await probe.http(path)
        pattern = settings().flag_pattern
        found = bool(
            pattern
            and response.status == 200
            and regex.search(pattern, response.data.decode(errors="replace"), timeout=0.05)
        )
        report(
            check(
                f"flag:{path}",
                f"Флаг за адресою {path}",
                "Confirmed" if found else "NotConfirmed",
                "Знайдено флаг. Дивись список флагів." if found else "Флага за відомим форматом тут немає.",
            )
        )
    for cid, name, path, signature in (
        ("git-config", "Відкриті налаштування проєкту", "/.git/config", r"(?m)^\[core\]\s*$"),
        (
            "dotenv",
            "Відкритий файл із секретами",
            "/.env",
            r"(?im)^(?:[A-Z_]*?(?:PASSWORD|SECRET|TOKEN|API_KEY)|DATABASE_URL)\s*=\s*\S+",
        ),
    ):
        response = await probe.http(path)
        content = response.data[:65536].decode(errors="replace")
        confirmed = (
            response.status == 200 and bool(re.search(signature, content)) and response.data != root.data
        )
        report(
            check(
                cid,
                name,
                "Confirmed" if confirmed else "NotConfirmed",
                f"GET {path}: HTTP {response.status}; "
                + (
                    "сигнатуру вмісту підтверджено, значення приховані"
                    if confirmed
                    else "витік за сигнатурою не підтверджено"
                ),
                path=path,
            )
        )
    for path, name, query, index in get_inputs(text, target_url(probe.target())):
        original = query[index][1]
        marker = "adcc" + secrets.token_hex(5)

        def request_path(value):
            params = list(query)
            params[index] = (name, value)
            return path + "?" + urlencode(params)

        normal_path = request_path(original)
        true_path = request_path(original + f"' AND '{marker}'='{marker}'-- ")
        false_path = request_path(original + f"' AND '{marker}'='no-{marker}'-- ")
        baseline = rows(await probe.http(normal_path))
        if not baseline:
            report(
                check(
                    f"sqli:{path}:{name}",
                    f"Помилка пошуку · {name}",
                    "Inconclusive",
                    "Не вдалося порівняти відповіді пошуку",
                )
            )
            continue
        positive = rows(await probe.http(true_path))
        negative = rows(await probe.http(false_path))
        repeated = rows(await probe.http(true_path))
        confirmed = baseline == positive == repeated and negative == []
        report(
            check(
                f"sqli:{path}:{name}",
                f"Помилка пошуку · {name}",
                "Confirmed" if confirmed else "NotConfirmed",
                "Порівняно звичайний запит і три перевірочні. "
                + ("Помилку пошуку підтверджено." if confirmed else "Помилку пошуку не підтверджено."),
                path=true_path,
                normal_path=normal_path,
                parameter=name,
            )
        )


async def builtin_checks(item, probe, report):
    if item["protocol"] in ("http", "https"):
        await http_checks(probe, report)
    elif "Pocket Notes read-only training console" in item.get("banner", ""):
        data = (await probe.tcp(b"id\nexit\n")).decode(errors="replace")
        confirmed = bool(re.search(r"uid=\d+\(notes\) gid=\d+\(notes\)", data))
        report(
            check(
                "notes-console",
                "Консоль без автентифікації",
                "Confirmed" if confirmed else "NotConfirmed",
                "Команда id без входу: "
                + ("отримано uid/gid notes" if confirmed else "очікуваної відповіді немає"),
            )
        )
    else:
        await probe.tcp(b"")
        report(
            check("tcp-banner", "Відповідь сервісу", "Available", "Відповідь перевірено на наявність флага.")
        )


async def custom_poc(target, match, report, collect_flags=False):
    from .fleet import digest

    rule = match["rule"]
    summary = {"script_id": match["script_id"], "binding_id": match["binding_id"]}
    with DB() as db:
        script = db.get(Document, match["script_id"])
    cid, name = f"script:{match['script_id']}", match["name"]
    if not rule.get("auto_run", True):
        report(check(cid, name, "Available", "Для цього скрипта автоматичний запуск вимкнено", **summary))
        return
    if not rule.get("script_digest") or digest(script.body) != rule["script_digest"]:
        report(
            check(
                cid,
                name,
                "Skipped",
                "Скрипт змінили. Його потрібно перевірити й зберегти ще раз",
                **summary,
            )
        )
        return
    pattern = rule.get("success_pattern") or script.body.get("flag_extractor") or settings().flag_pattern
    if not pattern:
        report(
            check(
                cid,
                name,
                "Available",
                "Спочатку вкажи, яку відповідь має знайти цей скрипт",
                **summary,
            )
        )
        return
    body = target.body
    scoped_target(target.id)
    data = {**body, "url": target_url(body) if body["protocol"] in ("http", "https") else None}
    script = SimpleNamespace(
        id=script.id, revision=script.revision, body={**script.body, "collect_flags": collect_flags}
    )
    rid = runner.launch(
        script,
        {
            "timeout": 20,
            "network_enabled": True,
            "preparation": True,
            "target": data,
            "env": {"ADCC_TARGET_JSON": json.dumps(data), "ADCC_INPUT_JSON": json.dumps({"target": data})},
        },
    )
    report(check(cid, name, "Running", "Скрипт працює", run_id=rid, **summary))
    try:
        async with asyncio.timeout(30):
            await asyncio.shield(runner.tasks[rid])
        with DB() as db:
            run = db.get(Run, rid)
            stdout = db.scalar(
                select(Document).where(Document.kind == "run-stdout", Document.name == str(rid))
            )
            receipt = db.scalar(
                select(Document).where(Document.kind == "run-receipts", Document.name == str(rid))
            )
            flags_new = len(list(db.scalars(select(Flag.id).where(Flag.source == f"script:{rid}"))))
        output = decrypt(stdout.body["ciphertext"]) if stdout else ""
        requests = receipt.body.get("metrics", {}).get("network_requests", 0) if receipt else 0
        proved = (
            run.status == "Succeeded" and requests > 0 and bool(regex.search(pattern, output, timeout=0.05))
        )
        report(
            check(
                cid,
                name,
                "Confirmed" if proved else "Inconclusive",
                f"Спроба №{rid}. "
                + ("Скрипт отримав очікувану відповідь." if proved else "Очікувану відповідь не отримано."),
                run_id=rid,
                flags_new=flags_new,
                **summary,
            )
        )
    finally:
        await runner.stop(rid)


async def assess(item, job_id, publish, collect_flags=False):
    """Publish per-check results; cancellation retains completed evidence only."""
    with DB() as db:
        own_hosts = set(os.getenv("CENTER_DISCOVERY_OWN_HOSTS", "").split())
        for service in db.scalars(select(Document).where(Document.kind == "services")):
            own_hosts.add(service.body.get("ssh", {}).get("host"))
            own_hosts.add(urlsplit(service.body.get("url", "")).hostname)
        target = db.scalar(
            select(Document).where(
                Document.kind == "targets", Document.name == f"live:{item['host']}:{item['port']}"
            )
        )
        if not target:
            target = next(
                (
                    d
                    for d in db.scalars(select(Document).where(Document.kind == "targets"))
                    if (d.body.get("host"), d.body.get("port")) == (item["host"], item["port"])
                ),
                None,
            )
    state = {"status": "Running", "checks": [], "job_id": job_id, "started": now(), "requests": 0}
    item["assessment"] = state
    if target:
        item["target_id"] = target.id
        previous_web_map = target.body.get("assessment", {}).get("web_map", {})
        item["library_completed"] = (
            target.body.get("assessment", {}).get("library_auto", {}).get("completed", [])
        )

    def save():
        if target:
            with DB.begin() as db:
                current = db.get(Document, target.id)
                if current:
                    current.body = {**current.body, "assessment": {**state, "checked": now()}}
        publish()

    def report(value):
        if probe and len(probe.exchanges) > probe.reported:
            exchanges = probe.exchanges[probe.reported :]
            probe.reported = len(probe.exchanges)
            with DB.begin() as db:
                receipt = Run(document_id=target.id, status="Succeeded", ended=now())
                db.add(receipt)
                db.flush()
                rid = receipt.id
                db.add(
                    Document(
                        kind="method-replay",
                        name=str(rid),
                        body={
                            "target_id": target.id,
                            "ciphertext": encrypt(json.dumps([entry[0] for entry in exchanges])),
                        },
                    )
                )
            runner.record(rid, "output", "\n\n".join(entry[1] for entry in exchanges), [], True)
            value.update(method_run_id=rid)
        state["checks"] = [c for c in state["checks"] if c["id"] != value["id"]] + [value]
        save()

    probe = Probe(target.id, collect_flags) if target else None
    key, lease = (item["host"], item["port"]), f"assessment:{job_id}"
    acquired = False
    save()
    try:
        if not target or item.get("purpose") == "ssh" or item["host"] in own_hosts:
            state["status"] = "Unsupported"
            state["detail"] = (
                "Готового способу для цього сервісу немає. Його відповідь збережено"
                if item.get("purpose") == "ssh"
                else "Це наш сервіс. Перевірку суперника пропущено"
            )
            return
        scoped_target(target.id)
        from .library import candidates

        state["library"] = candidates(item.get("product", ""), item.get("version", ""))
        save()
        if key in bridge.leases:
            state.update(status="Busy", detail="Цей сервіс уже перевіряється")
            return
        bridge.leases[key] = lease
        acquired = True
        with DB.begin() as db:
            receipt = Run(document_id=target.id, status="Running")
            db.add(receipt)
            db.flush()
            state["run_id"] = receipt.id
        save()
        async with asyncio.timeout(TARGET_SECONDS):
            if collect_flags and not settings().flag_pattern:
                report(
                    check(
                        "flag-format",
                        "Потрібен формат флага",
                        "Inconclusive",
                        "Вкажи формат флага в налаштуваннях, щоб програма могла впізнати його у відповідях.",
                    )
                )
            await builtin_checks(item, probe, report)
            if item["protocol"] in ("http", "https"):
                from .webmap import crawl

                def publish_map(value):
                    state["web_map"] = value
                    save()

                await crawl(probe, {**item, "previous_web_map": previous_web_map}, publish_map)
                # Map receipts are per page, rather than one giant method replay.
                probe.reported = len(probe.exchanges)
            from .auto_checks import run_checks

            state["library_auto"] = await run_checks(
                probe, item, report, check, MAX_REQUESTS - probe.requests
            )
            save()
            bridge.leases.pop(key, None)
            acquired = False
            matches = matched_scripts(target)
            for match in matches[:MAX_CUSTOM_POCS]:
                await custom_poc(target, match, report, collect_flags)
            if not matches:
                report(
                    check(
                        "no-script",
                        "Готового скрипта немає",
                        "Unsupported",
                        "Перевірено відомі прості помилки. Для цього сервісу ще немає збереженого скрипта отримання флага.",
                    )
                )
            if len(matches) > MAX_CUSTOM_POCS:
                report(
                    check(
                        "poc-limit",
                        "Досить на цей раз",
                        "Skipped",
                        "За один раз запускаються до трьох відповідних готових скриптів",
                    )
                )
        state["status"] = "Complete" if state["checks"] else "Unsupported"
        if not state["checks"]:
            state["detail"] = "Локальних перевірок для цього протоколу поки немає"
    except asyncio.CancelledError:
        state["status"] = "Cancelled"
        for entry in state["checks"]:
            if entry["state"] == "Running":
                entry.update(state="Cancelled", detail="Скрипт зупинено")
        raise
    except BudgetExhausted as exc:
        state.update(
            status="BudgetLimited",
            detail=f"Ліміт запитів: наступний запуск можливий через {exc.retry_after} с",
        )
    except Exception as exc:
        state.update(
            status="Partial",
            detail=redact(str(exc))[:250]
            if isinstance(exc, (ValueError, TimeoutError))
            else f"Перевірка не завершилася: {type(exc).__name__}",
        )
    finally:
        if acquired and bridge.leases.get(key) == lease:
            bridge.leases.pop(key, None)
        state.update(
            ended=now(),
            requests=probe.requests if probe else 0,
            flags_new=(probe.flags_new if probe else 0) + sum(c.get("flags_new", 0) for c in state["checks"]),
        )
        if state.get("run_id"):
            runner.record(
                state["run_id"],
                "output",
                (probe.captured or "Сервіс не надіслав відповіді.\n")
                + "\nЗапис обмежено: до 32 KiB з відповіді, до 128 KiB загалом.\n",
                [],
                True,
            )
            with DB.begin() as db:
                receipt = db.get(Run, state["run_id"])
                receipt.status = {"Complete": "Succeeded", "Cancelled": "Cancelled"}.get(
                    state["status"], "Failed"
                )
                receipt.ended = now()
        # Compare check summaries independently of the protected response receipt.
        state["evidence_digest"] = hashlib.sha256(
            json.dumps(state["checks"], sort_keys=True).encode()
        ).hexdigest()
        save()
