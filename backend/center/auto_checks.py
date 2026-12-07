"""Small declarative read-only subset of local HTTP templates; never runs source code."""

import asyncio
import json
import re
import time

import regex
import yaml

from . import library
from .db import DB, Document, Run, now
from .network import BudgetExhausted
from .preparation import scoped_target, target_url
from .redaction import redact
from .runner import runner
from .security import encrypt

DENIED = re.compile(
    r"(?i)(?:^|/)(?:reboot|shutdown|reset|restart|delete|remove|purge|logout|install|setup|restore|upload|update|exec|execute|run|stop|start|kill)(?:/|$)"
)
RISK = re.compile(r"(?i)\b(?:dos|ddos|brute|fuzz|rce|injection|intrusive|destructive|auth-bypass)\b")


def compile_plan(text):
    if len(text.encode()) > 65536:
        raise ValueError("Файл завеликий для автоматичної перевірки")
    depth = 0
    try:
        for count, token in enumerate(yaml.scan(text)):
            if count > 8192 or isinstance(
                token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken)
            ):
                raise ValueError("Складний опис потребує ручного перегляду")
            if isinstance(
                token,
                (
                    yaml.tokens.BlockMappingStartToken,
                    yaml.tokens.BlockSequenceStartToken,
                    yaml.tokens.FlowMappingStartToken,
                    yaml.tokens.FlowSequenceStartToken,
                ),
            ):
                depth += 1
            elif isinstance(
                token,
                (
                    yaml.tokens.BlockEndToken,
                    yaml.tokens.FlowMappingEndToken,
                    yaml.tokens.FlowSequenceEndToken,
                ),
            ):
                depth -= 1
            if depth > 16:
                raise ValueError("Опис надто вкладений")
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError("Не вдалося прочитати опис перевірки") from exc
    if not isinstance(data, dict) or set(data) - {"id", "info", "http"}:
        raise ValueError("Цей опис потребує ручного налаштування")
    info = data.get("info", {})
    if not isinstance(info, dict) or RISK.search(str(info.get("tags", ""))):
        raise ValueError("Цю перевірку не запускаємо автоматично")
    requests = data.get("http")
    if not isinstance(requests, list) or len(requests) != 1 or not isinstance(requests[0], dict):
        raise ValueError("Підтримується одна проста HTTP-перевірка")
    request = requests[0]
    if (
        set(request) - {"method", "path", "matchers", "matchers-condition"}
        or request.get("method", "GET") != "GET"
    ):
        raise ValueError("Потрібні додаткові дії або налаштування; пропущено")
    paths = request.get("path")
    if not isinstance(paths, list) or not 1 <= len(paths) <= 2:
        raise ValueError("Забагато адрес для одного автоматичного запуску")
    clean_paths = []
    for path in paths:
        if not isinstance(path, str) or not path.startswith(("{{BaseURL}}", "{{RootURL}}")):
            raise ValueError("Адреса не прив'язана до знайденого сервісу")
        path = re.sub(r"^\{\{(?:BaseURL|RootURL)\}\}", "", path) or "/"
        if (
            not re.fullmatch(r"/[A-Za-z0-9._~/-]{0,240}", path)
            or ".." in path
            or "//" in path
            or DENIED.search(path)
        ):
            raise ValueError("Цей шлях потребує ручного перегляду")
        clean_paths.append(path)
    matchers = request.get("matchers")
    if not isinstance(matchers, list) or not 1 <= len(matchers) <= 5:
        raise ValueError("Немає простого правила перевірки відповіді")
    has_text = False
    for matcher in matchers:
        if not isinstance(matcher, dict) or set(matcher) - {
            "type",
            "words",
            "regex",
            "status",
            "part",
            "condition",
            "case-insensitive",
            "name",
        }:
            raise ValueError("Складне правило відповіді; пропущено")
        kind = matcher.get("type")
        values = matcher.get({"word": "words", "regex": "regex", "status": "status"}.get(kind, ""))
        if (
            kind not in ("word", "regex", "status")
            or not isinstance(values, list)
            or not 1 <= len(values) <= 8
        ):
            raise ValueError("Це правило відповіді не підтримується")
        if matcher.get("condition", "or") not in ("and", "or") or matcher.get("part", "body") not in (
            "body",
            "header",
            "all_headers",
        ):
            raise ValueError("Непідтримувана частина відповіді")
        if type(matcher.get("case-insensitive", False)) is not bool:
            raise ValueError("Некоректний опис порівняння")
        if kind == "status":
            if any(type(v) is not int or not 100 <= v <= 599 for v in values):
                raise ValueError("Некоректні коди відповіді")
        else:
            has_text = True
            if any(not isinstance(v, str) or not v or len(v) > 256 or "{{" in v for v in values):
                raise ValueError("Правило потребує ручного налаштування")
            if kind == "regex":
                try:
                    for value in values:
                        regex.compile(value)
                except regex.error as exc:
                    raise ValueError("Неправильний пошуковий вираз") from exc
    condition = request.get("matchers-condition", "or")
    if not has_text or condition not in ("and", "or"):
        raise ValueError("Самого HTTP-статусу недостатньо")
    return {"paths": list(dict.fromkeys(clean_paths)), "matchers": matchers, "condition": condition}


def matched(plan, response):
    results, evidence = [], False
    for matcher in plan["matchers"]:
        kind = matcher["type"]
        if kind == "status":
            value = response.status in matcher["status"]
        else:
            text = (
                response.data[:65536].decode(errors="replace")
                if matcher.get("part", "body") == "body"
                else "\n".join(f"{k.lower()}: {v}" for k, v in response.headers.items())[:65536]
            )
            insensitive = matcher.get("case-insensitive", False)
            if kind == "word":
                checks = [
                    word.casefold() in text.casefold() if insensitive else word in text
                    for word in matcher["words"]
                ]
            else:
                checks = [
                    bool(regex.search(pattern, text, flags=regex.I if insensitive else 0, timeout=0.02))
                    for pattern in matcher["regex"]
                ]
            value = all(checks) if matcher.get("condition", "or") == "and" else any(checks)
            evidence = evidence or value
        results.append(value)
    return evidence and (all(results) if plan["condition"] == "and" else any(results))


def select(product, title="", version=""):
    if not product or len(product.strip()) < 3:
        return [], []
    rows = []
    for offset in range(0, 200, 50):
        page = library.search(product, source="nuclei", offset=offset, limit=50)
        rows.extend(page["items"])
        if offset + 50 >= page.get("total", len(page["items"])):
            break
    if product.casefold() == "apache":
        preferred = (
            library.search("Apache HTTP", source="nuclei", limit=30)["items"]
            + library.search("Apache Default", source="nuclei", limit=20)["items"]
        )
        rows = list({row["id"]: row for row in preferred + rows}.values())[:200]

    if version:
        exact = library.search(product + " " + version, source="nuclei", limit=50)["items"]
        rows = list({row["id"]: row for row in exact + rows}.values())
        rows.sort(key=lambda row: version not in row["title"])

    def normalize(s):
        return " " + re.sub(r"[^a-z0-9]+", " ", s.casefold()).strip() + " "

    plans, skipped = [], []
    deadline = time.monotonic() + 2
    for row in rows:
        if time.monotonic() > deadline:
            skipped.append(
                {
                    "id": "selection-budget",
                    "title": "Підбір бібліотеки",
                    "reason": "Досягнуто ліміт часу підбору; частину описів ще не переглянуто",
                }
            )
            break
        if row["kind"] != "template" or normalize(product) not in normalize(row["title"]):
            continue
        try:
            if product.casefold() == "apache" and not re.search(
                r"(?i)\bapache (?:http|web|server|default|status|mod\b|2\.)", row["title"]
            ):
                raise ValueError("Це інший продукт того самого виробника")
            special = (
                "cloudflare",
                "ingress",
                "nginx admin manager",
                "nginx proxy manager",
                "nginx auto installer",
            )
            if any(s in row["title"].casefold() and s not in title.casefold() for s in special):
                raise ValueError("Потрібно спочатку впізнати саме цей додаток")
            if row["restricted"]:
                raise ValueError("Може порушувати правила змагання")
            original = library.read(row["id"])
            if original.get("truncated"):
                raise ValueError("Опис завеликий")
            plans.append({"entry": row, "plan": compile_plan(original["text"])})
        except (ValueError, OSError) as exc:
            if len(skipped) < 50:
                skipped.append({"id": row["id"], "title": row["title"], "reason": str(exc)[:180]})
    return plans, skipped


async def run_checks(probe, item, report, make_check, budget):
    if item["protocol"] not in ("http", "https"):
        return {"tested": 0, "skipped": []}
    products = list(
        dict.fromkeys([item.get("product", "")] + [tech["product"] for tech in item.get("technologies", [])])
    )
    plans, skipped = [], []
    for product in products[:5]:
        version = next(
            (t.get("version", "") for t in item.get("technologies", []) if t["product"] == product),
            item.get("version", "") if product == item.get("product") else "",
        )
        selected, rejected = select(product, item.get("title", ""), version)
        plans.extend(selected)
        skipped.extend(rejected)
    plans = list({p["entry"]["id"]: p for p in plans}.values())
    completed = set(item.get("library_completed", []))
    if {p["entry"]["id"] for p in plans}.issubset(completed):
        completed.clear()
    plans.sort(key=lambda p: p["entry"]["id"] in completed)
    deferred = 0
    tested = 0
    for selected in plans:
        entry, plan = selected["entry"], selected["plan"]
        needed = sum(path not in probe.observations for path in plan["paths"])
        if needed > budget:
            deferred += 1
            skipped.append(
                {"id": entry["id"], "title": entry["title"], "reason": "Досить запитів на цей раз"}
            )
            continue
        budget -= needed
        target = scoped_target(probe.target_id)
        with DB.begin() as db:
            run = Run(document_id=target.id, status="Running")
            db.add(run)
            db.flush()
            rid = run.id
        cid = "library:" + entry["id"]
        report(
            make_check(
                cid,
                entry["title"],
                "Running",
                "IP і порт підставлено. Перевіряю відповідь.",
                run_id=rid,
                library_id=entry["id"],
            )
        )
        status, detail, result = "Succeeded", "", False
        try:
            for path in plan["paths"]:
                url = target_url(probe.target(), path)
                reused = path in probe.observations
                response = await probe.cached_http(path)
                output = (
                    json.dumps(
                        {
                            "url": url,
                            "status": response.status,
                            "reused": reused,
                            "body": response.data[:32768].decode(errors="replace"),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
                runner.record(rid, "output", redact(output, flags=False), [], True)
                result = matched(plan, response) or result
            with DB.begin() as db:
                db.add(
                    Document(
                        kind="method-replay",
                        name=str(rid),
                        body={
                            "target_id": target.id,
                            "ciphertext": encrypt(json.dumps([{"path": path} for path in plan["paths"]])),
                        },
                    )
                )
            tested += 1
            completed.add(entry["id"])
            detail = (
                "Знайдено ознаку з опису перевірки. Це ще не доказ отримання доступу."
                if result
                else "Очікувану ознаку не знайдено. Відповідь можна подивитися."
            )
            report(
                make_check(
                    cid,
                    entry["title"],
                    "Matched" if result else "NotConfirmed",
                    detail,
                    run_id=rid,
                    library_id=entry["id"],
                    method_run_id=rid,
                )
            )
        except asyncio.CancelledError:
            status, detail = "Cancelled", "Перевірку зупинено"
            report(make_check(cid, entry["title"], "Cancelled", detail, run_id=rid, library_id=entry["id"]))
            raise
        except BudgetExhausted:
            status, detail = "Failed", "Досягнуто ліміт запитів"
            report(make_check(cid, entry["title"], "Skipped", detail, run_id=rid, library_id=entry["id"]))
            raise
        except Exception as exc:
            status, detail = "Failed", redact(str(exc))[:200]
            report(
                make_check(cid, entry["title"], "Inconclusive", detail, run_id=rid, library_id=entry["id"])
            )
        finally:
            with DB.begin() as db:
                run = db.get(Run, rid)
                run.status, run.error, run.ended, run.exit_code = (
                    status,
                    detail if status != "Succeeded" else "",
                    now(),
                    0 if status == "Succeeded" else 1,
                )
    return {
        "tested": tested,
        "eligible": len(plans),
        "completed": sorted(completed)[:1000],
        "deferred": deferred,
        "products": [p for p in products if p],
        "skipped": skipped,
        "message": "Сумісних автоматичних перевірок у бібліотеці немає"
        if not plans
        else "Виконано сумісні перевірки в межах ліміту запитів",
    }
