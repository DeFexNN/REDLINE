"""Operator workflows built from local templates and existing permission/scope gates."""

import json
import tarfile
import zipfile
from collections import Counter

from fastapi import APIRouter, Depends, File, HTTPException, Response, UploadFile
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select

from .config import settings
from .db import DB, Document, Flag, Run, Version, serialize
from .fleet import CampaignInput, create_campaign, digest, get_document, scope_digest
from .grep_helper import analyze
from .handbook import search_articles
from .operations import event
from .patch_recipes import CATALOG, PatchRecipe, Regression, prepare_patch, regression_project
from .preparation import scoped_target, target_url
from .recipes import Flow, flow_project, import_request, passport, read_sources
from .runner import project_files
from .security import decrypt, encrypt, require

router = APIRouter(prefix="/api/operator")


def create_project(name, body, user):
    project_files(body)
    with DB.begin() as db:
        doc = Document(kind="scripts", name=name, body=body)
        db.add(doc)
        db.flush()
        db.add(Version(document_id=doc.id, revision=1, body=body, author=user.name))
    event("operator-project", f"Script #{doc.id} prepared; no execution", user.name)
    return serialize(doc)


def flow_target(flow):
    cfg = settings()
    cfg.emergency = False
    target = scoped_target(flow.target_id, cfg)
    if target.body["protocol"] not in ("http", "https"):
        raise ValueError("HTTP сценарій потребує HTTP(S) сервісу")
    body = {k: target.body[k] for k in ("host", "port", "protocol", "service")}
    return {**body, "url": target_url(body).rstrip("/")}


class RequestImport(BaseModel):
    text: str = Field(min_length=1, max_length=65536)


@router.post("/http/import")
def parse_request(body: RequestImport, response: Response, user=Depends(require("scripts"))):
    response.headers["Cache-Control"] = "no-store"
    return import_request(body.text)


@router.post("/http/preview")
def preview_flow(body: Flow, response: Response, user=Depends(require("scripts"))):
    response.headers["Cache-Control"] = "no-store"
    project = flow_project(body, flow_target(body))
    project_files(project)
    return {"body": project, "network_requests": 0}


@router.post("/http/projects")
def save_flow(body: Flow, user=Depends(require("scripts"))):
    return create_project(body.name, flow_project(body, flow_target(body)), user)


class Sources(BaseModel):
    files: dict[str, str] = Field(min_length=1, max_length=100)


@router.post("/passport")
def inspect_sources(body: Sources, response: Response, user=Depends(require("read"))):
    response.headers["Cache-Control"] = "no-store"
    return passport(body.files)


@router.post("/passport/upload")
async def upload_sources(response: Response, file: UploadFile = File(...), user=Depends(require("read"))):
    response.headers["Cache-Control"] = "no-store"
    try:
        files = read_sources(file.filename or "source.txt", await file.read(2097153))
        return {**passport(files), "source_files": files}
    except (OSError, ValueError, EOFError, tarfile.TarError, zipfile.BadZipFile) as exc:
        raise ValueError("Не вдалося прочитати source: " + str(exc)[:200]) from exc


@router.get("/patch-recipes")
def recipes(user=Depends(require("read"))):
    return CATALOG


@router.post("/patch-recipes/preview")
def preview_patch(body: PatchRecipe, response: Response, user=Depends(require("patches"))):
    response.headers["Cache-Control"] = "no-store"
    try:
        return prepare_patch(body)
    except SyntaxError as exc:
        raise ValueError("Некоректний Python source: " + str(exc)) from exc


@router.post("/regression/preview")
def preview_regression(body: Regression, response: Response, user=Depends(require("scripts"))):
    response.headers["Cache-Control"] = "no-store"
    result = regression_project(body, flow_target(body.flow))
    project_files(result["project"])
    return result


@router.post("/regression/projects")
def save_regression(body: Regression, user=Depends(require("scripts"))):
    result = regression_project(body, flow_target(body.flow))
    return {**result, "document": create_project("Regression · " + body.flow.name, result["project"], user)}


class CorpusCase(BaseModel):
    name: str = Field(default="Зразок", max_length=80)
    text: str = Field(max_length=65536)
    expected: list[str] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def bounded_expected(self):
        if any(not value or len(value) > 4096 for value in self.expected):
            raise ValueError("Кожне очікуване значення — 1–4096 символів")
        return self


class Corpus(BaseModel):
    pattern: str = Field(min_length=1, max_length=500)
    cases: list[CorpusCase] = Field(min_length=1, max_length=12)

    @model_validator(mode="after")
    def bounded_corpus(self):
        if len(self.model_dump_json().encode()) > 262144:
            raise ValueError("Корпус разом з очікуваннями перевищує 256 KiB")
        return self


@router.post("/parser/corpus")
def check_corpus(body: Corpus, response: Response, user=Depends(require("read"))):
    response.headers["Cache-Control"] = "no-store"
    if sum(len(c.text.encode()) for c in body.cases) > 262144:
        raise ValueError("Зразки разом перевищують 256 KiB")
    results = []
    for case in body.cases:
        analysis = analyze(body.pattern, case.text)
        actual, expected = Counter(m["value"] for m in analysis["matches"]), Counter(case.expected)
        missing, extra = list((expected - actual).elements()), list((actual - expected).elements())
        results.append(
            {
                "name": case.name,
                **analysis,
                "missing": missing,
                "extra": extra,
                "passed": not missing and not extra and not analysis["truncated"],
            }
        )
    return {"passed": all(r["passed"] for r in results), "cases": results}


class SavedCorpus(Corpus):
    name: str = Field(min_length=1, max_length=120)


@router.get("/parser/corpora")
def list_corpora(user=Depends(require("flags"))):
    with DB() as db:
        return [
            {"id": d.id, "name": d.name, "updated": d.updated}
            for d in db.scalars(
                select(Document)
                .where(Document.kind == "parser-corpora")
                .order_by(Document.updated.desc())
                .limit(50)
            )
        ]


@router.post("/parser/corpora")
def save_corpus(body: SavedCorpus, user=Depends(require("flags"))):
    if sum(len(c.text.encode()) for c in body.cases) > 262144:
        raise ValueError("Корпус перевищує 256 KiB")
    from .grep_helper import validate_extractor

    validate_extractor(body.pattern)
    with DB.begin() as db:
        if len(list(db.scalars(select(Document.id).where(Document.kind == "parser-corpora")))) >= 50:
            raise ValueError("До 50 корпусів; видаліть непотрібний")
        doc = Document(
            kind="parser-corpora", name=body.name, body={"ciphertext": encrypt(body.model_dump_json())}
        )
        db.add(doc)
        db.flush()
    return {"id": doc.id, "name": doc.name}


@router.get("/parser/corpora/{did}")
def load_corpus(did: int, response: Response, user=Depends(require("flags"))):
    response.headers["Cache-Control"] = "no-store"
    return json.loads(decrypt(get_document(did, "parser-corpora").body["ciphertext"]))


@router.delete("/parser/corpora/{did}")
def delete_corpus(did: int, user=Depends(require("flags"))):
    get_document(did, "parser-corpora")
    with DB.begin() as db:
        db.delete(db.get(Document, did))
    return {"ok": True}


@router.get("/help")
def contextual_help(topic: str = "", user=Depends(require("read"))):
    topics = {
        "http": "HTTP template",
        "macro": "stdin macro",
        "passport": "source passport",
        "patch": "patch defense",
        "parser": "regex JSON",
        "campaign": "campaign round",
        "diagnostic": "diagnostic error",
    }
    return {"articles": search_articles(topics.get(topic, topic)[:200])[:4], "ai": False}


def receipt_for(rid):
    with DB() as db:
        return db.scalar(select(Document).where(Document.kind == "run-receipts", Document.name == str(rid)))


@router.get("/runs/{rid}/diagnostics")
def diagnostics(rid: int, user=Depends(require("read"))):
    with DB() as db:
        run = db.get(Run, rid)
        if not run:
            raise HTTPException(404, "Run missing")
        states = Counter(db.scalars(select(Flag.status).where(Flag.source == f"script:{rid}")))
    receipt = receipt_for(rid)
    metrics = receipt.body.get("metrics", {}) if receipt else {}
    issues = []

    def add(code, title, detail, page, article):
        issues.append({"code": code, "title": title, "detail": detail, "page": page, "article_id": article})

    error = run.error
    if run.status in ("Queued", "Running"):
        add(
            "running",
            "Виконання триває",
            "Для інтерактивного PoC передайте команду або налаштуйте stdin macro.",
            1,
            "macro",
        )
    elif run.status == "TimedOut":
        add(
            "timeout",
            "Вичерпано час запуску",
            "Перевірте очікуваний prompt, завершення stdin та стан сервісу. Автоматичного повтору немає.",
            1,
            "macro",
        )
    elif "ModuleNotFoundError" in error or "Cannot find module" in error:
        add(
            "dependency",
            "У worker немає залежності",
            "Додайте залежність у довірений worker image до змагань і перебудуйте його.",
            1,
            "sdk",
        )
    elif "HTTP step" in error and ("401" in error or "403" in error):
        add(
            "auth",
            "Сервіс відхилив авторизацію",
            "Перевірте login крок, cookie та посилання на vault.",
            1,
            "http",
        )
    elif "KeyError" in error or "JSONDecodeError" in error or "Missing flow variable" in error:
        add(
            "mapping",
            "Структура відповіді не відповідає сценарію",
            "Звірте JSON capture/field із поточною відповіддю; перевірте порядок кроків.",
            1,
            "json",
        )
    elif "capability" in error or "Scoped" in error or "scoped" in error:
        add(
            "network",
            "Scoped запит відхилено",
            "Перевірте ціль, Scoped network, поточний офіційний раунд і ліміти.",
            11,
            "first-round",
        )
    elif "Worker image missing" in error or "Docker runtime" in error:
        add("worker", "Worker недоступний", "Перевірте Docker та підготовлені worker images.", 11, "sdk")
    elif run.status == "Failed":
        add(
            "failed",
            "Процес завершився з помилкою",
            "Перегляньте stderr і останню зміну. За потреби відкрийте попередню версію.",
            1,
            "diagnostics",
        )
    if metrics.get("parser_error", 0):
        add(
            "regex-budget",
            "Parser не завершив перевірку",
            "Regex некоректний або перевищив часовий ліміт. Звузьте його та перевірте на корпусі.",
            1,
            "json",
        )
    elif metrics.get("invalid", 0):
        add(
            "format",
            "Збіги не пройшли формат Flag Manager",
            "Порівняйте extractor із глобальним форматом флага. Невалідні значення не надсилаються.",
            11,
            "json",
        )
    elif (
        run.status == "Succeeded"
        and not states
        and (not receipt or receipt.body.get("collect_flags", True))
        and not metrics.get("matches", 0)
        and (run.output or metrics.get("stdout_bytes", 0))
    ):
        add(
            "parser",
            "Вивід є, прапорів не знайдено",
            "Відкрийте Grep helper, перевірте виділення та корпус зразків.",
            1,
            "json",
        )
    if states.get("New"):
        add(
            "queue",
            "Прапор очікує відправлення",
            "Перевірте готовність API, автосабміт, STOP і свіжість раунду.",
            3,
            "first-round",
        )
    if metrics.get("duplicate", 0):
        add(
            "duplicate",
            "Знайдено вже відомий прапор",
            "Flag Manager зберігає один запис для цього значення. Повторний POST не створюється.",
            3,
            "json",
        )
    if states.get("Error"):
        add(
            "uncertain",
            "Результат POST невизначений",
            "Перегляньте відповідь у Flag Manager; невизначений POST не повторюється автоматично.",
            3,
            "diagnostics",
        )
    if states.get("Rejected"):
        add(
            "rejected",
            "API відхилив прапор",
            "Перевірте раунд, формат і те, чи не забрала прапор інша команда.",
            3,
            "json",
        )
    return {
        "run_id": rid,
        "status": run.status,
        "metrics": metrics,
        "flags": dict(states),
        "issues": issues,
        "recorded": receipt is not None,
    }


@router.get("/runs/{rid}/campaign-preview")
def campaign_preview(rid: int, user=Depends(require("read"))):
    with DB() as db:
        run = db.get(Run, rid)
        script = db.get(Document, run.document_id) if run else None
    if not run or not script or script.kind != "scripts":
        raise HTTPException(404, "Run/project missing")
    receipt = receipt_for(rid)
    reason = ""
    if run.status != "Succeeded":
        reason = "Потрібен успішний завершений запуск"
    elif not receipt or receipt.body.get("dry_run"):
        reason = "Потрібен звичайний запуск із збереженим receipt"
    elif receipt.body.get("script_digest") != digest(script.body):
        reason = "Проєкт змінився після запуску: перевірте нову версію"
    cfg = settings()
    return {
        "eligible": not reason,
        "reason": reason,
        "script": serialize(script),
        "script_digest": digest(script.body),
        "scope_digest": scope_digest(cfg),
        "services": [s.model_dump() for s in cfg.game_services],
        "timeout": receipt.body.get("timeout", 30) if receipt else 30,
        "metrics": receipt.body.get("metrics", {}) if receipt else {},
    }


class QuickCampaign(BaseModel):
    service: str = Field(min_length=1, max_length=80)
    name: str = Field(default="Перевірена кампанія", min_length=1, max_length=150)
    script_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    scope_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    confirmed: bool = False


@router.post("/runs/{rid}/campaign")
def quick_campaign(rid: int, body: QuickCampaign, user=Depends(require("network"))):
    preview = campaign_preview(rid, user)
    if not preview["eligible"] or not body.confirmed:
        raise HTTPException(409, preview["reason"] or "Перегляньте код і підтвердьте конкретну версію")
    if body.script_digest != preview["script_digest"] or body.scope_digest != preview["scope_digest"]:
        raise HTTPException(409, "Код або scope змінився після перегляду")
    receipt = receipt_for(rid)
    result = create_campaign(
        CampaignInput(
            name=body.name,
            service=body.service,
            script_id=preview["script"]["id"],
            timeout=preview["timeout"],
        ),
        user,
    )
    with DB.begin() as db:
        doc = db.get(Document, result["id"])
        doc.body = {
            **doc.body,
            "run_profile": receipt.body.get("options_ciphertext", ""),
            "source_run_id": rid,
        }
    # Creation remains paused; source approval occurs in the existing campaign review.
    event(
        "campaign-from-run",
        f"Campaign #{result['id']} copied from run #{rid}; awaiting activation",
        user.name,
    )
    return {**result, "source_run_id": rid, "enabled": False}
