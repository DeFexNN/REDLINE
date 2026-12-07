"""Offline flag-pattern inference from an explicitly selected output span."""

import re
import shlex
from itertools import islice

import regex
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select

from .config import settings
from .db import DB, Document, Run
from .flags import valid_flag
from .security import decrypt, require

router = APIRouter(prefix="/api/grep-helper")
MAX_TEXT = 262144
MAX_PATTERN = 500


@router.get("/runs/{rid}/stdout")
def original_stdout(rid: int, response: Response, user=Depends(require("flags"))):
    response.headers["Cache-Control"] = "no-store"
    with DB() as db:
        if not db.get(Run, rid):
            raise HTTPException(404, "Run missing")
        captured = db.scalar(select(Document).where(Document.kind == "run-stdout", Document.name == str(rid)))
    from .operations import event

    event("grep-stdout", f"Run #{rid}: original stdout opened for flag parsing", user.name)
    return {
        "run_id": rid,
        "captured": bool(captured),
        "output": decrypt(captured.body["ciphertext"]) if captured else "",
    }


def validate_extractor(pattern):
    if not isinstance(pattern, str) or len(pattern) > MAX_PATTERN:
        raise ValueError("Патерн має бути рядком до 500 символів")
    if not pattern:
        return None
    try:
        compiled = regex.compile(pattern)
        if compiled.search("", timeout=0.05) is not None:
            raise ValueError("Патерн не повинен знаходити порожній рядок")
        return compiled
    except regex.error as exc:
        raise ValueError("Некоректний regex: " + str(exc)) from exc
    except TimeoutError as exc:
        raise ValueError("Regex перевищив ліміт 50 ms") from exc


class Sample(BaseModel):
    text: str = Field(max_length=MAX_TEXT)
    start: int | None = Field(default=None, ge=0)
    end: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def check_sample(self):
        if len(self.text.encode()) > MAX_TEXT:
            raise ValueError("Вивід перевищує 256 KiB")
        if (self.start is None) != (self.end is None):
            raise ValueError("Потрібні обидві межі виділення")
        if self.start is not None and not self.start < self.end <= len(self.text):
            raise ValueError("Виділіть непорожній прапор у виводі")
        return self


class GenerateInput(Sample):
    start: int = Field(ge=0)
    end: int = Field(ge=1)
    fixed_length: bool = True


class TestInput(Sample):
    pattern: str = Field(min_length=1, max_length=MAX_PATTERN)


def analyze(pattern, text, start=None, end=None):
    compiled = validate_extractor(pattern)
    if compiled is None:
        raise ValueError("Введіть regex")
    try:
        found = list(islice(compiled.finditer(text, timeout=0.05), 1001))
    except TimeoutError as exc:
        raise ValueError("Regex перевищив ліміт 50 ms; звузьте патерн") from exc
    if any(m.start() == m.end() for m in found):
        raise ValueError("Патерн знаходить порожні збіги; виділіть увесь прапор")
    matches = [{"value": m.group(0), "start": m.start(), "end": m.end()} for m in found[:1000]]
    selected = any(m["start"] == start and m["end"] == end for m in matches)
    return {
        "matches": matches,
        "count": len(found),
        "truncated": len(found) > 1000,
        "selected_matched": selected,
        "unique": selected and len(found) == 1,
        "other_matches": len(found) - int(selected) if start is not None else None,
    }


def infer_format(value, fixed_length=True):
    if not value or len(value) > 4096 or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("Виділіть лише прапор без пробілів, prompt та переносу рядка")
    if value.startswith("[FLAG") or value == "[REDACTED]":
        raise ValueError("Це приховане значення. Вставте початковий вивід із прапором")
    prefix, suffix, payload = "", "", value
    wrapped = re.fullmatch(r"([A-Za-z][A-Za-z0-9_-]{0,31}\{)(.+)(\})", value)
    labelled = re.fullmatch(r"([A-Za-z]{2,16}[-_:])(.+)", value)
    if wrapped:
        prefix, payload, suffix = wrapped.groups()
    elif labelled:
        prefix, payload = labelled.groups()
    padding = re.search(r"={1,2}$", payload)
    if padding:
        suffix = padding.group() + suffix
        payload = payload[: padding.start()]
    if not payload or not any(c.isascii() and c.isalnum() for c in payload):
        raise ValueError("Не вдалося визначити змінну частину прапора; введіть власний regex")
    if re.fullmatch(r"[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}", payload):
        core = r"[A-Fa-f0-9]{8}(?:-[A-Fa-f0-9]{4}){3}-[A-Fa-f0-9]{12}"
    else:
        letters = "".join(c for c in payload if c.isascii() and c.isalpha())
        if wrapped:
            alphabet = "A-Za-z0-9"
        elif payload.isascii() and payload.isdigit():
            alphabet = "0-9"
        elif (
            not padding
            and len(payload) >= 16
            and len(payload) % 2 == 0
            and re.fullmatch(r"[A-Fa-f0-9]+", payload)
        ):
            alphabet = "A-Fa-f0-9"
        elif letters and letters.isupper():
            alphabet = "A-Z0-9"
        elif letters and letters.islower():
            alphabet = "a-z0-9"
        else:
            alphabet = "A-Za-z0-9"
        extras = set(c for c in payload if not (c.isascii() and c.isalnum()))
        if wrapped:
            extras.update({"_", "-"})
        if extras & {"_", "-"}:
            extras.update({"_", "-"})
        if extras & {"+", "/"}:
            extras.update({"+", "/"})
        alphabet += "".join(re.escape(c) for c in sorted(extras))
        size = "{" + str(len(payload)) + "}" if fixed_length else "+"
        core = "[" + alphabet + "]" + size
    return re.escape(prefix) + core + re.escape(suffix)


def generate(body):
    text, start, end = body.text, body.start, body.end
    value = text[start:end]
    flag_format = infer_format(value, body.fixed_length)
    # Fixed-width literal lookbehind keeps generated patterns usable by GNU grep -P.
    core = "(?:" + flag_format + ")"
    bounded = r"(?<![A-Za-z0-9_+/])" + core + r"(?![A-Za-z0-9_+/=])"
    left = text[text.rfind("\n", 0, start) + 1 : start]
    line_end = text.find("\n", end)
    right = text[end : line_end if line_end >= 0 else len(text)].removesuffix("\r")
    options = [("Лише формат і межі токена", bounded)]
    # Prefer a nearby field name over timestamps, hosts or the entire response.
    label = re.search(r"""["']?[A-Za-z_][A-Za-z0-9_.-]{0,48}["']?[ \t]*[:=][ \t]*["']?$""", left)
    if label:
        options.append(
            (
                "Назва поля перед прапором",
                "(?<=" + re.escape(label.group()) + ")" + core + r"(?![A-Za-z0-9_+/=])",
            )
        )
    if not left.strip() and not right.strip():
        options.append(
            ("Окремий рядок виводу", "(?m)(?<=^" + re.escape(left) + ")" + core + r"(?=[ \t]*\r?$)")
        )
    for size in (4, 12, 32, 64):
        before, after = left[-size:], right[:size]
        if before:
            options.append(
                ("Контекст перед прапором", "(?<=" + re.escape(before) + ")" + core + r"(?![A-Za-z0-9_+/=])")
            )
        if after:
            options.append(
                ("Контекст після прапора", r"(?<![A-Za-z0-9_+/])" + core + "(?=" + re.escape(after) + ")")
            )
        if before and after:
            options.append(
                (
                    "Контекст з обох боків",
                    "(?<=" + re.escape(before) + ")" + core + "(?=" + re.escape(after) + ")",
                )
            )
    candidates, seen = [], set()
    for label, pattern in options:
        if pattern in seen or len(pattern) > MAX_PATTERN:
            continue
        seen.add(pattern)
        analysis = analyze(pattern, text, start, end)
        if not analysis["selected_matched"]:
            continue
        candidates.append(
            {"label": label, "pattern": pattern, **{k: v for k, v in analysis.items() if k != "matches"}}
        )
    if not candidates:
        raise ValueError("Не вдалося ізолювати виділення. Виділіть повний прапор або введіть regex вручну")
    candidates.sort(key=lambda c: (not c["unique"], c["count"]))
    best = candidates[0]
    cfg = settings()
    return {
        "format_pattern": flag_format,
        "pattern": best["pattern"],
        "candidates": candidates[:6],
        "analysis": analyze(best["pattern"], text, start, end),
        "configured_format": cfg.flag_pattern,
        "accepted_by_configured_format": valid_flag(value, cfg.flag_pattern),
        "grep_command": "grep -oP -- " + shlex.quote(best["pattern"]),
    }


@router.post("/generate")
def generate_pattern(body: GenerateInput, response: Response, user=Depends(require("read"))):
    response.headers["Cache-Control"] = "no-store"
    return generate(body)


@router.post("/test")
def test_pattern(body: TestInput, response: Response, user=Depends(require("read"))):
    response.headers["Cache-Control"] = "no-store"
    return {
        **analyze(body.pattern, body.text, body.start, body.end),
        "grep_command": "grep -oP -- " + shlex.quote(body.pattern),
    }
