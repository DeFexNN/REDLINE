"""Encrypted, exact-origin browser cookies for native scanner capabilities."""

import hashlib
import json
import math
import re
import time
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

from sqlalchemy import select

from .config import settings
from .db import DB, Document, now
from .network import validate_url
from .security import decrypt, encrypt


def key(origin):
    return hashlib.sha256(origin.encode()).hexdigest()


def normalize(origin, cookies):
    validate_url(origin + "/", settings())
    host = urlsplit(origin).hostname
    if not isinstance(cookies, list) or not 1 <= len(cookies) <= 100:
        raise ValueError("Кукі не отримано. Спочатку увійди на сайт.")
    result = []
    for cookie in cookies:
        if not isinstance(cookie, dict):
            raise ValueError("Неправильний формат кукі")
        name, value = cookie.get("name", ""), cookie.get("value", "")
        domain, path = str(cookie.get("domain", host)).lstrip("."), cookie.get("path", "/")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", name)
            or not isinstance(value, str)
            or len(value) > 8192
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or domain != host
            or not isinstance(path, str)
            or not path.startswith("/")
            or len(path) > 2048
            or any(ord(c) < 32 for c in path)
        ):
            raise ValueError("Кукі мають належати лише вибраному сервісу")
        expires = float(cookie.get("expires", -1))
        if not math.isfinite(expires):
            raise ValueError("Неправильний строк дії кукі")
        result.append(
            {
                "name": name,
                "value": value,
                "domain": domain,
                "path": path,
                "expires": expires,
                "secure": bool(cookie.get("secure", False)),
                "httpOnly": bool(cookie.get("httpOnly", False)),
            }
        )
    if len(json.dumps(result)) > 60000:
        raise ValueError("Кукі перевищують 60 KiB")
    return result


def parse_header(origin, text):
    text = text.strip()
    if text.lower().startswith("cookie:"):
        text = text[7:].strip()
    if not text or "\n" in text or "\r" in text:
        raise ValueError("Встав один рядок кукі: session=…; token=…")
    parsed = SimpleCookie()
    try:
        parsed.load(text)
    except Exception as exc:
        raise ValueError("Не вдалося прочитати кукі") from exc
    return normalize(origin, [{"name": m.key, "value": m.value} for m in parsed.values()])


def save(origin, cookies, source_run_id=None):
    cookies = normalize(origin, cookies)
    body = {
        "origin": origin,
        "count": len(cookies),
        "source_run_id": source_run_id,
        "ciphertext": encrypt(json.dumps(cookies)),
        "saved": now(),
    }
    with DB.begin() as db:
        doc = db.scalar(select(Document).where(Document.kind == "scanner-auth", Document.name == key(origin)))
        if doc:
            doc.body, doc.updated = body, now()
        else:
            db.add(Document(kind="scanner-auth", name=key(origin), body=body))
    return {"configured": True, "count": len(cookies), "saved": body["saved"], "source_run_id": source_run_id}


def load(origin):
    with DB() as db:
        doc = db.scalar(select(Document).where(Document.kind == "scanner-auth", Document.name == key(origin)))
        if not doc:
            return [], {}
        return json.loads(decrypt(doc.body["ciphertext"])), {
            k: doc.body.get(k) for k in ("count", "saved", "source_run_id")
        }


def header_for(origin, url, existing=""):
    source, destination = urlsplit(origin), urlsplit(url)
    if (source.scheme, source.hostname, source.port or (443 if source.scheme == "https" else 80)) != (
        destination.scheme,
        destination.hostname,
        destination.port or (443 if destination.scheme == "https" else 80),
    ):
        return existing
    cookies, _ = load(origin)
    address = urlsplit(url)
    path = address.path or "/"
    current = SimpleCookie()
    current.load(existing)
    names = set(current)
    selected = []
    for cookie in sorted(cookies, key=lambda c: -len(c["path"])):
        cp = cookie["path"]
        if (
            cookie["name"] in names
            or (cookie["expires"] > 0 and cookie["expires"] <= time.time())
            or (cookie["secure"] and address.scheme != "https")
            or not (
                path == cp or (path.startswith(cp) and (cp.endswith("/") or path[len(cp) :].startswith("/")))
            )
        ):
            continue
        coded = SimpleCookie()
        coded[cookie["name"]] = cookie["value"]
        selected.append(f"{cookie['name']}={coded[cookie['name']].coded_value}")
    return "; ".join([*selected, existing] if existing else selected)


def remove(origin):
    with DB.begin() as db:
        doc = db.scalar(select(Document).where(Document.kind == "scanner-auth", Document.name == key(origin)))
        if doc:
            db.delete(doc)


def redaction_values(cookies):
    result = []
    for cookie in cookies:
        coded = SimpleCookie()
        coded[cookie["name"]] = cookie["value"]
        result.append(f"{cookie['name']}={coded[cookie['name']].coded_value}")
        # Short preferences such as visited=1 must not corrupt every numeric
        # field in a tool's JSON output. Their complete cookie pair is masked.
        if len(cookie["value"]) >= 8:
            result.append(cookie["value"])
    return result
