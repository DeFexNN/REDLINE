"""Bounded, read-only vulnerability checks for one declared game target.

Everything here is a plain GET plus local analysis: no payloads, no brute force,
no automatic exploitation. A reported version is evidence, not a verdict."""

import re

from . import pocs
from .config import settings
from .network import BudgetExhausted, gate, validate_address, validate_url
from .preparation import relative_http_path, scoped_target, target_url

MAX_PATHS = 6
PROBE_PATHS = ("/", "/robots.txt", "/.well-known/security.txt")
DEFAULT_PATHS = ("/", "/login", "/admin", "/api", "/server-status", "/.env")
SECURITY_HEADERS = {
    "content-security-policy": "CSP",
    "strict-transport-security": "HSTS",
    "x-content-type-options": "nosniff",
    "x-frame-options": "clickjacking",
    "referrer-policy": "referrer leakage",
    "permissions-policy": "feature policy",
}
DISCLOSURE_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")
VERSION = re.compile(r"\d+[A-Za-z0-9._+-]{0,40}")


def _headers(response):
    return {k.lower(): v for k, v in response.headers.items()}


def _finding(target_id, path, status, headers, product):
    missing = [label for name, label in SECURITY_HEADERS.items() if name not in headers]
    disclosed = {name: headers[name][:120] for name in DISCLOSURE_HEADERS if name in headers}
    severity = "info"
    if status and status < 400 and len(missing) >= 4:
        severity = "low"
    if status == 200 and ("admin" in path or "server-status" in path):
        severity = "medium"
    if path.endswith(".env") and status == 200:
        severity = "medium"
    return {
        "target_id": target_id,
        "path": path,
        "status": status,
        "severity": severity,
        "missing_headers": missing,
        "disclosed": disclosed,
        "product": product,
    }


def analyse_headers(target_id, responses, product):
    findings = [_finding(target_id, path, status, headers, product) for path, status, headers in responses]
    exposed = [f["path"] for f in findings if f["status"] == 200 and f["path"] != "/"]
    if exposed:
        findings.append(
            {
                "target_id": target_id,
                "path": ", ".join(exposed),
                "status": 200,
                "severity": "info",
                "missing_headers": [],
                "disclosed": {},
                "product": product,
                "note": "доступні без авторизації",
            }
        )
    return findings


def paths_for(observation, extra):
    chosen = []
    for candidate in [observation.get("path"), *extra, *PROBE_PATHS, *DEFAULT_PATHS]:
        if not candidate:
            continue
        try:
            value = relative_http_path(candidate)
        except ValueError:
            continue
        if value not in chosen:
            chosen.append(value)
    return chosen[:MAX_PATHS]


async def run(target_id, extra_paths=()):
    cfg = settings()
    target = scoped_target(target_id, cfg)
    body = target.body
    observation = body.get("observation", {})
    result = {
        "target_id": target_id,
        "host": body["host"],
        "port": body["port"],
        "protocol": body["protocol"],
        "service": body["service"],
        "product": observation.get("product", ""),
        "version": observation.get("version", ""),
        "pocs": pocs.lookup(observation.get("product", ""), observation.get("version", "")),
        "poc_index": pocs.available(),
        "checks": [],
        "requests": 0,
        "notes": [],
    }
    if body["protocol"] not in ("http", "https"):
        result["notes"].append("TCP-порт: лише банер і PoC-збіг, HTTP-заголовки не читаються")
        return result
    responses = []
    for path in paths_for(observation, extra_paths):
        url = target_url(body, path)
        validate_url(url, cfg)
        try:
            response = await gate.details("GET", url)
        except BudgetExhausted as exc:
            result["notes"].append(f"бюджет запитів вичерпано, retry_after={exc.retry_after}")
            break
        except Exception as exc:  # noqa: BLE001 - surface the type, keep going
            result["notes"].append(f"{path}: {type(exc).__name__}")
            continue
        result["requests"] += 1
        responses.append((path, response.status, _headers(response)))
    result["checks"] = analyse_headers(target_id, responses, result["product"])
    if not result["pocs"]:
        result["notes"].append("локальний індекс не дав точного збігу; версія може бути backport")
    return result


async def tcp(target_id):
    cfg = settings()
    target = scoped_target(target_id, cfg)
    body = target.body
    validate_address(body["host"], body["port"], "automation", cfg)
    banner = (await gate.tcp_exchange(body["host"], body["port"], b"", 4096)).decode(
        "utf-8", errors="replace"
    )
    found = VERSION.search(banner)
    product = banner.split("/")[0].removeprefix("SSH-2.0-").strip()
    return {
        "target_id": target_id,
        "banner": banner[:300],
        "product": product,
        "pocs": pocs.lookup(product, found.group(0) if found else ""),
    }
