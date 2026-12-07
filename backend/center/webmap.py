"""Small same-service crawler. Records evidence; never submits forms or executes JS."""

import hashlib
import json
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit, urlunsplit

import regex
from defusedxml import ElementTree

from .config import settings
from .db import DB, Document, Run, now
from .preparation import target_url
from .redaction import FLAG_CANDIDATE, redact
from .runner import runner
from .security import encrypt

MAX_PAGES = 24
MAX_NODES = 256
BAD_PATH = re.compile(
    r"(?i)(?:^|/)(?:logout|signout|delete|remove|reset|reboot|shutdown|purge|install|update|execute|exec|kill|start|stop|submit|send|create|save)(?:/|[-_.]|$)"
)
BAD_QUERY = re.compile(
    r"(?i)^(?:action|cmd|command|exec|delete|remove|reset|logout|password|passwd|token|secret|session|auth|csrf|api_key|apikey|url|uri|redirect|redirect_uri|callback|next|target|host|hostname|proxy|destination)$"
)
BINARY = re.compile(r"(?i)\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|mp4|zip|gz|pdf|exe|bin)$")


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms = [], []
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "a" and attrs.get("href"):
            self.links.append((attrs["href"], "link", "GET"))
        elif tag in ("script", "iframe") and attrs.get("src"):
            self.links.append((attrs["src"], "script" if tag == "script" else "frame", "GET"))
        elif tag == "link" and attrs.get("href"):
            self.links.append((attrs["href"], "asset", "GET"))
        elif tag == "form":
            self.forms.append(
                {
                    "action": attrs.get("action", ""),
                    "method": attrs.get("method", "GET").upper(),
                    "fields": [],
                }
            )
            self.current = self.forms[-1]
        elif tag in ("input", "textarea", "select") and self.current is not None and attrs.get("name"):
            self.current["fields"].append(attrs["name"][:80])

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


def references(text, path, content_type=""):
    links, forms = [], []
    if "html" in content_type or "<html" in text[:1000].lower() or "<a " in text or "<script" in text:
        parser = Links()
        parser.feed(text)
        links.extend(parser.links)
        forms.extend(parser.forms)
    # Static references only. Methods requiring writes are displayed but never called.
    for m in re.finditer(
        r"""(?:fetch\s*\(\s*|axios\.(?:get|post|put|delete)\s*\(\s*|\.open\(\s*["'](?:GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*,\s*)["']([^"'\s]{1,1024})["']""",
        text,
    ):
        prefix = m[0].split("(", 1)[0]
        verb = re.search(r"\.(get|post|put|delete)\b", prefix)
        method = verb[1].upper() if verb else "GET"
        xhr = re.search(r"""\.open\(\s*["']([A-Z]+)""", m[0])
        if xhr:
            method = xhr[1]
        tail = text[m.end() : m.end() + 512]
        options = re.match(r"\s*,\s*\{([^)]{0,500})", tail)
        declared = re.search(r"""method\s*:\s*["']([A-Z]+)["']""", options[1], re.I) if options else None
        if declared:
            method = declared[1].upper()
        elif options and re.search(r"method\s*:", options[1]):
            method = "UNKNOWN"
        if tail.lstrip().startswith(("+", ".concat")):
            method = "UNKNOWN"
        links.append((m[1], "request in code", method))
    for m in re.finditer(r"""["'](/[A-Za-z0-9_?&=./%:+-]{1,300})["']""", text):
        if m[1] not in {link[0] for link in links}:
            links.append((m[1], "рядок у коді", "UNKNOWN"))
    for m in re.finditer(r"(?m)[#@]\s*sourceMappingURL\s*=\s*(\S+)", text):
        links.append((m[1], "source map", "GET"))
    if path == "/robots.txt":
        links.extend(
            (m[1], "robots.txt", "GET")
            for m in re.finditer(r"(?im)^(?:Allow|Disallow|Sitemap):\s*(\S+)", text)
        )
    if path.endswith(".xml"):
        try:
            root = ElementTree.fromstring(text)
            links.extend(
                (e.text.strip(), "sitemap", "GET")
                for e in root.iter()
                if e.tag.split("}")[-1] == "loc" and e.text
            )
        except Exception:
            pass
    if path.endswith(".map"):
        try:
            data = json.loads(text)
            for source in data.get("sourcesContent", [])[:20]:
                if isinstance(source, str):
                    more, _ = references(source[:65536], "/embedded-source.js", "application/javascript")
                    links.extend(more)
        except (ValueError, AttributeError, TypeError):
            pass
    return links[:MAX_NODES], forms[:32]


def safe_reference(base, current, value):
    if len(value) > 1024 or any(c in value for c in ("\\", "\r", "\n", "\x00", "*", "{", "}")):
        return None, "Неповна або складна адреса"
    try:
        absolute = urlsplit(urljoin(urljoin(base + "/", current), value))
        origin = urlsplit(base)
        absolute.port
    except ValueError:
        return None, "Некоректна адреса"
    if (absolute.scheme, absolute.hostname, absolute.port or (443 if absolute.scheme == "https" else 80)) != (
        origin.scheme,
        origin.hostname,
        origin.port or (443 if origin.scheme == "https" else 80),
    ):
        return None, "Інший хост або порт — не переходив"
    path = absolute.path or "/"
    decoded = unquote(unquote(path))
    if BAD_PATH.search(decoded) or any(
        BAD_QUERY.fullmatch(k.split("[")[0]) for k, _ in parse_qsl(absolute.query)
    ):
        return None, "Може змінювати стан — автоматично не відкривав"
    if BINARY.search(path):
        return None, "Двійковий файл — не завантажував"
    return urlunsplit(("", "", path, absolute.query, "")), ""


async def crawl(probe, item, publish):
    base = target_url(probe.target()).rstrip("/")
    identity = base + ":" + item.get("product", "") + ":" + item.get("version", "")
    previous = item.get("previous_web_map", {})
    if previous.get("status") != "Partial" or previous.get("identity") != identity:
        previous = {}
    result = {
        "identity": identity,
        "status": "Running",
        "pages": list(previous.get("pages", [])),
        "links": list(previous.get("links", [])),
        "forms": list(previous.get("forms", [])),
        "flag_candidates": 0,
        "remaining": 0,
        "truncated": False,
        "limits": {"pages_per_pass": MAX_PAGES, "links": MAX_NODES},
        "note": "Лише опубліковані сторінки й файли. Серверний код, який сайт не віддає, не завантажується.",
    }
    pending = deque([("/", 0, "start"), ("/robots.txt", 0, "standard"), ("/sitemap.xml", 0, "standard")])
    queued = {p for p, _, _ in pending}
    visited = {page["path"] for page in result["pages"]}
    for edge in result["links"]:
        path = edge["to"]
        if edge["method"] == "GET" and not edge["note"] and path not in visited and path not in queued:
            safe, _ = safe_reference(base, "/", path)
            if safe:
                queued.add(safe)
                pending.append((safe, 0, edge["source"]))
    queued.update(visited)
    edge_keys = {(e["from"], e["to"], e["method"]) for e in result["links"]}
    processed = 0
    publish(result)
    try:
        while pending and processed < MAX_PAGES and probe.requests < 48:
            path, depth, kind = pending.popleft()
            response = await probe.cached_http(path)
            processed += 1
            text = response.data[:262144].decode(errors="replace")
            candidates = list(dict.fromkeys(FLAG_CANDIDATE.findall(text)))[:30]
            pattern = settings().flag_pattern
            if pattern:
                try:
                    candidates = list(
                        dict.fromkeys(
                            candidates + [m[0] for m in regex.finditer(pattern, text, timeout=0.03)]
                        )
                    )[:30]
                except TimeoutError:
                    pass
            with DB.begin() as db:
                receipt = Run(document_id=probe.target_id, status="Succeeded", ended=now())
                db.add(receipt)
                db.flush()
                rid = receipt.id
                db.add(
                    Document(
                        kind="method-replay",
                        name=str(rid),
                        body={
                            "target_id": probe.target_id,
                            "ciphertext": encrypt(json.dumps([{"path": path}])),
                        },
                    )
                )
            output = f"GET {base}{path}\nHTTP {response.status}\n\n" + text[:32768]
            if candidates:
                output += "\n\nСхоже на флаг — перевір значення й формат:\n" + "\n".join(candidates)
            runner.record(rid, "output", redact(output, flags=False), [], True)
            result["pages"] = [page for page in result["pages"] if page["path"] != redact(path)]
            result["pages"].append(
                {
                    "path": redact(path),
                    "checked": now(),
                    "status": response.status,
                    "kind": kind,
                    "bytes": len(response.data),
                    "run_id": rid,
                    "flag_candidates": len(candidates),
                    "candidate_digests": [hashlib.sha256(value.encode()).hexdigest() for value in candidates],
                    "truncated": len(response.data) > 32768,
                }
            )
            result["flag_candidates"] = len(
                {value for page in result["pages"] for value in page.get("candidate_digests", [])}
            )
            if 200 <= response.status < 300:
                links, forms = references(text, path, response.headers.get("content-type", ""))
                for form in forms:
                    form["page"] = redact(path)
                    form["action"] = redact(form["action"])
                    if form not in result["forms"] and len(result["forms"]) < 128:
                        result["forms"].append(form)
                for value, source, method in links:
                    if len(result["links"]) >= MAX_NODES:
                        result["truncated"] = True
                        break
                    destination, reason = safe_reference(base, path, value)
                    key = (path, destination or value, method)
                    if key in edge_keys:
                        continue
                    edge_keys.add(key)
                    if method != "GET":
                        reason = (
                            "Метод невідомий — лише підказка"
                            if method == "UNKNOWN"
                            else "Запит змінює дані — не надсилав"
                        )
                    result["links"].append(
                        {
                            "from": redact(path),
                            "to": redact(destination or value),
                            "source": source,
                            "method": method,
                            "depth": depth + 1,
                            "note": reason,
                        }
                    )
                    if destination and not reason and destination not in queued and depth < 3:
                        queued.add(destination)
                        pending.append((destination, depth + 1, source))
            if 300 <= response.status < 400 and response.headers.get("location"):
                value = response.headers["location"]
                destination, reason = safe_reference(base, path, value)
                result["links"].append(
                    {
                        "from": redact(path),
                        "to": redact(destination or value),
                        "source": "redirect",
                        "method": "GET",
                        "note": reason,
                    }
                )
                if destination and not reason and destination not in queued and depth < 3:
                    queued.add(destination)
                    pending.append((destination, depth + 1, "redirect"))
            result["remaining"] = len(pending)
            publish(result)
        visited = {page["path"] for page in result["pages"]}
        result["remaining"] = sum(
            edge["method"] == "GET" and not edge["note"] and edge["to"] not in visited
            for edge in result["links"]
        )
        result["status"] = "Partial" if pending or result["remaining"] or result["truncated"] else "Complete"
    finally:
        result["remaining"] = max(result["remaining"], len(pending))
        if result["truncated"]:
            result["note"] += " Досягнуто межу зв’язків карти; повний список дивись у відповідях файлів."
        if result["status"] == "Running":
            result["status"] = "Partial"
        publish(result)
    return result
