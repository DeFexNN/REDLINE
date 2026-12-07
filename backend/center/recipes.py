"""Validated, deterministic authoring recipes; no shell or model execution."""

import base64
import gzip
import io
import json
import os
import re
import shlex
import tarfile
import zipfile
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.parse import parse_qsl, quote, urlsplit

from pydantic import BaseModel, Field, model_validator

from .grep_helper import validate_extractor
from .preparation import relative_http_path

NAME = r"^[A-Za-z_][A-Za-z0-9_]{0,63}$"
SENSITIVE = re.compile(r"password|passwd|secret|authorization|cookie|api[-_]?key|token", re.I)
FORBIDDEN_ENV = {
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "BASH_ENV",
    "ENV",
    "LD_AUDIT",
    "PYTHONSTARTUP",
    "GODEBUG",
}


def env_bindings(value):
    if not isinstance(value, dict) or len(value) > 20:
        raise ValueError("До 20 посилань на vault")
    for name, reference in value.items():
        if (
            not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", name)
            or name in FORBIDDEN_ENV
            or not isinstance(reference, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", reference)
        ):
            raise ValueError("Некоректне ім'я ENV або посилання на vault")
    return value


class Capture(BaseModel):
    name: str = Field(pattern=NAME)
    source: Literal["json", "header", "cookie"] = "json"
    path: str = Field(min_length=1, max_length=200)


class Step(BaseModel):
    name: str = Field(default="Запит", max_length=80)
    method: Literal["GET", "POST"] = "GET"
    path: str = Field(default="/", max_length=2048)
    headers: dict[str, str] = Field(default_factory=dict, max_length=20)
    body_kind: Literal["none", "json", "text"] = "none"
    body: str = Field(default="", max_length=32000)
    captures: list[Capture] = Field(default_factory=list, max_length=10)
    statuses: list[int] = Field(default_factory=lambda: [200], min_length=1, max_length=10)
    emit: bool = False
    emit_field: str = Field(default="", max_length=200)

    @model_validator(mode="after")
    def valid(self):
        relative_http_path(self.path)
        for key, value in parse_qsl(urlsplit(self.path).query, keep_blank_values=True):
            if (
                SENSITIVE.search(key)
                and value
                and not re.fullmatch(r"\{\{[A-Za-z_][A-Za-z0-9_]*(?:\|url)?\}\}", value)
            ):
                raise ValueError("Секретні query поля задавайте через {{VARIABLE|url}}")
        if any(not 100 <= code <= 599 for code in self.statuses):
            raise ValueError("HTTP status має бути 100–599")
        for key, value in self.headers.items():
            if (
                not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", key)
                or len(value) > 4096
                or any(c in value for c in "\r\n\x00")
            ):
                raise ValueError("Некоректний HTTP header")
            if key.lower() in {
                "host",
                "content-length",
                "connection",
                "transfer-encoding",
                "proxy-authorization",
            }:
                raise ValueError("Host/transport headers визначає scoped SDK")
            if SENSITIVE.search(key) and value and not re.search(r"\{\{[A-Za-z_]", value):
                raise ValueError("Секретний header потрібно прив'язати через {{VARIABLE}} та vault")
        if self.body_kind == "json":
            parsed = json.loads(self.body or "{}")

            def check(value):
                if isinstance(value, dict):
                    for key, item in value.items():
                        if (
                            SENSITIVE.search(key)
                            and item
                            and not (
                                isinstance(item, str)
                                and re.fullmatch(r"\{\{[A-Za-z_][A-Za-z0-9_]*\}\}", item)
                            )
                        ):
                            raise ValueError("Секретні JSON поля мають використовувати {{VARIABLE}}")
                        check(item)
                elif isinstance(value, list):
                    for item in value:
                        check(item)

            check(parsed)
        elif self.body_kind == "text":
            for key, value in parse_qsl(self.body, keep_blank_values=True):
                if (
                    SENSITIVE.search(key)
                    and value
                    and not re.fullmatch(r"\{\{[A-Za-z_][A-Za-z0-9_]*(?:\|url)?\}\}", value)
                ):
                    raise ValueError("Секретні form поля задавайте через {{VARIABLE|url}}")
        return self


class Flow(BaseModel):
    target_id: int = Field(ge=1)
    name: str = Field(default="HTTP сценарій", min_length=1, max_length=150)
    steps: list[Step] = Field(min_length=1, max_length=12)
    variables: dict[str, str] = Field(default_factory=dict, max_length=30)
    secret_bindings: dict[str, str] = Field(default_factory=dict, max_length=20)
    flag_extractor: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def valid(self):
        env_bindings(self.secret_bindings)
        available = set(self.secret_bindings)
        for name, value in self.variables.items():
            if not re.fullmatch(NAME, name) or len(value) > 4096 or SENSITIVE.search(name):
                raise ValueError("Звичайні змінні: ім'я до 64 символів; секрети задавайте через vault")
            available.add(name)
        for step in self.steps:
            serialized = json.dumps([step.path, step.headers, step.body])
            required = set(re.findall(r"\{\{([A-Za-z_][A-Za-z0-9_]*)(?:\|url)?\}\}", serialized))
            if required - available:
                raise ValueError("Не задані змінні: " + ", ".join(sorted(required - available)))
            available.update(c.name for c in step.captures)
        validate_extractor(self.flag_extractor)
        if len(self.model_dump_json()) > 60000:
            raise ValueError("Сценарій перевищує 60 KiB")
        return self


def sdk_files():
    root = Path(os.getenv("CENTER_SDK_DIR", str(Path(__file__).resolve().parents[2] / "sdk")))
    return {name: (root / name).read_text() for name in ("adcc.py", "adcc_flow.py")}


def flow_project(flow, target):
    config = flow.model_dump()
    code = "import json\nfrom adcc import input_data, dry_run\nfrom adcc_flow import run\n"
    code += "CONFIG = json.loads(" + repr(json.dumps(config, ensure_ascii=True)) + ")\n"
    code += "DEFAULT_TARGET = json.loads(" + repr(json.dumps(target, ensure_ascii=True)) + ")\n"
    code += "if dry_run():\n    print('HTTP flow: syntax validated')\nelse:\n    run(CONFIG, input_data().get('target', DEFAULT_TARGET))\n"
    return {
        "language": "python",
        "entrypoint": "main.py",
        "files": {"main.py": code, **sdk_files()},
        "template": "http-flow",
        "flow": config,
        "prepared_target_id": flow.target_id,
        "secret_bindings": flow.secret_bindings,
        "flag_extractor": flow.flag_extractor,
    }


def import_request(text):
    """Parse a cURL/raw request as data. Header/body credentials become vault candidates."""
    if not text.strip() or len(text.encode()) > 65536:
        raise ValueError("Запит має бути непорожнім і до 64 KiB")
    headers, body, method, url = {}, "", "GET", ""
    if text.lstrip().startswith("curl "):
        args = shlex.split(text.replace("\\\n", ""))[1:]
        index, explicit = 0, False
        while index < len(args):
            arg = args[index]
            if arg in ("-s", "-S", "-sS", "--silent", "--show-error", "--compressed", "-i", "--include"):
                index += 1
                continue
            if arg in (
                "-X",
                "--request",
                "-H",
                "--header",
                "-d",
                "--data",
                "--data-raw",
                "--data-binary",
                "--url",
                "-b",
                "--cookie",
                "-u",
                "--user",
            ):
                index += 1
                if index >= len(args):
                    raise ValueError("Відсутнє значення cURL option")
                value = args[index]
                if value.startswith("@"):
                    raise ValueError("Читання локальних файлів через cURL @ не підтримується")
                if arg in ("-X", "--request"):
                    method, explicit = value.upper(), True
                elif arg in ("-H", "--header"):
                    key, sep, val = value.partition(":")
                    if not sep:
                        raise ValueError("Header потребує ':'")
                    headers[key.strip()] = val.strip()
                elif arg in ("-d", "--data", "--data-raw", "--data-binary"):
                    if body:
                        raise ValueError("Кілька --data: об'єднайте body у формі")
                    body = value
                    if not explicit:
                        method = "POST"
                elif arg in ("-b", "--cookie"):
                    if "=" not in value:
                        raise ValueError("Cookie-файли не читаються")
                    headers["Cookie"] = value
                elif arg in ("-u", "--user"):
                    headers["Authorization"] = "Basic " + base64.b64encode(value.encode()).decode()
                else:
                    url = value
            elif arg.startswith("-"):
                raise ValueError("Непідтримувана cURL option: " + arg + ". Внесіть відповідне поле у формі")
            elif url:
                raise ValueError("Імпортуйте один запит за раз")
            else:
                url = arg
            index += 1
    else:
        normalized = text.replace("\r\n", "\n")
        head, _, body = normalized.partition("\n\n")
        lines = head.splitlines()
        first = lines.pop(0).split()
        if len(first) != 3 or not first[2].startswith("HTTP/"):
            raise ValueError("Очікується cURL або raw HTTP request")
        method, url = first[:2]
        for line in lines:
            key, sep, value = line.partition(":")
            if not sep:
                raise ValueError("Некоректний рядок HTTP header")
            headers[key.strip()] = value.strip()
    if method not in ("GET", "POST"):
        raise ValueError("Scoped SDK підтримує GET/POST")
    parsed = urlsplit(url)
    if (
        parsed.scheme
        and parsed.scheme not in ("http", "https")
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise ValueError("Потрібен HTTP(S) URL без userinfo/fragment")
    path = (parsed.path or "/") + ("?" + parsed.query if parsed.query else "")
    relative_http_path(path)
    secrets = []
    if parsed.query:
        query = []
        for key, value in parse_qsl(parsed.query, keep_blank_values=True):
            if SENSITIVE.search(key) and value:
                name = "IMPORT_QUERY_" + re.sub(r"[^A-Z0-9_]", "_", key.upper())
                secrets.append({"name": name, "value": value})
                query.append(quote(key, safe="") + "={{" + name + "|url}}")
            else:
                query.append(quote(key, safe="") + "=" + quote(value, safe=""))
        path = (parsed.path or "/") + "?" + "&".join(query)
    cleaned = {}
    for key, value in headers.items():
        if key.lower() in {"host", "content-length", "connection", "transfer-encoding"}:
            continue
        if SENSITIVE.search(key) and value:
            name = "IMPORT_" + re.sub(r"[^A-Z0-9_]", "_", key.upper())
            secrets.append({"name": name, "value": value})
            value = "{{" + name + "}}"
        cleaned[key] = value
    kind = "none"
    if body:
        try:
            data = json.loads(body)

            def sanitize(item, trail="BODY"):
                if isinstance(item, dict):
                    for key, value in item.items():
                        if SENSITIVE.search(key) and isinstance(value, (str, int, float)) and value:
                            name = "IMPORT_" + re.sub(r"[^A-Z0-9_]", "_", (trail + "_" + key).upper())
                            secrets.append({"name": name, "value": str(value)})
                            item[key] = "{{" + name + "}}"
                        else:
                            sanitize(value, trail + "_" + key)
                elif isinstance(item, list):
                    for i, value in enumerate(item):
                        sanitize(value, trail + "_" + str(i))

            sanitize(data)
            body, kind = json.dumps(data, ensure_ascii=False), "json"
        except json.JSONDecodeError:
            kind = "text"
            content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
            if "application/x-www-form-urlencoded" in content_type or re.search(
                r"(?:^|&)(?:password|token|secret)=", body, re.I
            ):
                fields = []
                for key, value in parse_qsl(body, keep_blank_values=True):
                    if SENSITIVE.search(key) and value:
                        name = "IMPORT_FORM_" + re.sub(r"[^A-Z0-9_]", "_", key.upper())
                        secrets.append({"name": name, "value": value})
                        fields.append(quote(key, safe="") + "={{" + name + "|url}}")
                    else:
                        fields.append(quote(key, safe="") + "=" + quote(value, safe=""))
                body = "&".join(fields)
    return {
        "step": {
            "name": "Імпортований запит",
            "method": method,
            "path": path,
            "headers": cleaned,
            "body_kind": kind,
            "body": body,
            "captures": [],
            "statuses": [200],
            "emit": True,
            "emit_field": "",
        },
        "host": parsed.hostname or next((v for k, v in headers.items() if k.lower() == "host"), ""),
        "secrets": secrets,
        "network_requests": 0,
    }


def read_sources(filename, data):
    if len(data) > 2097152:
        raise ValueError("Архів перевищує 2 MiB")
    files, size = {}, 0

    def add(name, raw, link=False):
        nonlocal size
        path = PurePosixPath(name)
        if link or path.is_absolute() or ".." in path.parts or "\\" in name or len(name) > 180:
            raise ValueError("Небезпечний шлях або symlink в архіві")
        if len(files) >= 100 or len(raw) > 262144:
            raise ValueError("До 100 файлів, кожен до 256 KiB")
        size += len(raw)
        if size > 1048576:
            raise ValueError("Розпакований source перевищує 1 MiB")
        if b"\0" in raw:
            return
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return
        files[str(path)] = text

    if filename.lower().endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if len(archive.infolist()) > 200:
                raise ValueError("Забагато archive members")
            for member in archive.infolist():
                if member.is_dir():
                    continue
                if member.file_size > 262144 or (member.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError("Завеликий member або symlink")
                add(member.filename, archive.read(member))
    elif filename.lower().endswith((".tar", ".tar.gz", ".tgz")):
        if filename.lower().endswith((".tar.gz", ".tgz")):
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as compressed:
                data = compressed.read(2097153)
            if len(data) > 2097152:
                raise ValueError("TAR після gzip перевищує 2 MiB")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
            for index, member in enumerate(archive):
                if index >= 200:
                    raise ValueError("Забагато archive members")
                if member.isdir():
                    continue
                if not member.isfile() or member.size > 262144:
                    raise ValueError("Лише звичайні текстові файли до 256 KiB")
                add(member.name, archive.extractfile(member).read(262145))
    else:
        add(filename, data)
    if not files:
        raise ValueError("Текстових source-файлів не знайдено")
    return files


def passport(files):
    if not files or len(files) > 100 or sum(len(v.encode()) for v in files.values()) > 1048576:
        raise ValueError("До 100 source-файлів загальним розміром 1 MiB")
    languages, routes, ports, dependencies, findings, starts = set(), [], set(), set(), [], []
    extensions = {
        ".py": "Python",
        ".js": "JavaScript",
        ".ts": "TypeScript",
        ".go": "Go",
        ".php": "PHP",
        ".rb": "Ruby",
        ".java": "Java",
        ".rs": "Rust",
    }
    for filename, text in files.items():
        languages.add(extensions.get(PurePosixPath(filename).suffix, ""))
        if filename.endswith("package.json"):
            try:
                manifest = json.loads(text)
                dependencies.update(str(k) for k in manifest.get("dependencies", {}))
                starts.extend(
                    {"file": filename, "command": str(v)[:200]}
                    for k, v in manifest.get("scripts", {}).items()
                    if k in ("start", "serve", "dev")
                )
            except (ValueError, AttributeError):
                pass
        for line_no, line in enumerate(text.splitlines(), 1):
            if len(line) > 8192:
                continue
            if re.search(r"requirements|pyproject|go.mod", filename):
                dep = re.match(r"\s*([A-Za-z][A-Za-z0-9_.-]+)(?:[=<>~! ]|$)", line)
                if dep:
                    dependencies.add(dep.group(1))
            route = re.search(
                r"""(?:\.(?:route|get|post|put|delete)|@(?:app|router)\.route)\(\s*["']([^"']{1,180})""", line
            )
            if route:
                routes.append({"file": filename, "line": line_no, "path": route.group(1)})
            ports.update(
                int(p)
                for p in re.findall(r"(?:EXPOSE\s+|port\s*[=:]\s*|[\"'])([1-9][0-9]{1,4})(?::[0-9]+)?", line)
                if int(p) <= 65535
            )
            if re.search(r"(?:CMD|ENTRYPOINT)\s", line) and filename.endswith("Dockerfile"):
                starts.append({"file": filename, "command": line[:200]})
            for condition, kind, detail, recipe, article in (
                (
                    r"\.execute\(\s*f[\"']|\.query\(.*\+|SELECT.*\+",
                    "sql",
                    "SQL будується з рядків: перевірте параметризацію",
                    "python-sqlite",
                    "sqlmap",
                ),
                (
                    r"shell\s*=\s*True|os\.system\(",
                    "command",
                    "Виклик shell: перевірте джерело аргументів",
                    "python-subprocess",
                    "defense",
                ),
                (
                    r"open\(.*(?:os\.path\.join| / )|send_file\(",
                    "path",
                    "Доступ до файлу: перевірте canonical path і дозволений root",
                    "python-path",
                    "defense",
                ),
                (
                    r"owner_id|user_id|account_id",
                    "access",
                    "Ідентифікатор власника: перевірте права на конкретний запис",
                    "python-flask-owner",
                    "defense",
                ),
            ):
                if re.search(condition, line):
                    findings.append(
                        {
                            "kind": kind,
                            "file": filename,
                            "line": line_no,
                            "detail": detail,
                            "recipe_id": recipe if filename.endswith(".py") else "",
                            "article_id": article,
                            "status": "Потребує перевірки",
                        }
                    )
    return {
        "languages": sorted(languages - {""}),
        "routes": routes[:100],
        "ports": sorted(ports)[:100],
        "dependencies": sorted(dependencies)[:100],
        "startup": starts[:30],
        "files": [{"name": k, "bytes": len(v.encode())} for k, v in files.items()],
        "findings": findings[:100],
        "network_requests": 0,
    }
