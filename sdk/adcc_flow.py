"""Prepared HTTP flow runtime. Values are data; templates never evaluate code."""

import json
import os
import re
from http.cookies import SimpleCookie
from urllib.parse import quote


def field(value, path):
    for key in path.split(".") if path else []:
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


def render(value, variables):
    if isinstance(value, dict):
        return {k: render(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [render(v, variables) for v in value]
    if not isinstance(value, str):
        return value
    exact = re.fullmatch(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}", value)
    if exact:
        if exact.group(1) not in variables:
            raise ValueError("Missing flow variable: " + exact.group(1))
        return variables[exact.group(1)]

    def replacement(match):
        name, encode = match.group(1), match.group(2)
        if name not in variables:
            raise ValueError("Missing flow variable: " + name)
        text = str(variables[name])
        return quote(text, safe="") if encode else text

    return re.sub(r"\{\{([A-Za-z_][A-Za-z0-9_]*)(\|url)?\}\}", replacement, value)


def run(flow, target, request=None, emit=True):
    if request is None:
        from adcc import http

        request = http
    variables = dict(flow.get("variables", {}))
    for name in flow.get("secret_bindings", {}):
        if name not in os.environ:
            raise ValueError("Missing secret binding: " + name)
        variables[name] = os.environ[name]
    cookies, results = {}, []
    base = target["url"].rstrip("/")
    for index, step in enumerate(flow["steps"]):
        path = render(step["path"], variables)
        if (
            not path.startswith("/")
            or path.startswith("//")
            or "\\" in path
            or any(ord(c) < 32 for c in path)
        ):
            raise ValueError("Expanded path is not a relative HTTP path")
        headers = {k: str(v) for k, v in render(step.get("headers", {}), variables).items()}
        if cookies and not any(k.lower() == "cookie" for k in headers):
            headers["Cookie"] = "; ".join(k + "=" + v for k, v in cookies.items())
        arguments = {"headers": headers}
        if step.get("body_kind") == "json":
            arguments["json_body"] = render(json.loads(step.get("body") or "{}"), variables)
        elif step.get("body_kind") == "text":
            arguments["content"] = str(render(step.get("body", ""), variables)).encode()
        response = request(step["method"], base + path, **arguments)
        text = response["body"].decode("utf-8", errors="replace")
        status = response["status"]
        if status not in step.get("statuses", [200]):
            raise RuntimeError("HTTP step " + str(index + 1) + " returned " + str(status))
        response_headers = {k.lower(): v for k, v in response.get("headers", {}).items()}
        jar = SimpleCookie()
        jar.load(response_headers.get("set-cookie", ""))
        cookies.update({k: v.value for k, v in jar.items()})
        for capture in step.get("captures", []):
            source, key = capture.get("source", "json"), capture["path"]
            if source == "json":
                value = field(json.loads(text), key)
            elif source == "header":
                value = response_headers[key.lower()]
            else:
                value = cookies[key]
            if not isinstance(value, (str, int, float, bool)) or len(str(value)) > 4096:
                raise ValueError("Captured variable must be a scalar up to 4096 characters")
            variables[capture["name"]] = value
        result = {"step": index + 1, "status": status, "bytes": len(response["body"]), "text": text}
        results.append(result)
        if emit and step.get("emit", False):
            value = field(json.loads(text), step["emit_field"]) if step.get("emit_field") else text
            if isinstance(value, (list, dict)):
                value = json.dumps(value, ensure_ascii=False)
            print(value, flush=True)
        if emit:
            import sys

            print(
                "HTTP step " + str(index + 1) + ": status=" + str(status) + ", bytes=" + str(result["bytes"]),
                file=sys.stderr,
                flush=True,
            )
    return results


def check(results, checks):
    for item in checks:
        result = results[item.get("step", len(results)) - 1]
        if item.get("contains") and item["contains"] not in result["text"]:
            raise AssertionError("Expected response marker is missing")
        if item.get("not_contains") and item["not_contains"] in result["text"]:
            raise AssertionError("Forbidden response marker is present")
        if item.get("absent_pattern"):
            # Pattern length and input size are bounded by the authoring API.
            if re.search(item["absent_pattern"], result["text"]):
                raise AssertionError("Protected value is still exposed")


def wsgi_request(app):
    from io import BytesIO
    from urllib.parse import urlsplit

    def request(method, url, headers=None, json_body=None, content=None):
        parsed = urlsplit(url)
        headers = dict(headers or {})
        if json_body is not None:
            content = json.dumps(json_body).encode()
            headers.setdefault("Content-Type", "application/json")
        body = content or b""
        env = {
            "REQUEST_METHOD": method,
            "SCRIPT_NAME": "",
            "PATH_INFO": parsed.path,
            "QUERY_STRING": parsed.query,
            "SERVER_NAME": "localhost",
            "SERVER_PORT": "80",
            "SERVER_PROTOCOL": "HTTP/1.1",
            "wsgi.version": (1, 0),
            "wsgi.url_scheme": "http",
            "wsgi.input": BytesIO(body),
            "wsgi.errors": __import__("sys").stderr,
            "wsgi.multithread": False,
            "wsgi.multiprocess": False,
            "wsgi.run_once": False,
            "CONTENT_LENGTH": str(len(body)),
        }
        for key, value in headers.items():
            normalized = key.upper().replace("-", "_")
            env[normalized if normalized in ("CONTENT_TYPE", "CONTENT_LENGTH") else "HTTP_" + normalized] = (
                value
            )
        captured = {}
        chunks = []
        total = 0

        def write(chunk):
            nonlocal total
            total += len(chunk)
            if total > 65536:
                raise ValueError("WSGI response exceeds 64 KiB")
            chunks.append(chunk)

        def start_response(status, response_headers, exc_info=None):
            captured.update(status=int(status.split()[0]), headers=dict(response_headers))
            return write

        iterator = app(env, start_response)
        try:
            for chunk in iterator:
                write(chunk)
        finally:
            if hasattr(iterator, "close"):
                iterator.close()
        return {**captured, "body": b"".join(chunks)}

    return request
