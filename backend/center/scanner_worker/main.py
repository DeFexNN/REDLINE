"""Native scanners use a loopback proxy; only the scoped SDK can leave the worker."""

import csv
import json
import os
import re
import shlex
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


class Proxy(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    requests = 0
    failures = 0
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def forward(self):
        try:
            target = urlsplit(CONFIG["url"])
            incoming = self.path
            if incoming.startswith("/") and not incoming.startswith("//"):
                incoming = target.scheme + "://" + self.headers.get("Host", "") + incoming
            parsed = urlsplit(incoming)
            # Katana probes this pseudo-host to identify a Burp proxy. Answer
            # locally; it is never a DNS lookup or an outbound request.
            if incoming == "http://burpsuite/":
                body = b"REDLINE scoped proxy"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if (parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)) != (
                target.scheme,
                target.hostname,
                target.port or (443 if target.scheme == "https" else 80),
            ):
                raise ValueError(
                    f"Request outside this service: {parsed.scheme}://{parsed.hostname}:{parsed.port}"
                )
            if self.headers.get("Transfer-Encoding"):
                raise ValueError("Chunked request bodies are unsupported")
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 60000:
                raise ValueError("Request body too large")
            with self.lock:
                type(self).requests += 1
            headers = {
                k: v
                for k, v in self.headers.items()
                if k.lower()
                not in {
                    "host",
                    "connection",
                    "proxy-connection",
                    "proxy-authorization",
                    "content-length",
                    "accept-encoding",
                }
            }
            headers["Accept-Encoding"] = "identity"
            from adcc import http

            response = http(
                self.command, incoming, headers=headers, content=self.rfile.read(length) if length else None
            )
            self.send_response(response["status"])
            for key, value in response["headers"].items():
                if key.lower() == "set-cookie" and response.get("set_cookies"):
                    continue
                if key.lower() not in {
                    "connection",
                    "transfer-encoding",
                    "content-length",
                    "content-encoding",
                }:
                    self.send_header(key, value)
            for cookie in response.get("set_cookies", []):
                self.send_header("Set-Cookie", cookie)
            self.send_header("Content-Length", str(len(response["body"])))
            self.end_headers()
            self.wfile.write(response["body"])
        except Exception as exc:
            with self.lock:
                type(self).failures += 1
            print("PROXY ERROR: " + str(exc), flush=True)
            self.send_error(502, "Scoped request failed")

    do_GET = forward
    do_POST = forward
    do_HEAD = forward
    do_OPTIONS = forward

    def do_CONNECT(self):
        target = urlsplit(CONFIG["url"])
        requested = urlsplit("//" + self.path)
        if (
            target.scheme != "https"
            or TLS_CONTEXT is None
            or (requested.hostname, requested.port or 443) != (target.hostname, target.port or 443)
        ):
            self.send_error(403, "CONNECT outside this service")
            return
        self.send_response(200, "Connection established")
        self.end_headers()
        self.wfile.flush()
        try:
            self.connection.settimeout(15)
            self.connection = TLS_CONTEXT.wrap_socket(self.connection, server_side=True)
            self.request = self.connection
            self.rfile = self.connection.makefile("rb")
            self.wfile = self.connection.makefile("wb")
            self.handle_one_request()
        except (OSError, ssl.SSLError):
            self.close_connection = True


def local_tls_context(directory):
    key, cert = Path(directory) / "proxy.key", Path(directory) / "proxy.crt"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=redline-worker",
        ],
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    key.chmod(0o600)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


def command(engine, url, proxy, automatic=False, seeded=False):
    if engine == "httpx":
        return [
            "httpx",
            "-u",
            url,
            "-nfs",
            "-status-code",
            "-server",
            "-title",
            "-td",
            "-json",
            "-o",
            "/tmp/httpx.jsonl",
            "-http-proxy",
            proxy,
            "-duc",
            "-nc",
            "-threads",
            "1",
            "-rl",
            "5",
            "-timeout",
            "5",
            "-retries",
            "0",
        ]
    if engine == "katana":
        return [
            "katana",
            "-u",
            url,
            "-d",
            "5",
            "-jc",
            "-jsl",
            "-fx",
            "-td",
            "-kb-endpoints",
            "-kf",
            "all",
            "-ct",
            "85s",
            "-cs",
            "^" + re.escape(url.rstrip("/")) + r"(?:/|$)",
            "-dr",
            "-proxy",
            proxy,
            "-c",
            "1",
            "-p",
            "1",
            "-rl",
            "5",
            "-timeout",
            "5",
            "-retry",
            "0",
            "-mrs",
            "1048576",
            "-duc",
            "-nc",
            "-jsonl",
            "-or",
            "-ob",
            "-o",
            "/tmp/katana.jsonl",
        ]
    if engine == "nuclei":
        args = [
            "nuclei",
            "-u",
            url,
            "-t",
            "/opt/templates/http/technologies",
            "-t",
            "/opt/templates/http/exposures",
            "-t",
            "/opt/templates/http/misconfiguration",
            "-type",
            "http",
            "-etags",
            "dos,fuzz,bruteforce,headless,code,default-login,destructive",
            "-ni",
            "-duc",
            "-no-stdin",
            "-nh",
            "-pi",
            "-proxy",
            proxy,
            "-c",
            "1",
            "-bs",
            "1",
            "-rl",
            "5",
            "-timeout",
            "5",
            "-retries",
            "0",
            "-nc",
            "-jsonl",
            "-omit-raw",
        ]
        if automatic:
            args[args.index("-t") : args.index("-type")] = [
                "-as",
                "-ud",
                "/opt/templates",
                "-t",
                "/opt/templates/http",
            ]
        if seeded:
            start = args.index("-u")
            args[start : start + 2] = ["-l", "/tmp/targets.txt"]
        return args
    if engine == "sqlmap":
        args = [
            "python",
            "/opt/sqlmap/sqlmap.py",
            "-u",
            url,
            "--batch",
            "--crawl=2",
            "--forms",
            "--risk=1",
            "--level=1",
            "--technique=BE",
            "--threads=1",
            "--timeout=5",
            "--retries=0",
            "--delay=0.2",
            "--skip-waf",
            "--ignore-redirects",
            "--disable-coloring",
            "--proxy=" + proxy,
            "--output-dir=/tmp/sqlmap",
            "--answers=follow=N,quit=N",
        ]
        if seeded:
            start = args.index("-u")
            args[start : start + 2] = ["-m", "/tmp/targets.txt"]
        return args
    raise ValueError("Unknown scanner")


if __name__ == "__main__":
    CONFIG = json.loads(sys.argv[1])
    os.environ.update(
        HOME="/tmp", XDG_CONFIG_HOME="/tmp/config", XDG_CACHE_HOME="/tmp/cache", NO_COLOR="1", GOMAXPROCS="2"
    )
    if CONFIG["engine"] == "nuclei":
        ignore = Path("/tmp/config/nuclei/.nuclei-ignore")
        ignore.parent.mkdir(parents=True, exist_ok=True)
        ignore.touch()
    TLS_CONTEXT = local_tls_context("/tmp") if urlsplit(CONFIG["url"]).scheme == "https" else None
    server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    proxy = f"http://127.0.0.1:{server.server_port}"
    seed_file = Path("/work/seed-urls.json")
    seeds = json.loads(seed_file.read_text()) if seed_file.exists() else []
    urls = list(dict.fromkeys([*sorted(seeds, key=lambda u: not bool(urlsplit(u).query)), CONFIG["url"]]))
    Path("/tmp/targets.txt").write_text("\n".join(urls) + "\n")
    print(json.dumps({"input_url_count": len(urls)}), flush=True)
    plans = [True, False] if CONFIG["engine"] == "nuclei" else [False]
    deadline = time.monotonic() + 105
    code = 0
    try:
        for automatic in plans:
            args = command(CONFIG["engine"], CONFIG["url"], proxy, automatic=automatic, seeded=bool(seeds))
            print("COMMAND: " + shlex.join(args), flush=True)
            duration = min(55 if automatic else 105, max(1, deadline - time.monotonic()))
            started = time.monotonic()
            try:
                result = subprocess.run(
                    args, stdin=subprocess.DEVNULL, timeout=duration, cwd="/tmp", check=False
                )
                code = code or result.returncode
                if CONFIG["engine"] == "katana" and time.monotonic() - started >= 84:
                    print("PARTIAL: Katana crawl duration ended", flush=True)
                    code = 2
            except subprocess.TimeoutExpired:
                print("PARTIAL: time ended; results above are incomplete", flush=True)
                code = 2
    finally:
        server.shutdown()
    if CONFIG["engine"] == "sqlmap":
        from report_parser import sqlmap_findings

        for result_file in sorted(Path("/tmp/sqlmap").glob("results-*.csv"))[:5]:
            with result_file.open(errors="replace", newline="") as source:
                reader = csv.DictReader(source)
                print(
                    json.dumps(
                        {"redline_artifact": "sqlmap-csv-columns", "columns": reader.fieldnames or []}
                    ),
                    flush=True,
                )
                for index, row in enumerate(reader):
                    if index >= 200:
                        break
                    print(
                        json.dumps(
                            {
                                "redline_artifact": "sqlmap-csv",
                                "row": {str(k)[:200]: str(v)[:2048] for k, v in row.items() if k is not None},
                            }
                        ),
                        flush=True,
                    )
        for log in sorted(Path("/tmp/sqlmap").rglob("log"))[:20]:
            for finding in sqlmap_findings(log.read_text(errors="replace")[:100000]):
                print(json.dumps({"redline_artifact": "sqlmap-finding", "finding": finding}), flush=True)
    artifact = Path("/tmp/" + CONFIG["engine"] + ".jsonl")
    discovered = set()
    if artifact.exists():
        for line in artifact.read_text(errors="replace").splitlines():
            try:
                record = json.loads(line)
                request = record.get("request", {})
                endpoint = request.get("endpoint") if isinstance(request, dict) else None
                endpoint = endpoint or record.get("url")
                if endpoint and len(endpoint) <= 1024:
                    discovered.add(endpoint)
            except (ValueError, TypeError):
                continue
    for endpoint in sorted(discovered):
        print(json.dumps({"redline_artifact": "url", "url": endpoint}), flush=True)
    print(
        json.dumps(
            {
                "engine": CONFIG["engine"],
                "requests": Proxy.requests,
                "proxy_errors": Proxy.failures,
                "exit_code": code,
            }
        ),
        flush=True,
    )
    if not Proxy.requests:
        print("No HTTP requests reached the service; this is not a clean scan", flush=True)
        code = 2
    sys.exit(code or (2 if Proxy.failures else 0))
